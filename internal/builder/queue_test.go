package builder

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

func TestPrebuildSkip(t *testing.T) {
	t.Parallel()

	const limit = time.Hour
	over, equal, under := int64(3601), int64(3600), int64(60)
	tests := []struct {
		name string
		c    prebuildCandidate
		want bool
	}{
		{"nothing against it", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &under, limit: limit}, false},
		{"held elsewhere", prebuildCandidate{heldElsewhere: true, limit: limit}, true},
		{"stable skipped", prebuildCandidate{stableStatus: dbpackage.StatusSkipped, limit: limit}, true},
		{"over the limit", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &over, limit: limit}, true},
		{"at the limit", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &equal, limit: limit}, false},
		{"unknown duration", prebuildCandidate{stableStatus: dbpackage.StatusLatest, limit: limit}, false},
		{"no limit", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &over}, false},
		{"missing stable row", prebuildCandidate{limit: limit}, false},
	}
	for _, tt := range tests {
		reason, skip := tt.c.skip()
		if skip != tt.want {
			t.Errorf("%s: skip = %t (%q)", tt.name, skip, reason)
		}
		if skip && reason == "" {
			t.Errorf("%s: skipped without a reason", tt.name)
		}
	}
}

// roundTripper answers HTTP requests instead of the network.
type roundTripper func(*http.Request) *http.Response

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

// withSrcinfo makes gitlab answer every request with a .SRCINFO of testkit.Pkgbase at
// pkgver. Callers must not run in parallel with each other.
func withSrcinfo(t *testing.T, pkgver string) {
	t.Helper()

	prev := http.DefaultTransport
	http.DefaultTransport = roundTripper(func(*http.Request) *http.Response {
		body := "pkgbase = foo\n\tpkgver = " + pkgver + "\n\tpkgrel = 1\n\tarch = x86_64\n\npkgname = foo\n"
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
	})
	t.Cleanup(func() { http.DefaultTransport = prev })
}

// not parallel: conf, db, buildManager, alpmHandle, PATH and the HTTP transport are shared
func TestQueueEntry(t *testing.T) { //nolint:paralleltest
	row := &ent.DBPackage{
		ID: 1, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase}, Repository: testkit.RepoExtra, March: testkit.MarchV3,
		Status: dbpackage.StatusQueued,
	}
	const found = "echo " + testkit.RepoExtra + "/" + testkit.Pkgbase
	tests := []struct {
		name string
		rows []*ent.DBPackage
		// pacsift is the script run as pacsift, for a package without a row
		pacsift string
		// stale: the .SRCINFO is at another version
		stale bool
		// blind: the waiting directory can't be read
		blind bool
		// published is the version of the file in the repo, "" for none
		published string
		queued    bool
		// srcinfo: the build can go on with the .SRCINFO
		srcinfo bool
		// unresolved is what counts as a stale state file
		unresolved int
		// latest: the row was marked latest
		latest bool
	}{
		{name: "queued", rows: []*ent.DBPackage{row}, queued: true, srcinfo: true},
		{name: ".SRCINFO at another version", rows: []*ent.DBPackage{row}, stale: true, queued: true},
		{name: "not in Arch", pacsift: "exit 0", unresolved: 1},
		{name: "unable to tell", pacsift: "exit 1"},
		{name: "unable to tell what is staged", rows: []*ent.DBPackage{row}, blind: true},
		{name: "row lost, not published", pacsift: found, queued: true, srcinfo: true},
		{name: "row lost, published", pacsift: found, published: testkit.VersionOld, latest: true},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			waiting, repoDir, _ := withPublishDirs(t)
			if tt.blind {
				noDirectory(t, waiting)
			}
			b := withRepoManager(t)
			b.metrics.queueSize = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "queue", Help: "queue"}, []string{labelRepository, "status"})
			withSyncDB(t, map[string]string{testkit.Pkgbase: ""})
			fake := withFakeDB(t, tt.rows...)
			withSrcinfo(t, map[bool]string{false: "1.0", true: "0.9"}[tt.stale])
			stubTool(t, "unbuffer", tt.pacsift)
			if tt.published != "" {
				testkit.StagedPackage(t, repoDir, "foo-"+tt.published+"-x86_64.pkg.tar.zst", testkit.Pkgbase)
			}
			up := clonedBy(t, nil)

			unresolved := make(map[string]int)
			pkg := b.queueEntry(t.Context(), up, nil, testkit.RepoExtra, conf.Arch,
				&upstream.StateInfo{Pkgbase: testkit.Pkgbase, PkgVer: "1.0-1", TagVer: testkit.Tag, TagRev: testkit.Rev},
				testkit.MarchV3, unresolved)
			if (pkg != nil) != tt.queued {
				t.Fatalf("queued = %t, want %t", pkg != nil, tt.queued)
			}
			if pkg != nil && (pkg.Srcinfo != nil) != tt.srcinfo {
				t.Errorf("goes on with the .SRCINFO = %t, want %t", pkg.Srcinfo != nil, tt.srcinfo)
			}
			if got := unresolved[publishRepo]; got != tt.unresolved {
				t.Errorf("%d stale state files, want %d", got, tt.unresolved)
			}
			if got := len(fake.updated(string(dbpackage.StatusLatest))) > 0; got != tt.latest {
				t.Errorf("marked latest = %t, want %t: %v", got, tt.latest, fake.updates)
			}
		})
	}
}
