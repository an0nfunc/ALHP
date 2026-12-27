package builder

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// seededRow goes through the real seed helper so the histories below exercise
// the handoff into nextBuildNo rather than a hand-picked pair.
func seededRow(versions ...string) ent.DBPackage {
	base, buildNo := raiseBuildNo("", 0, versions...)
	return ent.DBPackage{MaxVersionBase: base, BuildNo: buildNo}
}

func TestRaiseBuildNo(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		base           string
		buildNo        int
		versions       []string
		wantMaxVersion string
		wantBuildNo    int
	}{
		{name: "nothing recorded", versions: []string{"", ""}},
		{name: "published version only", versions: []string{verOldRel1Sub3, ""}, wantMaxVersion: verOldRel1, wantBuildNo: 3},
		{
			// a purged row: repo_version is cleared, last_version_build is not
			name: "last build only", versions: []string{"", verOldRel1Sub2},
			wantMaxVersion: verOldRel1, wantBuildNo: 2,
		},
		{
			// the two dimensions peak in different versions, so taking either
			// version wholesale would walk the other one backwards. Both
			// orderings, since the caller's argument order is fixed
			name: "dimensions raised apart", versions: []string{"1.0-2.1", verOldRel1Sub3},
			wantMaxVersion: verOldRel2, wantBuildNo: 3,
		},
		{
			name: "dimensions raised apart, reversed", versions: []string{verOldRel1Sub3, "1.0-2.1"},
			wantMaxVersion: verOldRel2, wantBuildNo: 3,
		},
		{name: "unreadable version is skipped", versions: []string{"1.0-1.beta", verOldRel1Sub2}, wantMaxVersion: verOldRel1, wantBuildNo: 2},
		{name: "all unreadable", versions: []string{"1.0-1.beta"}},
		{
			// housekeeping reconciling a row against what is on disk: the row is
			// ahead in both dimensions, so nothing may move
			name: "row ahead of disk holds", base: verOldRel2, buildNo: 4, versions: []string{verOldRel1Sub2},
			wantMaxVersion: verOldRel2, wantBuildNo: 4,
		},
		{
			name: "disk ahead of row raises both", base: verOldRel1, buildNo: 1, versions: []string{"1.0-2.5"},
			wantMaxVersion: verOldRel2, wantBuildNo: 5,
		},
		{
			// the counter may not follow the base backwards
			name: "higher counter on a lower base", base: verOldRel2, buildNo: 1, versions: []string{"1.0-1.7"},
			wantMaxVersion: verOldRel2, wantBuildNo: 7,
		},
		{
			name: "unreadable disk version leaves the row alone", base: verOldRel1, buildNo: 2, versions: []string{"1.0-1.beta"},
			wantMaxVersion: verOldRel1, wantBuildNo: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			base, buildNo := raiseBuildNo(tc.base, tc.buildNo, tc.versions...)
			if base != tc.wantMaxVersion || buildNo != tc.wantBuildNo {
				t.Errorf("raiseBuildNo(%q, %d, %q) = %q, %d, want %q, %d", tc.base, tc.buildNo, tc.versions,
					base, buildNo, tc.wantMaxVersion, tc.wantBuildNo)
			}
		})
	}
}

// withConf installs a throwaway config for tests. conf is a package-level *Conf
// that only Run populates, so it is nil under go test; callers must not run in
// parallel with each other.
func withConf(t *testing.T) {
	t.Helper()

	prev := conf
	conf = &config.Conf{}
	t.Cleanup(func() { conf = prev })
}

// not parallel: withConf mutates the package-level conf
func TestNetworkIsolationDefaultsOn(t *testing.T) { //nolint:paralleltest
	withConf(t)
	if !networkIsolationEnabled() {
		t.Error("absent config must mean enabled")
	}
	off := false
	conf.Build.NetworkIsolation = &off
	if networkIsolationEnabled() {
		t.Error("explicit false must disable")
	}
}

// noDirectory puts a file in the place of dir, so that reading it fails.
func noDirectory(t *testing.T, dir string) {
	t.Helper()

	if err := errors.Join(os.RemoveAll(dir), os.MkdirAll(filepath.Dir(dir), 0o755)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// not parallel: conf and db are shared
func TestRequeueUnstaged(t *testing.T) { //nolint:paralleltest
	const file = "foo-1.0-1.1-x86_64.pkg.tar.zst"
	for _, tt := range []struct { //nolint:paralleltest
		name   string
		status dbpackage.Status
		staged string
		// harm changes the waiting directory
		harm func(t *testing.T, waiting string)
		want bool
	}{
		{name: "nothing staged", status: dbpackage.StatusBuilt, want: true},
		{name: "staged", status: dbpackage.StatusBuilt, staged: file},
		{name: "another package staged", status: dbpackage.StatusBuilt, staged: testkit.OtherFile, want: true},
		// nobody can tell what is staged
		{name: "waiting directory unreadable", status: dbpackage.StatusBuilt, staged: file, harm: noDirectory},
		{name: "waiting directory missing", status: dbpackage.StatusBuilt, harm: func(t *testing.T, waiting string) {
			t.Helper()
			if err := os.Remove(waiting); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "published", status: dbpackage.StatusLatest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			waiting, _, _ := withPublishDirs(t)
			fake := withFakeDB(t, &ent.DBPackage{
				ID: 1, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase}, Repository: testkit.RepoExtra, March: testkit.MarchV3,
				Status: tt.status,
			})
			if err := os.MkdirAll(waiting, 0o755); err != nil {
				t.Fatal(err)
			}
			if tt.staged != "" {
				testkit.StagedPackage(t, waiting, tt.staged, testkit.Pkgbase)
			}
			if tt.harm != nil {
				tt.harm(t, waiting)
			}

			if err := requeueUnstaged(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := len(fake.updated(string(dbpackage.StatusQueued), `"tag_rev" = NULL`)) == 1; got != tt.want {
				t.Errorf("queued again: %t, want %t (%v)", got, tt.want, fake.updates)
			}
		})
	}
}

// A process can also be killed after its build was published and before the row says
// latest. Queued again, such a row must not be built a second time.
//
// The version it replaced is often still there, since paccache runs last.
//
// not parallel: conf and db are shared
func TestPublishedBuildQueuedAgain(t *testing.T) { //nolint:paralleltest
	for published, want := range map[string]bool{testkit.VersionNew: false, testkit.VersionOld: true} {
		_, repoDir, _ := withPublishDirs(t)
		fake := withFakeDB(t, &ent.DBPackage{
			ID: 1, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase}, Repository: testkit.RepoExtra, March: testkit.MarchV3,
			Status: dbpackage.StatusQueued,
		})
		for _, version := range []string{published, "0.9-1.1"} {
			testkit.StagedPackage(t, repoDir, "foo-"+version+"-x86_64.pkg.tar.zst", testkit.Pkgbase)
		}
		p := &ProtoPackage{Pkgbase: testkit.Pkgbase, Arch: conf.Arch, FullRepo: publishRepo, Version: testkit.VersionTarget,
			DBPackage: dbRow(t, 1), State: &upstream.StateInfo{TagRev: testkit.Rev}}

		if got := p.isEligible(t.Context()); got != want {
			t.Errorf("%s published: isEligible() = %t, want %t", published, got, want)
		}
		if got := len(fake.updated(string(dbpackage.StatusLatest), testkit.Rev)) == 1; got == want {
			t.Errorf("%s published: marked latest = %t, want %t", published, got, !want)
		}
	}
}
