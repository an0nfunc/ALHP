package builder

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/c2h5oh/datasize"
	"github.com/prometheus/client_golang/prometheus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// pkg builds a queue candidate. maxRSS mirrors DBPackage.MaxRss, as buildQueue does
// when it admits a package.
func pkg(pkgbase, march, repo string, maxRSS *int64) *ProtoPackage {
	return &ProtoPackage{
		Pkgbase:   pkgbase,
		March:     march,
		FullRepo:  repo + "-" + march,
		DBPackage: &ent.DBPackage{MaxRss: maxRSS},
		maxRSS:    maxRSS,
	}
}

func TestBuildingBlocks(t *testing.T) {
	t.Parallel()

	profiled := new(int64(1024))

	tests := []struct {
		name      string
		building  []*ProtoPackage
		candidate *ProtoPackage
		want      bool
	}{
		{
			name:      "nothing building",
			building:  nil,
			candidate: pkg(testkit.Pkgbase, testkit.MarchV3, "extra", profiled),
			want:      false,
		},
		{
			name:      "unrelated pkgbase runs in parallel",
			building:  []*ProtoPackage{pkg("bar", testkit.MarchV3, "extra", profiled)},
			candidate: pkg(testkit.Pkgbase, testkit.MarchV3, "extra", profiled),
			want:      false,
		},
		{
			name:      "same pkgbase same march blocked",
			building:  []*ProtoPackage{pkg(testkit.Pkgbase, testkit.MarchV3, "extra", profiled)},
			candidate: pkg(testkit.Pkgbase, testkit.MarchV3, "extra", profiled),
			want:      true,
		},
		{
			// they share build/<march>/<pkgbase>-<version>, the PKGBUILD
			// increasePkgRel rewrites, and logs/<march>/<pkgbase>.log, none of
			// which are repo-keyed. reachable during a core/extra repo move.
			name:      "same pkgbase same march different repo blocked",
			building:  []*ProtoPackage{pkg(testkit.Pkgbase, testkit.MarchV3, "core", profiled)},
			candidate: pkg(testkit.Pkgbase, testkit.MarchV3, "extra", profiled),
			want:      true,
		},
		{
			name:      "different march both profiled runs in parallel",
			building:  []*ProtoPackage{pkg(testkit.Pkgbase, testkit.MarchV2, "extra", profiled)},
			candidate: pkg(testkit.Pkgbase, testkit.MarchV3, "extra", profiled),
			want:      false,
		},
		{
			name:      "different march candidate unprofiled blocked",
			building:  []*ProtoPackage{pkg(testkit.Pkgbase, testkit.MarchV2, "extra", profiled)},
			candidate: pkg(testkit.Pkgbase, testkit.MarchV3, "extra", nil),
			want:      true,
		},
		{
			// MaxRss is per (pkgbase, march, repository), so a pair can be
			// profiled on one march and not the other
			name:      "different march building side unprofiled blocked",
			building:  []*ProtoPackage{pkg(testkit.Pkgbase, testkit.MarchV2, "extra", nil)},
			candidate: pkg(testkit.Pkgbase, testkit.MarchV3, "extra", profiled),
			want:      true,
		},
		{
			name:      "different march both unprofiled blocked",
			building:  []*ProtoPackage{pkg(testkit.Pkgbase, testkit.MarchV2, "extra", nil)},
			candidate: pkg(testkit.Pkgbase, testkit.MarchV3, "extra", nil),
			want:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := buildingBlocks(tt.building, tt.candidate); got != tt.want {
				t.Errorf("buildingBlocks() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestBuildingBlocksIgnoresOrder is the case the two-pass structure exists for. The
// candidate is itself already building, with a same-pkgbase different-march entry
// ahead of it in the slice. A single loop with || short-circuiting would reach the
// candidate's DBPackage on the first entry, racing the build goroutine that
// reassigns it; the first pass must catch the candidate before any DBPackage read.
func TestBuildingBlocksIgnoresOrder(t *testing.T) {
	t.Parallel()

	profiled := new(int64(1024))
	candidate := pkg(testkit.Pkgbase, testkit.MarchV3, "extra", profiled)
	sibling := pkg(testkit.Pkgbase, testkit.MarchV2, "extra", profiled)

	// sibling first, candidate second: the ordering that makes a merged loop wrong
	if !buildingBlocks([]*ProtoPackage{sibling, candidate}, candidate) {
		t.Error("a package already building must block itself regardless of slice order")
	}
	if !buildingBlocks([]*ProtoPackage{candidate, sibling}, candidate) {
		t.Error("a package already building must block itself")
	}
}

// TestSchedulerReadsDoNotTouchDBPackage is the demonstration of the race fix that
// `go test -race` cannot give on its own: no test drives buildQueue, so the
// detector never sees the scheduler read DBPackage.MaxRss concurrently with
// build() reassigning DBPackage. Instead of reproducing the race, this pins the
// property that removes it, that the reads taken while a package is in
// b.building go to the maxRSS snapshot and never to DBPackage. A nil DBPackage
// panics if either reader regresses.
func TestSchedulerReadsDoNotTouchDBPackage(t *testing.T) {
	t.Parallel()

	building := []*ProtoPackage{
		{Pkgbase: testkit.Pkgbase, March: testkit.MarchV2, maxRSS: new(int64(1024))},
		{Pkgbase: "bar", March: testkit.MarchV3, maxRSS: new(int64(2048))},
	}

	if got := pkgList2MaxMem(building); got != 3072*datasize.KB {
		t.Errorf("pkgList2MaxMem() = %v, want %v", got, 3072*datasize.KB)
	}

	// Same march, so the first pass returns before any DBPackage read. Guards the
	// promise that the first pass touches no DBPackage: if it did, this panics.
	sameMarch := &ProtoPackage{Pkgbase: testkit.Pkgbase, March: testkit.MarchV2}
	if !buildingBlocks(building, sameMarch) {
		t.Error("same pkgbase and march must block without consulting DBPackage")
	}

	// Different march, so the first pass falls through and the second pass has to
	// read the in-flight package's recorded peak. That read must go to the maxRSS
	// snapshot: a regression to b.DBPackage.MaxRss nil-panics here, which is the
	// building-side half of the race and is otherwise untested.
	unprofiled := &ProtoPackage{Pkgbase: testkit.Pkgbase, March: testkit.MarchV3}
	candidate := &ProtoPackage{
		Pkgbase:   testkit.Pkgbase,
		March:     testkit.MarchV2,
		DBPackage: &ent.DBPackage{MaxRss: new(int64(1024))},
	}
	if !buildingBlocks([]*ProtoPackage{unprofiled}, candidate) {
		t.Error("an unprofiled in-flight build must block a same-pkgbase candidate on another march")
	}
}

// A package over memory_limit builds, but nothing runs next to it.
func TestSoloMemory(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Build.MemoryLimit = 50 * datasize.GB
	conf.Build.SoloMemoryLimit = 80 * datasize.GB

	gb := func(n int64) *int64 { return new(n * int64(datasize.GB/datasize.KB)) }
	building := func(peaks ...*int64) (pkgs []*ProtoPackage) {
		for i, peak := range peaks {
			pkgs = append(pkgs, pkg(fmt.Sprintf("p%d", i), testkit.MarchV3, "extra", peak))
		}
		return pkgs
	}

	tests := []struct {
		name         string
		building     []*ProtoPackage
		peak         datasize.ByteSize
		admitKnown   bool
		admitUnknown bool
		fits         bool
	}{
		{"idle, over the limit", building(), 74 * datasize.GB, true, true, true},
		{"idle, below the limit", building(), 20 * datasize.GB, true, true, true},
		{"over the limit waits for a small build", building(gb(1)), 74 * datasize.GB, true, true, false},
		{"over the limit waits for an unknown build", building(nil), 74 * datasize.GB, true, true, false},
		{"up to the limit in sum", building(gb(30)), 20 * datasize.GB, true, true, true},
		{"over the limit in sum", building(gb(30)), 21 * datasize.GB, true, true, false},
		{"at the limit only an unknown build starts", building(gb(50)), 1 * datasize.GB, false, true, false},
		{"nothing starts next to one over the limit", building(gb(74)), 1 * datasize.GB, false, false, false},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			load, running := pkgList2MaxMem(tt.building), len(tt.building)
			if got := canAdmit(load, running, false); got != tt.admitKnown {
				t.Errorf("canAdmit(known) = %v, want %v", got, tt.admitKnown)
			}
			if got := canAdmit(load, running, true); got != tt.admitUnknown {
				t.Errorf("canAdmit(unknown) = %v, want %v", got, tt.admitUnknown)
			}
			if got := fitsMemory(load, running, tt.peak); got != tt.fits {
				t.Errorf("fitsMemory(%s) = %v, want %v", tt.peak, got, tt.fits)
			}
		})
	}

	if canAdmit(0, MaxUnknownBuilder, true) {
		t.Errorf("canAdmit(unknown) admits more than %d unknown builds", MaxUnknownBuilder)
	}
}

func TestMaxBuildMemory(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Build.MemoryLimit = 50 * datasize.GB

	for solo, want := range map[datasize.ByteSize]datasize.ByteSize{
		0:                50 * datasize.GB,
		20 * datasize.GB: 50 * datasize.GB,
		80 * datasize.GB: 80 * datasize.GB,
	} {
		conf.Build.SoloMemoryLimit = solo
		if got := maxBuildMemory(); got != want {
			t.Errorf("solo_memory_limit %s: maxBuildMemory() = %s, want %s", solo, got, want)
		}
	}
}

func TestAdmit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		deadline time.Time
		want     bool
	}{
		{"zero deadline", time.Time{}, true},
		{"before", now.Add(time.Second), true},
		{"at", now, false},
		{"after", now.Add(-time.Second), false},
	}
	for _, tt := range tests {
		if got := admit(now, tt.deadline); got != tt.want {
			t.Errorf("%s: got %t", tt.name, got)
		}
	}
}

func TestRetryCounter(t *testing.T) {
	t.Parallel()

	const limit = 3
	var c retryCounter
	for i := range limit {
		if !c.again("a", limit) {
			t.Errorf("failure %d of a was not retried", i+1)
		}
	}
	if c.again("a", limit) {
		t.Error("a was retried past the limit")
	}
	if !c.again("a", limit) {
		t.Error("a did not start over after running out")
	}

	if !c.again("b", 1) {
		t.Error("b shares the count of a")
	}
	c.forget("b")
	if !c.again("b", 1) {
		t.Error("b did not start over after forget")
	}
	if c.again("b", 1) {
		t.Error("b was retried past the limit")
	}
}

func TestSourceError(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		log  string
		want string
	}{
		{
			name: "git source",
			log: "  -> Cloning dde-control-center git repo...\n" +
				"error: RPC failed; curl 56 Recv failure: Connection reset by peer\n" +
				"fatal: early EOF\n" +
				"==> ERROR: Failure while downloading dde-control-center git repo\n" +
				"    Aborting...\n" +
				"==> ERROR: Could not download sources.\n",
			want: "==> ERROR: Failure while downloading dde-control-center git repo",
		},
		{
			name: "file source",
			log: "  -> Downloading foo-1.0.tar.gz...\n" +
				"curl: (28) Operation timed out\n" +
				"==> ERROR: Failure while downloading https://example.org/foo-1.0.tar.gz\n" +
				"    Aborting...\n",
			want: "==> ERROR: Failure while downloading https://example.org/foo-1.0.tar.gz",
		},
		{
			name: "checksum mismatch",
			log: "==> Validating source files with sha256sums...\n" +
				"    foo-1.0.tar.gz ... FAILED\n" +
				"==> ERROR: One or more files did not pass the validity check!\n" +
				"==> ERROR: Could not download sources.\n",
		},
		{
			name: "failed check",
			log: "==> ERROR: A failure occurred in check().\n" +
				"    Aborting...\n",
		},
		{
			name: "quoted by a build",
			log: "echo '==> ERROR: Failure while downloading x'\n" +
				"  ==> ERROR: Failure while downloading x\n",
		},
	} {
		if got := reSourceError.FindString(tt.log); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

// testQueueManager has what buildQueue needs, except for a queueSignal.
func testQueueManager(tracker *cycleTracker) *BuildManager {
	b := &BuildManager{cycle: tracker, buildingLock: new(sync.RWMutex), buildWG: new(sync.WaitGroup)}
	b.metrics.queueSize = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "queue", Help: "test"}, []string{"repo", "status"})
	return b
}

// Without a queueSignal every signal is lost.
func TestBuildQueueSurvivesLostSignal(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Build.MemoryLimit = 50 * datasize.GB

	tracker, _ := newTestCycleTracker()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	up := clonedBy(t, func(context.Context, string, string, string) error {
		// long enough for buildQueue to wait for the build
		time.Sleep(100 * time.Millisecond)
		cancel()
		return errors.New("interrupted")
	})
	pkg := estimatePkg("a", testkit.MarchV3, datasize.GB, time.Hour)
	pkg.Version, pkg.State = verOldRel1, &upstream.StateInfo{TagVer: verOldRel1}

	done := make(chan error, 1)
	go func() {
		done <- testQueueManager(tracker).buildQueue(ctx, []*ProtoPackage{pkg}, up, time.Time{})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("buildQueue still waits after its last build finished")
	}
}
