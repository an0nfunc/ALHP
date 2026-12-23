package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/c2h5oh/datasize"
	"github.com/prometheus/client_golang/prometheus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
)

// estimatePkg is a queued package with a recorded peak and build time; 0 leaves
// either unrecorded.
func estimatePkg(pkgbase, march string, peak datasize.ByteSize, took time.Duration) *ProtoPackage {
	row := new(ent.DBPackage)
	if peak > 0 {
		row.MaxRss = new(int64(peak / datasize.KB)) //nolint:gosec
	}
	if took > 0 {
		row.BuildDuration = new(int64(took / time.Second))
	}
	return &ProtoPackage{
		Pkgbase: pkgbase, March: march, Repo: dbpackage.RepositoryExtra, FullRepo: "extra-" + march, DBPackage: row,
	}
}

func TestQueueEstimateEnd(t *testing.T) { //nolint:paralleltest
	withConf(t, nil)
	conf.Build.MemoryLimit = 50 * datasize.GB
	conf.Build.SoloMemoryLimit = 80 * datasize.GB

	now := time.Unix(1_792_320_000, 0)
	pkg := func(name string, gb int, took time.Duration) *ProtoPackage {
		return estimatePkg(name, testMarchV3, datasize.ByteSize(gb)*datasize.GB, took) //nolint:gosec
	}
	tests := []struct {
		name     string
		queue    []*ProtoPackage
		deadline time.Time
		want     time.Duration
	}{
		{"builds that fit together overlap",
			[]*ProtoPackage{pkg("a", 20, time.Hour), pkg("b", 20, 30*time.Minute)}, time.Time{}, time.Hour},
		{"builds that don't fit together wait",
			[]*ProtoPackage{pkg("a", 30, time.Hour), pkg("b", 30, 30*time.Minute)}, time.Time{}, 90 * time.Minute},
		{"a later one that fits is let ahead",
			[]*ProtoPackage{pkg("a", 30, time.Hour), pkg("b", 30, 30*time.Minute), pkg("c", 10, time.Hour)},
			time.Time{}, 90 * time.Minute},
		{"one over the limit runs alone",
			[]*ProtoPackage{pkg("a", 10, time.Hour), pkg("b", 70, time.Hour), pkg("c", 10, 2*time.Hour)},
			time.Time{}, 3 * time.Hour},
		{"unknown peaks come last, two at a time",
			[]*ProtoPackage{pkg("a", 0, time.Hour), pkg("b", 0, time.Hour), pkg("c", 0, time.Hour), pkg("d", 1, time.Hour)},
			time.Time{}, 2 * time.Hour},
		{"unknown builds of one package run one by one",
			[]*ProtoPackage{estimatePkg("a", testMarchV2, 0, time.Hour), estimatePkg("a", testMarchV3, 0, time.Hour)},
			time.Time{}, 2 * time.Hour},
		{"builds of one package overlap",
			[]*ProtoPackage{estimatePkg("a", testMarchV2, datasize.GB, time.Hour), estimatePkg("a", testMarchV3, datasize.GB, time.Hour)},
			time.Time{}, time.Hour},
		{"but not for the same march",
			[]*ProtoPackage{pkg("a", 1, time.Hour), pkg("a", 1, time.Hour)}, time.Time{}, 2 * time.Hour},
		{"no record of the package", []*ProtoPackage{pkg("a", 0, 0)}, time.Time{}, unseenBuildTime},
		{"nothing starts past the deadline",
			[]*ProtoPackage{pkg("a", 30, time.Hour), pkg("b", 30, time.Hour)}, now.Add(30 * time.Minute), time.Hour},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			end, builds := newQueueEstimate(tt.queue, tt.deadline).snapshot(now)
			if got := end.Sub(now); got != tt.want {
				t.Errorf("queue ends after %s, want %s", got, tt.want)
			}
			if len(builds) != 0 {
				t.Errorf("%d running builds in a queue that has not started", len(builds))
			}
		})
	}
}

func TestQueueEstimateFollowsBuilds(t *testing.T) { //nolint:paralleltest
	withConf(t, nil)
	conf.Build.MemoryLimit = 50 * datasize.GB

	now := time.Unix(1_792_320_000, 0)
	v2 := estimatePkg("a", testMarchV2, 40*datasize.GB, time.Hour)
	v3 := estimatePkg("a", testMarchV3, 40*datasize.GB, time.Hour)
	v4 := estimatePkg("a", testMarchV4, 40*datasize.GB, time.Hour)
	e := newQueueEstimate([]*ProtoPackage{v2, v3, v4}, time.Time{})
	check := func(step string, at, left time.Duration, running int, expected time.Duration) {
		t.Helper()
		end, builds := e.snapshot(now.Add(at))
		if got := end.Sub(now.Add(at)); got != left {
			t.Errorf("%s: %s left, want %s", step, got, left)
		}
		if len(builds) != running {
			t.Fatalf("%s: %d running builds, want %d", step, len(builds), running)
		}
		if running > 0 && builds[0].Expected != int64(expected.Seconds()) {
			t.Errorf("%s: running build expected to take %ds, want %s", step, builds[0].Expected, expected)
		}
	}

	e.start(v2, now)
	check("running", 20*time.Minute, 160*time.Minute, 1, time.Hour)
	check("overdue", 100*time.Minute, 130*time.Minute, 1, time.Hour)

	// the others are now expected to take as long as v2 did
	e.drop(v2, 2*time.Hour)
	check("one built", 2*time.Hour, 4*time.Hour, 0, 0)
	e.start(v3, now.Add(2*time.Hour))
	check("second running", 3*time.Hour, 3*time.Hour, 1, 2*time.Hour)

	e.drop(v3, 0)
	check("second failed", 3*time.Hour, 2*time.Hour, 0, 0)

	e.drop(v4, 0)
	if end, builds := e.snapshot(now); !end.IsZero() || len(builds) != 0 {
		t.Errorf("empty queue: end %s and %d builds, want neither", end, len(builds))
	}
}

func TestRecordedBuildTime(t *testing.T) { //nolint:paralleltest
	withConf(t, nil)
	conf.Prebuild.MaxBuildTime = "1h"
	long := &ent.DBPackage{BuildDuration: new(int64(5 * 3600))}
	timed := &ent.DBPackage{BuildDuration: new(int64(600)), UTime: new(int64(9000)), STime: new(int64(1000))}
	cpuOnly := &ent.DBPackage{UTime: new(int64(9000)), STime: new(int64(1000))}
	for _, tt := range []struct { //nolint:paralleltest
		name     string
		pkg      ProtoPackage
		min, max time.Duration
	}{
		{"own duration", ProtoPackage{DBPackage: timed}, 10 * time.Minute, 10 * time.Minute},
		{"cpu time", ProtoPackage{DBPackage: cpuOnly}, 28 * time.Minute, 30 * time.Minute},
		{"own cpu time over the stable row", ProtoPackage{DBPackage: cpuOnly, stableRow: timed}, 28 * time.Minute, 30 * time.Minute},
		{"stable row", ProtoPackage{DBPackage: new(ent.DBPackage), stableRow: timed}, 10 * time.Minute, 10 * time.Minute},
		{"no record", ProtoPackage{DBPackage: new(ent.DBPackage)}, 0, 0},
		{"stable past the pre-build limit", ProtoPackage{DBPackage: long}, 5 * time.Hour, 5 * time.Hour},
		{"pre-build past its limit", ProtoPackage{DBPackage: long, level: &level{name: levelTesting}}, time.Hour, time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := recordedBuildTime(&tt.pkg); got < tt.min || got > tt.max {
				t.Errorf("recordedBuildTime() = %s, want %s to %s", got, tt.min, tt.max)
			}
		})
	}
}

func TestCycleReportsQueueEstimate(t *testing.T) { //nolint:paralleltest
	withConf(t, nil)
	conf.Build.MemoryLimit = 50 * datasize.GB

	tracker, _ := newTestCycleTracker()
	get := func() (s cycleSnapshot) {
		t.Helper()
		rec := httptest.NewRecorder()
		tracker.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/cycle", http.NoBody))
		if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	stable := estimatePkg("a", testMarchV3, datasize.GB, time.Hour)
	held := estimatePkg("b", testMarchV3, datasize.GB, 0)
	held.level = &level{name: levelTesting}
	e := newQueueEstimate([]*ProtoPackage{stable, held}, time.Time{})
	now := time.Now()
	e.start(stable, now)
	e.start(held, now)
	tracker.enter(phaseBuilding)
	tracker.follow(e)

	s := get()
	if s.EstimatedEnd != now.Add(time.Hour).Unix() {
		t.Errorf("estimated end %d, want an hour from %d", s.EstimatedEnd, now.Unix())
	}
	want := []cycleBuild{
		{Pkgbase: "a", Repo: "extra-" + testMarchV3, Started: now.Unix(), Expected: 3600},
		{Pkgbase: "b", Repo: "extra-" + testMarchV3, Level: levelTesting, Started: now.Unix()},
	}
	if !slices.Equal(s.Builds, want) {
		t.Errorf("builds %+v, want %+v", s.Builds, want)
	}

	tracker.enter(phasePublishing)
	if s := get(); s.EstimatedEnd != 0 || s.Builds != nil {
		t.Errorf("estimate %d with %d builds outlived the queue", s.EstimatedEnd, len(s.Builds))
	}
}

func TestBuildQueueKeepsEstimate(t *testing.T) { //nolint:paralleltest
	withConf(t, nil)
	conf.Build.MemoryLimit = 50 * datasize.GB

	tracker, _ := newTestCycleTracker()
	b := &BuildManager{
		cycle: tracker, buildingLock: new(sync.RWMutex), buildWG: new(sync.WaitGroup), queueSignal: make(chan struct{}),
	}
	b.metrics.queueSize = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "queue", Help: "test"}, []string{"repo", "status"})

	// a shutdown while the sources are fetched ends the build without a database
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var during cycleSnapshot
	up := testUpstream(t, "", func(context.Context, string, string, string) error {
		during = tracker.snapshot()
		cancel()
		return errors.New("interrupted")
	})

	tooBig := estimatePkg("a", testMarchV3, 60*datasize.GB, time.Hour)
	pkg := estimatePkg("b", testMarchV3, datasize.GB, time.Hour)
	pkg.Version, pkg.State = verOldRel1, &StateInfo{TagVer: verOldRel1}
	if err := b.buildQueue(ctx, []*ProtoPackage{tooBig, pkg}, up, time.Time{}); err != nil {
		t.Fatal(err)
	}

	if len(during.Builds) != 1 || during.Builds[0].Pkgbase != "b" {
		t.Errorf("running builds %+v, want b", during.Builds)
	}
	if left := time.Until(time.Unix(during.EstimatedEnd, 0)); left < 59*time.Minute || left > time.Hour {
		t.Errorf("%s left while b builds, want an hour", left)
	}
	if s := tracker.snapshot(); s.EstimatedEnd != 0 || s.Builds != nil {
		t.Errorf("after the queue: estimated end %d, builds %+v", s.EstimatedEnd, s.Builds)
	}
}
