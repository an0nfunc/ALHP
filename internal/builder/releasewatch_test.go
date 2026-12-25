package builder

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"gopkg.in/yaml.v2"
	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/releaseset"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// shallowBoundary lies inside the margin before the default lookback window, so
// a shallow fetch makes a commit there the clone's boundary.
func shallowBoundary() time.Time {
	return time.Now().Add(-defaultReleaseLookback - watchMargin/2)
}

// withWatchConf installs a config whose state repo is src and whose work dir is
// temporary. Callers must not run in parallel with each other.
func withWatchConf(t *testing.T, src string) {
	t.Helper()

	withConf(t)
	conf.StateRepo = src
	conf.Basedir.Work = t.TempDir()
}

// pythonIndex knows python and one package depending on it.
func pythonIndex() *releaseset.DepIndex {
	idx := releaseset.NewDepIndex()
	idx.Add(testkit.Python, testkit.Python, nil, []string{"glibc"})
	idx.Add(testkit.PythonFoo, testkit.PythonFoo, nil, []string{"python>=3.14"})
	return idx
}

// not parallel: testkit.IsolateGit sets the environment, withWatchConf the config
func TestReleaseWatcherFetch(t *testing.T) { //nolint:paralleltest
	testkit.IsolateGit(t)

	r := testkit.NewStateRepo(t, shallowBoundary())
	now := time.Now()
	r.Commit(testkit.AuthorAlice, now.Add(-2*time.Hour), map[string]string{
		testkit.LibpngFile: testkit.StateLine(testkit.Libpng, testkit.LibpngV1),
	})
	withWatchConf(t, "file://"+r.Dir)

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	// reaches the shallow boundary, which lists every state file as added
	since := now.Add(-20 * 24 * time.Hour)
	fetched := func() (bases []string, err error) {
		changes, err := releaseset.Changes(t.Context(), w.dir, watchRef, since)
		for _, c := range changes {
			bases = append(bases, c.Pkgbase)
		}
		return bases, err
	}
	if err := w.fetch(t.Context()); err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(w.dir, "shallow")); err != nil {
		t.Errorf("the clone is not shallow: %v", err)
	}
	if got, err := fetched(); err != nil || !slices.Equal(got, []string{testkit.Libpng}) {
		t.Fatalf("after the first fetch: %v, %v", got, err)
	}

	// what a fetch killed at its timeout leaves behind
	for _, lock := range []string{"shallow.lock", watchRef + ".lock"} {
		if err := os.WriteFile(filepath.Join(w.dir, lock), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.Commit(testkit.AuthorBob, now.Add(-time.Hour), map[string]string{
		"extra-x86_64/" + testkit.Giflib: testkit.StateLine(testkit.Giflib, "2-1"),
	})
	if err := w.fetch(t.Context()); err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	if got, err := fetched(); err != nil || !slices.Equal(got, []string{testkit.Libpng, testkit.Giflib}) {
		t.Fatalf("after the second fetch: %v, %v", got, err)
	}

	conf.StateRepo = filepath.Join(t.TempDir(), "missing")
	if err := w.fetch(t.Context()); err == nil {
		t.Error("fetch from a missing repository succeeded")
	}
	if got, err := fetched(); err != nil || !slices.Equal(got, []string{testkit.Libpng, testkit.Giflib}) {
		t.Errorf("after a failed fetch: %v, %v", got, err)
	}
}

// not parallel: testkit.IsolateGit sets the environment, withWatchConf the config
func TestReleaseWatcherDerive(t *testing.T) { //nolint:paralleltest
	testkit.IsolateGit(t)

	r := testkit.NewStateRepo(t, shallowBoundary())
	now := time.Now()
	released := now.Add(-time.Hour)
	r.Commit(testkit.AuthorAlice, released, map[string]string{"extra-x86_64/python": testkit.StateLine(testkit.Python, "3.14.2-1")})
	r.Commit(testkit.AuthorAlice, released.Add(10*time.Second), map[string]string{
		"extra-any/python-foo": testkit.StateLine(testkit.PythonFoo, "2.4-1"),
	})
	withWatchConf(t, "file://"+r.Dir)

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	if err := w.fetch(t.Context()); err != nil {
		t.Fatal(err)
	}

	idx := pythonIndex()
	if err := w.derive(t.Context(), idx, now); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{testkit.Python: "3.14.2-1", testkit.PythonFoo: "2.4-1"}
	check := func(when string) {
		t.Helper()
		sets := w.currentSets()
		if len(sets) != 1 || len(sets[0].Members) != len(want) ||
			sets[0].Members[testkit.Python] != want[testkit.Python] || sets[0].Members[testkit.PythonFoo] != want[testkit.PythonFoo] {
			t.Fatalf("%s: got %+v, want one set %v", when, sets, want)
		}
	}
	check("first derive")

	reads := w.historyReads
	if err := w.derive(t.Context(), idx, now); err != nil {
		t.Fatal(err)
	}
	if w.historyReads != reads {
		t.Error("an unchanged head and index read the history again")
	}

	if err := w.derive(t.Context(), nil, now); err == nil {
		t.Error("derive without an index succeeded")
	}
	check("derive without an index")

	if err := w.derive(t.Context(), pythonIndex(), now); err != nil {
		t.Fatal(err)
	}
	if w.historyReads == reads {
		t.Error("a new index did not read the history again")
	}

	if err := os.RemoveAll(w.dir); err != nil {
		t.Fatal(err)
	}
	if err := w.derive(t.Context(), releaseset.NewDepIndex(), now); err == nil {
		t.Error("derive without a clone succeeded")
	}
	check("derive without a clone")
}

// not parallel: withWatchConf mutates the package-level conf
func TestReleaseSetsConfig(t *testing.T) { //nolint:paralleltest
	withWatchConf(t, "")

	if got := releaseSetsMode(); got != releaseModeEnforce {
		t.Errorf("default mode %q", got)
	}
	if got := releaseSetsInterval(); got != 5*time.Minute {
		t.Errorf("default interval %s", got)
	}
	if got := releaseSetsBurstGap(); got != 2*time.Minute {
		t.Errorf("default burst gap %s", got)
	}
	if got := releaseSetsLookback(); got != 336*time.Hour {
		t.Errorf("default lookback %s", got)
	}

	conf.ReleaseSets.Interval = "10s"
	if got := releaseSetsInterval(); got != 5*time.Minute {
		t.Errorf("interval below the floor gave %s", got)
	}
	conf.ReleaseSets.Interval = "15m"
	if got := releaseSetsInterval(); got != 15*time.Minute {
		t.Errorf("interval 15m gave %s", got)
	}

	for raw, want := range map[string]string{
		"observ": releaseModeObserve, releaseModeObserve: releaseModeObserve,
		releaseModeOff: releaseModeOff, releaseModeEnforce: releaseModeEnforce,
	} {
		conf.ReleaseSets.Mode = raw
		if got := releaseSetsMode(); got != want {
			t.Errorf("mode %q gave %q, want %q", raw, got, want)
		}
	}
}

func TestPassKeepsResultWhenCanceled(t *testing.T) { //nolint:paralleltest
	withWatchConf(t, "")

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	w.sets = []releaseset.Set{{Members: map[string]string{"A": testkit.VersionTarget, "B": testkit.VersionTarget}}}
	last := &releaseset.PassResult{Sets: w.sets}
	w.result = last

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w.pass(ctx, releaseModeEnforce)

	if w.result != last {
		t.Error("a canceled pass replaced the stored result")
	}
}

// not parallel: withWatchConf mutates the package-level conf
func TestDropSupersededObserving(t *testing.T) { //nolint:paralleltest
	withWatchConf(t, "")

	const quux = "python-quux"
	fullRepo := "extra-" + testkit.MarchV4
	dir := filepath.Join(conf.Basedir.Work, waitingDir, fullRepo)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	staged := testkit.StagedPackage(t, dir, quux+"-4.2-1.1-x86_64.pkg.tar.zst", quux)

	dropSuperseded(t.Context(), fullRepo, []releaseset.Set{{Members: map[string]string{quux: "4.2-2"}}}, false)

	if _, err := os.Stat(staged); err != nil {
		t.Errorf("an observing publish removed the staged build: %v", err)
	}
}

// not parallel: withWatchConf mutates the package-level conf
func TestHoldDoesNotBlockReaders(t *testing.T) { //nolint:paralleltest
	withWatchConf(t, "")

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	w.sets = []releaseset.Set{{Members: map[string]string{"A": testkit.VersionTarget, "B": testkit.VersionTarget}}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		release := w.hold()
		if len(w.currentSets()) != 1 {
			t.Error("currentSets under hold lost the list")
		}
		w.passLocked(t.Context(), releaseModeEnforce)
		release()
		w.hold()()
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("hold blocked currentSets or passLocked")
	}
	if w.result == nil || len(w.result.Sets) != 1 {
		t.Errorf("passLocked stored %+v", w.result)
	}
}

func TestKeepsSonameUsesPassSets(t *testing.T) {
	t.Parallel()

	idx := releaseset.NewDepIndex()
	idx.Add(testkit.Provider, testkit.Provider, []string{"libfoo.so=2-64"}, nil)
	idx.Add(testkit.Consumer, testkit.Consumer, nil, []string{"libfoo.so"})

	w := newReleaseWatcher(t.TempDir())
	w.result = &releaseset.PassResult{
		Sets: []releaseset.Set{{
			Members: map[string]string{testkit.Consumer: testkit.VersionTarget, testkit.Provider: testkit.VersionTarget},
		}},
		EntirelyOld: map[string]map[int]struct{}{testkit.MarchV3: {0: {}}},
	}
	w.sets = []releaseset.Set{{Members: map[string]string{"zlib": testkit.VersionTarget, "minizip": testkit.VersionTarget}}}

	if !w.keepsSoname(testkit.MarchV3, testkit.Consumer, []string{testkit.Provider}, idx) {
		t.Error("the set the pass found entirely old was not used")
	}
	if w.keepsSoname(testkit.MarchV2, testkit.Consumer, []string{testkit.Provider}, idx) {
		t.Error("kept in a march the set is not entirely old in")
	}
	if w.keepsSoname(testkit.MarchV3, testkit.Consumer, []string{testkit.Provider}, nil) {
		t.Error("kept without an index")
	}
	if newReleaseWatcher(t.TempDir()).keepsSoname(testkit.MarchV3, testkit.Consumer, []string{testkit.Provider}, idx) {
		t.Error("kept without a pass result")
	}
}

func TestConfigDistReleaseSets(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(testkit.RepoFile(t, "config_dist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var c config.Conf
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	got := c.ReleaseSets
	if got.Mode != releaseModeEnforce || got.Interval != "5m" || got.BurstGap != "2m" || got.Lookback != "336h" {
		t.Errorf("config_dist.yaml release_sets = %+v", got)
	}
}
