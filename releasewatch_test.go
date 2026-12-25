package main

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"gopkg.in/yaml.v2"
	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// not parallel: testkit.IsolateGit sets the environment
func TestStableChanges(t *testing.T) { //nolint:paralleltest
	testkit.IsolateGit(t)

	r := testkit.NewStateRepo(t, time.Now().Add(-20*24*time.Hour))
	base := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	at := base.Add

	// before the window: adds what the window then modifies, deletes or moves
	r.Commit(testkit.AuthorAlice, at(-5*24*time.Hour), map[string]string{
		"core-any/" + testkit.Giflib: testkit.StateLine(testkit.Giflib, "1-1"),
		"extra-x86_64/old":           testkit.StateLine("old", "1-1"),
		"extra-testing-x86_64/mv1":   testkit.StateLine("mv1", "1-1"),
	})
	r.Commit(testkit.AuthorAlice, at(0), map[string]string{
		testkit.LibpngFile:              testkit.StateLine(testkit.Libpng, testkit.LibpngV1),
		"core-any/" + testkit.Giflib:    testkit.StateLine(testkit.Giflib, "1-2"),
		"extra-testing-x86_64/tst":      testkit.StateLine("tst", "1-1"),
		"core-staging-any/stg":          testkit.StateLine("stg", "1-1"),
		"gnome-unstable-x86_64/gnome42": testkit.StateLine("gnome42", "1-1"),
	})
	r.Commit(testkit.AuthorBob, at(time.Minute), map[string]string{
		"extra-x86_64/old":         "",
		"extra-testing-x86_64/mv1": "",
		"extra-x86_64/mv1":         testkit.StateLine("mv1", "1-1"),
	})
	r.Commit(testkit.AuthorAlice, at(2*time.Minute), map[string]string{
		"extra-x86_64/broken": "broken 1-1\n",
		"multilib-x86_64/ok":  testkit.StateLine("ok", "1-1"),
	})
	// one author, one date, one state file, twice
	r.Commit(testkit.AuthorBob, at(3*time.Minute), map[string]string{testkit.LibpngFile: testkit.StateLine(testkit.Libpng, testkit.LibpngV2)})
	r.Commit(testkit.AuthorBob, at(3*time.Minute), map[string]string{testkit.LibpngFile: testkit.StateLine(testkit.Libpng, testkit.LibpngV3)})

	got, err := stableChanges(t.Context(), filepath.Join(r.Dir, ".git"), "HEAD", base.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	want := []stableChange{
		{Pkgbase: testkit.Giflib, Author: testkit.AuthorAlice, When: at(0), PkgVer: "1-2"},
		{Pkgbase: testkit.Libpng, Author: testkit.AuthorAlice, When: at(0), PkgVer: testkit.LibpngV1},
		{Pkgbase: "mv1", Author: testkit.AuthorBob, When: at(time.Minute), PkgVer: "1-1"},
		{Pkgbase: "ok", Author: testkit.AuthorAlice, When: at(2 * time.Minute), PkgVer: "1-1"},
		{Pkgbase: testkit.Libpng, Author: testkit.AuthorBob, When: at(3 * time.Minute), PkgVer: testkit.LibpngV2},
		{Pkgbase: testkit.Libpng, Author: testkit.AuthorBob, When: at(3 * time.Minute), PkgVer: testkit.LibpngV3},
	}
	if !slices.EqualFunc(got, want, func(a, b stableChange) bool {
		return a.Pkgbase == b.Pkgbase && a.Author == b.Author && a.When.Equal(b.When) && a.PkgVer == b.PkgVer
	}) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestStableChangesIgnoresDiffPrefixConfig(t *testing.T) {
	testkit.IsolateGit(t)
	gitconfig := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(gitconfig, []byte("[diff]\n\tnoprefix = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitconfig)

	r := testkit.NewStateRepo(t, time.Now().Add(-20*24*time.Hour))
	when := time.Now().Add(-time.Hour).Truncate(time.Second)
	r.Commit(testkit.AuthorAlice, when, map[string]string{testkit.LibpngFile: testkit.StateLine(testkit.Libpng, testkit.LibpngV1)})

	got, err := stableChanges(t.Context(), filepath.Join(r.Dir, ".git"), "HEAD", when.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if names := pkgbases(got); !slices.Equal(names, []string{testkit.Libpng}) {
		t.Errorf("with diff.noprefix set got %v, want [%s]", names, testkit.Libpng)
	}
}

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

func pkgbases(changes []stableChange) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		out = append(out, c.Pkgbase)
	}
	return out
}

// pythonIndex knows python and one package depending on it.
func pythonIndex() *depIndex {
	idx := newDepIndex()
	idx.add(testkit.Python, testkit.Python, nil, []string{"glibc"})
	idx.add(testkit.PythonFoo, testkit.PythonFoo, nil, []string{"python>=3.14"})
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
		changes, err := stableChanges(t.Context(), w.dir, watchRef, since)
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
	if err := w.derive(t.Context(), newDepIndex(), now); err == nil {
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

// memRepos backs a passIO with listings in memory. Withdrawing removes what is
// asked for, except for the pkgbases in refuse.
type memRepos struct {
	listings map[string]repodb.Listing
	refuse   []string
	reads    int
	rounds   [][]string
}

func (m *memRepos) io() passIO {
	return passIO{
		read: func(context.Context) map[string]repodb.Listing {
			m.reads++
			out := make(map[string]repodb.Listing, len(m.listings))
			for march, listing := range m.listings {
				out[march] = make(repodb.Listing, len(listing))
				for base, pkgs := range listing {
					out[march][base] = slices.Clone(pkgs)
				}
			}
			return out
		},
		withdraw: func(_ context.Context, ws []withdrawal) {
			m.rounds = append(m.rounds, withdrawalKeys(ws))
			for _, w := range ws {
				if !slices.Contains(m.refuse, w.Pkgbase) {
					withdrawFrom(m.listings, w)
				}
			}
		},
	}
}

func TestNewlyWanted(t *testing.T) {
	t.Parallel()

	known := withdrawal{FullRepo: "extra-" + testkit.MarchV4, Pkgbase: "A"}
	fresh := withdrawal{FullRepo: "extra-" + testkit.MarchV4, Pkgbase: "B"}
	otherRepo := withdrawal{FullRepo: "core-" + testkit.MarchV4, Pkgbase: "A"}
	cur := []withdrawal{known, fresh, otherRepo}

	if got := withdrawalKeys(newlyWanted(nil, cur)); len(got) != len(cur) {
		t.Errorf("without a previous pass got %v, want all of them", got)
	}
	prev := &passResult{Wanted: []withdrawal{known}}
	want := withdrawalKeys([]withdrawal{fresh, otherRepo})
	if got := withdrawalKeys(newlyWanted(prev, cur)); !slices.Equal(got, want) {
		t.Errorf("after a pass that wanted %v got %v, want %v", withdrawalKeys(prev.Wanted), got, want)
	}
}

func TestPassKeepsResultWhenCanceled(t *testing.T) { //nolint:paralleltest
	withWatchConf(t, "")

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	w.sets = []releaseSet{{Members: map[string]string{"A": testkit.VersionTarget, "B": testkit.VersionTarget}}}
	last := &passResult{Sets: w.sets}
	w.result = last

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w.pass(ctx, releaseModeEnforce)

	if w.result != last {
		t.Error("a canceled pass replaced the stored result")
	}
}

func TestRunPass(t *testing.T) {
	t.Parallel()

	v2, v3 := testkit.MarchV2, testkit.MarchV3
	marches := []string{v2, v3}
	extra := func(march, base string) string { return testkit.RepoExtra + "-" + march + "/" + base }

	for _, tc := range []struct {
		name          string
		sets          []releaseSet
		listings      map[string]repodb.Listing
		refuse        []string
		enforce       bool
		canceled      bool
		wantRounds    [][]string
		wantReads     int
		wantWithdrawn []string
		wantStuck     []string
		wantWanted    []string
		wantMixed     map[string]int
		wantSettled   map[string]int
		wantOld       map[string][]int
	}{
		{
			name: "nothing mixed",
			sets: []releaseSet{setOf("A", "B")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"A": classOld, "B": classOld}),
			},
			enforce:     true,
			wantReads:   1,
			wantMixed:   map[string]int{v2: 0, v3: 0},
			wantSettled: map[string]int{v2: 1, v3: 0},
			wantOld:     map[string][]int{v3: {0}},
		},
		{
			name: "one round",
			sets: []releaseSet{setOf("A", "B", "C")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"B": classOld, "C": classOld}),
			},
			enforce:       true,
			wantRounds:    [][]string{{extra(v3, "B"), extra(v3, "C")}},
			wantReads:     2,
			wantWithdrawn: []string{extra(v3, "B"), extra(v3, "C")},
			wantMixed:     map[string]int{v2: 0, v3: 0},
			wantSettled:   map[string]int{v2: 1, v3: 1},
		},
		{
			name: "overlapping sets follow up in the same pass",
			sets: []releaseSet{setOf("A", "B"), setOf("B", "C")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"B": classOld, "C": classOld}),
			},
			enforce:       true,
			wantRounds:    [][]string{{extra(v3, "B")}, {extra(v3, "C")}},
			wantReads:     3,
			wantWithdrawn: []string{extra(v3, "B"), extra(v3, "C")},
			wantMixed:     map[string]int{v2: 0, v3: 0},
			wantSettled:   map[string]int{v2: 2, v3: 2},
		},
		{
			name: "a refused withdrawal is not followed up",
			sets: []releaseSet{setOf("A", "B"), setOf("B", "C")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"B": classOld, "C": classOld}),
			},
			refuse:      []string{"B"},
			enforce:     true,
			wantRounds:  [][]string{{extra(v3, "B")}},
			wantReads:   2,
			wantStuck:   []string{extra(v3, "B")},
			wantMixed:   map[string]int{v2: 0, v3: 1},
			wantSettled: map[string]int{v2: 2, v3: 0},
			wantOld:     map[string][]int{v3: {1}},
		},
		{
			name: "one of two refused",
			sets: []releaseSet{setOf("A", "B", "C")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"B": classOld, "C": classOld}),
			},
			refuse:        []string{"C"},
			enforce:       true,
			wantRounds:    [][]string{{extra(v3, "B"), extra(v3, "C")}, {extra(v3, "C")}},
			wantReads:     3,
			wantWithdrawn: []string{extra(v3, "B")},
			wantStuck:     []string{extra(v3, "C")},
			wantMixed:     map[string]int{v2: 0, v3: 1},
			wantSettled:   map[string]int{v2: 1, v3: 0},
		},
		{
			name: "rule 2 follows rule 1",
			sets: []releaseSet{setOf("A", "B")},
			listings: map[string]repodb.Listing{
				v2: listingOf(v2, marchClasses{"A": classOld, "B": classOld}),
				v3: listingOf(v3, marchClasses{"A": classNew, "B": classOld}),
			},
			enforce:       true,
			wantRounds:    [][]string{{extra(v3, "B")}, {extra(v2, "A"), extra(v2, "B")}},
			wantReads:     3,
			wantWithdrawn: []string{extra(v2, "A"), extra(v2, "B"), extra(v3, "B")},
			wantMixed:     map[string]int{v2: 0, v3: 0},
			wantSettled:   map[string]int{v2: 1, v3: 1},
		},
		{
			name: "not enforcing",
			sets: []releaseSet{setOf("A", "B")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"A": classNew, "B": classOld}),
			},
			wantReads:   1,
			wantWanted:  []string{extra(v3, "B")},
			wantMixed:   map[string]int{v2: 0, v3: 1},
			wantSettled: map[string]int{v2: 1, v3: 0},
		},
		{
			name: "canceled",
			sets: []releaseSet{setOf("A", "B")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"A": classNew, "B": classOld}),
			},
			enforce:  true,
			canceled: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := &memRepos{listings: tc.listings, refuse: tc.refuse}
			before := describe(marches, []string{"A", "B", "C"}, tc.listings)
			ctx := t.Context()
			if tc.canceled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			res := runPass(ctx, tc.sets, marches, m.io(), tc.enforce)

			if !slices.EqualFunc(m.rounds, tc.wantRounds, slices.Equal) {
				t.Errorf("rounds %v, want %v", m.rounds, tc.wantRounds)
			}
			if m.reads != tc.wantReads {
				t.Errorf("%d reads, want %d", m.reads, tc.wantReads)
			}
			if got := withdrawalKeys(res.Withdrawn); !slices.Equal(got, tc.wantWithdrawn) {
				t.Errorf("withdrawn %v, want %v", got, tc.wantWithdrawn)
			}
			if got := withdrawalKeys(res.Stuck); !slices.Equal(got, tc.wantStuck) {
				t.Errorf("stuck %v, want %v", got, tc.wantStuck)
			}
			if got := withdrawalKeys(res.Wanted); !slices.Equal(got, tc.wantWanted) {
				t.Errorf("wanted %v, want %v", got, tc.wantWanted)
			}
			if len(res.Sets) != len(tc.sets) || (len(tc.sets) > 0 && &res.Sets[0] != &tc.sets[0]) {
				t.Error("Sets is not the list passed in")
			}
			if !tc.enforce || tc.canceled {
				if after := describe(marches, []string{"A", "B", "C"}, tc.listings); after != before {
					t.Errorf("listing changed from %s to %s", before, after)
				}
			}
			if !maps.Equal(res.Mixed, tc.wantMixed) {
				t.Errorf("mixed %v, want %v", res.Mixed, tc.wantMixed)
			}
			if !maps.Equal(res.Settled, tc.wantSettled) {
				t.Errorf("settled %v, want %v", res.Settled, tc.wantSettled)
			}
			for _, march := range marches {
				got := slices.Sorted(maps.Keys(res.EntirelyOld[march]))
				if !slices.Equal(got, tc.wantOld[march]) {
					t.Errorf("entirely old in %s: %v, want %v", march, got, tc.wantOld[march])
				}
			}
		})
	}
}

func TestSupersededStaged(t *testing.T) {
	t.Parallel()

	const (
		pyFoo      = "python-foo-1.0-1.1-x86_64.pkg.tar.zst"
		pyFooDebug = "python-foo-debug-1.0-1.1-x86_64.pkg.tar.zst"
		pyqt       = "pyqt"
	)
	target := func(base, ver string) []releaseSet {
		return []releaseSet{{Members: map[string]string{base: ver, testkit.Python: "3.14.1-1"}}}
	}

	for _, tc := range []struct {
		name      string
		files     map[string]string // file -> pkgbase in its .PKGINFO
		sets      []releaseSet
		wantDrop  []string
		wantBases []string
	}{
		{
			name:      "built below the target, with its debug package",
			files:     map[string]string{pyFoo: testkit.PythonFoo, pyFooDebug: testkit.PythonFoo},
			sets:      target(testkit.PythonFoo, "1.0-2"),
			wantDrop:  []string{pyFoo, pyFooDebug},
			wantBases: []string{testkit.PythonFoo},
		},
		{
			name:  "built at the target",
			files: map[string]string{pyFoo: testkit.PythonFoo, pyFooDebug: testkit.PythonFoo},
			sets:  target(testkit.PythonFoo, "1.0-1"),
		},
		{
			name: "split package",
			files: map[string]string{
				"pyqt6-1.0-1.1-x86_64.pkg.tar.zst":      pyqt,
				"pyqt6-sip-1.0-1.1-x86_64.pkg.tar.zst":  pyqt,
				"pyqt6-docs-1.0-1.1-any.pkg.tar.zst":    pyqt,
				"unrelated-1.0-1.1-x86_64.pkg.tar.zst":  "unrelated",
				"unreadable-1.0-1.1-x86_64.pkg.tar.zst": "",
			},
			sets: target(pyqt, "1.0-2"),
			wantDrop: []string{
				"pyqt6-1.0-1.1-x86_64.pkg.tar.zst", "pyqt6-docs-1.0-1.1-any.pkg.tar.zst",
				"pyqt6-sip-1.0-1.1-x86_64.pkg.tar.zst",
			},
			wantBases: []string{pyqt},
		},
		{
			name:  "a file without .PKGINFO is left alone",
			files: map[string]string{"pyqt6-1.0-1.1-x86_64.pkg.tar.zst": ""},
			sets:  target("pyqt6", "1.0-2"),
		},
		{
			name:      "epoch below the target",
			files:     map[string]string{"dmd-1:2.0-1.1-x86_64.pkg.tar.zst": "dmd"},
			sets:      target("dmd", "1:2.0-2"),
			wantDrop:  []string{"dmd-1:2.0-1.1-x86_64.pkg.tar.zst"},
			wantBases: []string{"dmd"},
		},
		{
			name:  "epoch above a target without one",
			files: map[string]string{"dmd-1:2.0-1.1-x86_64.pkg.tar.zst": "dmd"},
			sets:  target("dmd", "3.0-1"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			files := make([]string, 0, len(tc.files))
			for file, base := range tc.files {
				files = append(files, testkit.StagedPackage(t, dir, file, base))
			}
			slices.Sort(files)

			drop, bases := supersededStaged(files, tc.sets)
			got := make([]string, 0, len(drop))
			for _, f := range drop {
				got = append(got, filepath.Base(f))
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.wantDrop) {
				t.Errorf("drop %v, want %v", got, tc.wantDrop)
			}
			if !slices.Equal(bases, tc.wantBases) {
				t.Errorf("pkgbases %v, want %v", bases, tc.wantBases)
			}
		})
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

	dropSuperseded(t.Context(), fullRepo, []releaseSet{{Members: map[string]string{quux: "4.2-2"}}}, false)

	if _, err := os.Stat(staged); err != nil {
		t.Errorf("an observing publish removed the staged build: %v", err)
	}
}

// not parallel: withWatchConf mutates the package-level conf
func TestHoldDoesNotBlockReaders(t *testing.T) { //nolint:paralleltest
	withWatchConf(t, "")

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	w.sets = []releaseSet{{Members: map[string]string{"A": testkit.VersionTarget, "B": testkit.VersionTarget}}}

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

func TestSoNameKept(t *testing.T) {
	t.Parallel()

	pair := setOf(testkit.Consumer, testkit.Provider)
	for _, tc := range []struct {
		name      string
		providers []string
		sets      []releaseSet
		old       []int
		want      bool
	}{
		{"provider in the same entirely old set", []string{testkit.Provider}, []releaseSet{pair}, []int{0}, true},
		{"set not entirely old", []string{testkit.Provider}, []releaseSet{pair}, nil, false},
		{"provider not a member", []string{"libother"}, []releaseSet{pair}, []int{0}, false},
		{"provider is the package itself", []string{testkit.Consumer}, []releaseSet{pair}, []int{0}, false},
		{"second of two sets", []string{testkit.Provider}, []releaseSet{setOf(testkit.Consumer, "baz"), pair}, []int{1}, true},
		{"provider only in a set not entirely old", []string{testkit.Provider}, []releaseSet{setOf(testkit.Consumer, "baz"), pair}, []int{0}, false},
	} {
		old := make(map[int]struct{})
		for _, i := range tc.old {
			old[i] = struct{}{}
		}
		if got := soNameKept(testkit.Consumer, tc.providers, tc.sets, old); got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestKeepsSonameUsesPassSets(t *testing.T) {
	t.Parallel()

	idx := newDepIndex()
	idx.add(testkit.Provider, testkit.Provider, []string{"libfoo.so=2-64"}, nil)
	idx.add(testkit.Consumer, testkit.Consumer, nil, []string{"libfoo.so"})

	w := newReleaseWatcher(t.TempDir())
	w.result = &passResult{
		Sets: []releaseSet{{
			Members: map[string]string{testkit.Consumer: testkit.VersionTarget, testkit.Provider: testkit.VersionTarget},
		}},
		EntirelyOld: map[string]map[int]struct{}{testkit.MarchV3: {0: {}}},
	}
	w.sets = []releaseSet{{Members: map[string]string{"zlib": testkit.VersionTarget, "minizip": testkit.VersionTarget}}}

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
