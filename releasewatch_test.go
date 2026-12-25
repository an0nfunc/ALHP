package main

import (
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v2"
)

const (
	watchFoo     = "libpng"
	watchFooFile = "extra-x86_64/" + watchFoo
	watchBar     = "giflib"
	pngV1        = "1.6.50-1"
	pngV2        = "1.6.50-2"
	pngV3        = "1.6.51-1"
)

// stateRepo is a state.git stand-in whose commits carry chosen authors and
// dates.
type stateRepo struct {
	t   *testing.T
	dir string
}

// newStateRepo creates the repository with a root commit thirty days back and
// one at boundary. Callers must call isolateGit first.
func newStateRepo(t *testing.T, boundary time.Time) *stateRepo {
	t.Helper()

	r := &stateRepo{t: t, dir: t.TempDir()}
	r.git(nil, "init", "-q", "-b", "main")
	r.commit(authorAlice, time.Now().Add(-30*24*time.Hour), map[string]string{
		"README.md":              "state\n",
		"core-x86_64/filesystem": stateLine("filesystem", "2025.10-1"),
	})
	r.commit(authorAlice, boundary, map[string]string{"README.md": "state.git\n"})
	return r
}

func (r *stateRepo) git(env []string, args ...string) {
	r.t.Helper()

	cmd := exec.Command("git", args...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("git %q: %v: %s", args, err, out)
	}
}

// commit writes files, removing those mapped to "", and commits them as author
// at when, which is both the author and the committer date.
func (r *stateRepo) commit(author string, when time.Time, files map[string]string) {
	r.t.Helper()

	for path, content := range files {
		full := filepath.Join(r.dir, path)
		if content == "" {
			if err := os.Remove(full); err != nil {
				r.t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
	date := when.Format(time.RFC3339)
	r.git(nil, "add", "-A")
	r.git([]string{
		"GIT_AUTHOR_NAME=packager", "GIT_AUTHOR_EMAIL=" + author, "GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=packager", "GIT_COMMITTER_EMAIL=" + author, "GIT_COMMITTER_DATE=" + date,
	}, "commit", "-q", "--allow-empty", "-m", "update")
}

func stateLine(pkgbase, pkgver string) string {
	return pkgbase + " " + pkgver + " " + pkgver + " 0123abcd\n"
}

// not parallel: isolateGit sets the environment
func TestStableChanges(t *testing.T) { //nolint:paralleltest
	isolateGit(t)

	r := newStateRepo(t, time.Now().Add(-20*24*time.Hour))
	base := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	at := base.Add

	// before the window: adds what the window then modifies, deletes or moves
	r.commit(authorAlice, at(-5*24*time.Hour), map[string]string{
		"core-any/" + watchBar:     stateLine(watchBar, "1-1"),
		"extra-x86_64/old":         stateLine("old", "1-1"),
		"extra-testing-x86_64/mv1": stateLine("mv1", "1-1"),
	})
	r.commit(authorAlice, at(0), map[string]string{
		watchFooFile:                    stateLine(watchFoo, pngV1),
		"core-any/" + watchBar:          stateLine(watchBar, "1-2"),
		"extra-testing-x86_64/tst":      stateLine("tst", "1-1"),
		"core-staging-any/stg":          stateLine("stg", "1-1"),
		"gnome-unstable-x86_64/gnome42": stateLine("gnome42", "1-1"),
	})
	r.commit(authorBob, at(time.Minute), map[string]string{
		"extra-x86_64/old":         "",
		"extra-testing-x86_64/mv1": "",
		"extra-x86_64/mv1":         stateLine("mv1", "1-1"),
	})
	r.commit(authorAlice, at(2*time.Minute), map[string]string{
		"extra-x86_64/broken": "broken 1-1\n",
		"multilib-x86_64/ok":  stateLine("ok", "1-1"),
	})
	// one author, one date, one state file, twice
	r.commit(authorBob, at(3*time.Minute), map[string]string{watchFooFile: stateLine(watchFoo, pngV2)})
	r.commit(authorBob, at(3*time.Minute), map[string]string{watchFooFile: stateLine(watchFoo, pngV3)})

	got, err := stableChanges(t.Context(), filepath.Join(r.dir, ".git"), "HEAD", base.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	want := []stableChange{
		{Pkgbase: watchBar, Author: authorAlice, When: at(0), PkgVer: "1-2"},
		{Pkgbase: watchFoo, Author: authorAlice, When: at(0), PkgVer: pngV1},
		{Pkgbase: "mv1", Author: authorBob, When: at(time.Minute), PkgVer: "1-1"},
		{Pkgbase: "ok", Author: authorAlice, When: at(2 * time.Minute), PkgVer: "1-1"},
		{Pkgbase: watchFoo, Author: authorBob, When: at(3 * time.Minute), PkgVer: pngV2},
		{Pkgbase: watchFoo, Author: authorBob, When: at(3 * time.Minute), PkgVer: pngV3},
	}
	if !slices.EqualFunc(got, want, func(a, b stableChange) bool {
		return a.Pkgbase == b.Pkgbase && a.Author == b.Author && a.When.Equal(b.When) && a.PkgVer == b.PkgVer
	}) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestStableChangesIgnoresDiffPrefixConfig(t *testing.T) {
	isolateGit(t)
	gitconfig := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(gitconfig, []byte("[diff]\n\tnoprefix = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitconfig)

	r := newStateRepo(t, time.Now().Add(-20*24*time.Hour))
	when := time.Now().Add(-time.Hour).Truncate(time.Second)
	r.commit(authorAlice, when, map[string]string{watchFooFile: stateLine(watchFoo, pngV1)})

	got, err := stableChanges(t.Context(), filepath.Join(r.dir, ".git"), "HEAD", when.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if names := pkgbases(got); !slices.Equal(names, []string{watchFoo}) {
		t.Errorf("with diff.noprefix set got %v, want [%s]", names, watchFoo)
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
	idx.add(setPython, setPython, nil, []string{"glibc"})
	idx.add(setPythonFoo, setPythonFoo, nil, []string{"python>=3.14"})
	return idx
}

// not parallel: isolateGit sets the environment, withWatchConf the config
func TestReleaseWatcherFetch(t *testing.T) { //nolint:paralleltest
	isolateGit(t)

	r := newStateRepo(t, shallowBoundary())
	now := time.Now()
	r.commit(authorAlice, now.Add(-2*time.Hour), map[string]string{
		watchFooFile: stateLine(watchFoo, pngV1),
	})
	withWatchConf(t, "file://"+r.dir)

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
	if got, err := fetched(); err != nil || !slices.Equal(got, []string{watchFoo}) {
		t.Fatalf("after the first fetch: %v, %v", got, err)
	}

	// what a fetch killed at its timeout leaves behind
	for _, lock := range []string{"shallow.lock", watchRef + ".lock"} {
		if err := os.WriteFile(filepath.Join(w.dir, lock), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.commit(authorBob, now.Add(-time.Hour), map[string]string{
		"extra-x86_64/" + watchBar: stateLine(watchBar, "2-1"),
	})
	if err := w.fetch(t.Context()); err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	if got, err := fetched(); err != nil || !slices.Equal(got, []string{watchFoo, watchBar}) {
		t.Fatalf("after the second fetch: %v, %v", got, err)
	}

	conf.StateRepo = filepath.Join(t.TempDir(), "missing")
	if err := w.fetch(t.Context()); err == nil {
		t.Error("fetch from a missing repository succeeded")
	}
	if got, err := fetched(); err != nil || !slices.Equal(got, []string{watchFoo, watchBar}) {
		t.Errorf("after a failed fetch: %v, %v", got, err)
	}
}

// not parallel: isolateGit sets the environment, withWatchConf the config
func TestReleaseWatcherDerive(t *testing.T) { //nolint:paralleltest
	isolateGit(t)

	r := newStateRepo(t, shallowBoundary())
	now := time.Now()
	released := now.Add(-time.Hour)
	r.commit(authorAlice, released, map[string]string{"extra-x86_64/python": stateLine(setPython, "3.14.2-1")})
	r.commit(authorAlice, released.Add(10*time.Second), map[string]string{
		"extra-any/python-foo": stateLine(setPythonFoo, "2.4-1"),
	})
	withWatchConf(t, "file://"+r.dir)

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	if err := w.fetch(t.Context()); err != nil {
		t.Fatal(err)
	}

	idx := pythonIndex()
	if err := w.derive(t.Context(), idx, now); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{setPython: "3.14.2-1", setPythonFoo: "2.4-1"}
	check := func(when string) {
		t.Helper()
		sets := w.currentSets()
		if len(sets) != 1 || len(sets[0].Members) != len(want) ||
			sets[0].Members[setPython] != want[setPython] || sets[0].Members[setPythonFoo] != want[setPythonFoo] {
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
	listings map[string]marchListing
	refuse   []string
	reads    int
	rounds   [][]string
}

func (m *memRepos) io() passIO {
	return passIO{
		read: func(context.Context) map[string]marchListing {
			m.reads++
			out := make(map[string]marchListing, len(m.listings))
			for march, listing := range m.listings {
				out[march] = make(marchListing, len(listing))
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

	known := withdrawal{FullRepo: "extra-" + testMarchV4, Pkgbase: "A"}
	fresh := withdrawal{FullRepo: "extra-" + testMarchV4, Pkgbase: "B"}
	otherRepo := withdrawal{FullRepo: "core-" + testMarchV4, Pkgbase: "A"}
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
	w.sets = []releaseSet{{Members: map[string]string{"A": relTarget, "B": relTarget}}}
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

	v2, v3 := testMarchV2, testMarchV3
	marches := []string{v2, v3}
	extra := func(march, base string) string { return testRepoExt + "-" + march + "/" + base }

	for _, tc := range []struct {
		name          string
		sets          []releaseSet
		listings      map[string]marchListing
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
			listings: map[string]marchListing{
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
			listings: map[string]marchListing{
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
			listings: map[string]marchListing{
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
			listings: map[string]marchListing{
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
			listings: map[string]marchListing{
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
			listings: map[string]marchListing{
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
			listings: map[string]marchListing{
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
			listings: map[string]marchListing{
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

// stagedPackage writes a package whose .PKGINFO names pkgbase, or none when
// pkgbase is empty, into dir.
func stagedPackage(t *testing.T, dir, file, pkgbase string) string {
	t.Helper()

	path := filepath.Join(dir, file)
	// name-version-release-arch
	parts := strings.Split(file, "-")
	pkgname := strings.Join(parts[:len(parts)-3], "-")
	members := []tarMember{{Name: "usr/share/doc/README", Content: []byte("doc\n")}}
	if pkgbase != "" {
		members = []tarMember{{Name: ".PKGINFO", Content: pkginfo(pkgname, pkgbase)}}
	}
	writeTestPackage(t, path, members)
	return path
}

func TestSupersededStaged(t *testing.T) {
	t.Parallel()

	const (
		pyFoo      = "python-foo-1.0-1.1-x86_64.pkg.tar.zst"
		pyFooDebug = "python-foo-debug-1.0-1.1-x86_64.pkg.tar.zst"
		pyqt       = "pyqt"
	)
	target := func(base, ver string) []releaseSet {
		return []releaseSet{{Members: map[string]string{base: ver, setPython: "3.14.1-1"}}}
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
			files:     map[string]string{pyFoo: setPythonFoo, pyFooDebug: setPythonFoo},
			sets:      target(setPythonFoo, "1.0-2"),
			wantDrop:  []string{pyFoo, pyFooDebug},
			wantBases: []string{setPythonFoo},
		},
		{
			name:  "built at the target",
			files: map[string]string{pyFoo: setPythonFoo, pyFooDebug: setPythonFoo},
			sets:  target(setPythonFoo, "1.0-1"),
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
				files = append(files, stagedPackage(t, dir, file, base))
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
	fullRepo := "extra-" + testMarchV4
	dir := filepath.Join(conf.Basedir.Work, waitingDir, fullRepo)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	staged := stagedPackage(t, dir, quux+"-4.2-1.1-x86_64.pkg.tar.zst", quux)

	dropSuperseded(t.Context(), fullRepo, []releaseSet{{Members: map[string]string{quux: "4.2-2"}}}, false)

	if _, err := os.Stat(staged); err != nil {
		t.Errorf("an observing publish removed the staged build: %v", err)
	}
}

// not parallel: withWatchConf mutates the package-level conf
func TestHoldDoesNotBlockReaders(t *testing.T) { //nolint:paralleltest
	withWatchConf(t, "")

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	w.sets = []releaseSet{{Members: map[string]string{"A": relTarget, "B": relTarget}}}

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

// a soname consumer and the provider released with it
const (
	consumer = "bar"
	provider = "libfoo"
)

func TestSoNameKept(t *testing.T) {
	t.Parallel()

	pair := setOf(consumer, provider)
	for _, tc := range []struct {
		name      string
		providers []string
		sets      []releaseSet
		old       []int
		want      bool
	}{
		{"provider in the same entirely old set", []string{provider}, []releaseSet{pair}, []int{0}, true},
		{"set not entirely old", []string{provider}, []releaseSet{pair}, nil, false},
		{"provider not a member", []string{"libother"}, []releaseSet{pair}, []int{0}, false},
		{"provider is the package itself", []string{consumer}, []releaseSet{pair}, []int{0}, false},
		{"second of two sets", []string{provider}, []releaseSet{setOf(consumer, "baz"), pair}, []int{1}, true},
		{"provider only in a set not entirely old", []string{provider}, []releaseSet{setOf(consumer, "baz"), pair}, []int{0}, false},
	} {
		old := make(map[int]struct{})
		for _, i := range tc.old {
			old[i] = struct{}{}
		}
		if got := soNameKept(consumer, tc.providers, tc.sets, old); got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestKeepsSonameUsesPassSets(t *testing.T) {
	t.Parallel()

	idx := newDepIndex()
	idx.add(provider, provider, []string{"libfoo.so=2-64"}, nil)
	idx.add(consumer, consumer, nil, []string{"libfoo.so"})

	w := newReleaseWatcher(t.TempDir())
	w.result = &passResult{
		Sets: []releaseSet{{
			Members: map[string]string{consumer: relTarget, provider: relTarget},
		}},
		EntirelyOld: map[string]map[int]struct{}{testMarchV3: {0: {}}},
	}
	w.sets = []releaseSet{{Members: map[string]string{"zlib": relTarget, "minizip": relTarget}}}

	if !w.keepsSoname(testMarchV3, consumer, []string{provider}, idx) {
		t.Error("the set the pass found entirely old was not used")
	}
	if w.keepsSoname(testMarchV2, consumer, []string{provider}, idx) {
		t.Error("kept in a march the set is not entirely old in")
	}
	if w.keepsSoname(testMarchV3, consumer, []string{provider}, nil) {
		t.Error("kept without an index")
	}
	if newReleaseWatcher(t.TempDir()).keepsSoname(testMarchV3, consumer, []string{provider}, idx) {
		t.Error("kept without a pass result")
	}
}

func TestConfigDistReleaseSets(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(repoFile(t, "config_dist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var c Conf
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	got := c.ReleaseSets
	if got.Mode != releaseModeEnforce || got.Interval != "5m" || got.BurstGap != "2m" || got.Lookback != "336h" {
		t.Errorf("config_dist.yaml release_sets = %+v", got)
	}
}
