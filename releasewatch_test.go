package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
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
// one inside the margin before the default lookback window, which a shallow
// fetch makes the clone's boundary. Callers must have isolated git.
func newStateRepo(t *testing.T) *stateRepo {
	t.Helper()

	r := &stateRepo{t: t, dir: t.TempDir()}
	r.git(nil, "init", "-q", "-b", "main")
	r.commit(authorAlice, time.Now().Add(-30*24*time.Hour), map[string]string{
		"README.md":              "state\n",
		"core-x86_64/filesystem": stateLine("filesystem", "2025.10-1"),
	})
	r.commit(authorAlice, time.Now().Add(-defaultReleaseLookback-watchMargin/2), map[string]string{"README.md": "state.git\n"})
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

// watched points the ref stableChanges reads at the current commit, as a fetch
// into the watcher's clone does.
func (r *stateRepo) watched() string {
	r.t.Helper()

	r.git(nil, "update-ref", watchRef, "HEAD")
	return filepath.Join(r.dir, ".git")
}

func stateLine(pkgbase, pkgver string) string {
	return pkgbase + " " + pkgver + " " + pkgver + " 0123abcd\n"
}

// not parallel: isolateGit sets the environment
func TestStableChanges(t *testing.T) { //nolint:paralleltest
	isolateGit(t)

	r := newStateRepo(t)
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

	got, err := stableChanges(t.Context(), r.watched(), base.Add(-time.Hour))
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

	r := newStateRepo(t)
	when := time.Now().Add(-time.Hour).Truncate(time.Second)
	r.commit(authorAlice, when, map[string]string{watchFooFile: stateLine(watchFoo, pngV1)})

	got, err := stableChanges(t.Context(), r.watched(), when.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if names := pkgbases(got); !slices.Equal(names, []string{watchFoo}) {
		t.Errorf("with diff.noprefix set got %v, want [%s]", names, watchFoo)
	}
}

// withWatchConf installs a config whose state repo is src and whose work dir is
// temporary. Callers must not run in parallel with each other.
func withWatchConf(t *testing.T, src string) {
	t.Helper()

	withConf(t, nil)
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

// not parallel: isolateGit sets the environment, withWatchConf the config
func TestReleaseWatcherFetch(t *testing.T) { //nolint:paralleltest
	isolateGit(t)

	r := newStateRepo(t)
	now := time.Now()
	r.commit(authorAlice, now.Add(-2*time.Hour), map[string]string{watchFooFile: stateLine(watchFoo, pngV1)})
	withWatchConf(t, "file://"+r.dir)

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	// reaches the shallow boundary, which lists every state file as added
	since := now.Add(-20 * 24 * time.Hour)
	if err := w.fetch(t.Context()); err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(w.dir, "shallow")); err != nil {
		t.Errorf("the clone is not shallow: %v", err)
	}
	if got, err := stableChanges(t.Context(), w.dir, since); err != nil || !slices.Equal(pkgbases(got), []string{watchFoo}) {
		t.Fatalf("after the first fetch: %v, %v", pkgbases(got), err)
	}

	// what a fetch killed at its timeout leaves behind
	for _, lock := range []string{"shallow.lock", watchRef + ".lock"} {
		if err := os.WriteFile(filepath.Join(w.dir, lock), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.commit(authorBob, now.Add(-time.Hour), map[string]string{"extra-x86_64/" + watchBar: stateLine(watchBar, "2-1")})
	if err := w.fetch(t.Context()); err != nil {
		t.Fatalf("second fetch: %v", err)
	}
	if got, err := stableChanges(t.Context(), w.dir, since); err != nil || !slices.Equal(pkgbases(got), []string{watchFoo, watchBar}) {
		t.Fatalf("after the second fetch: %v, %v", pkgbases(got), err)
	}

	conf.StateRepo = filepath.Join(t.TempDir(), "missing")
	if err := w.fetch(t.Context()); err == nil {
		t.Error("fetch from a missing repository succeeded")
	}
	if got, err := stableChanges(t.Context(), w.dir, since); err != nil || !slices.Equal(pkgbases(got), []string{watchFoo, watchBar}) {
		t.Errorf("after a failed fetch: %v, %v", pkgbases(got), err)
	}
}

// not parallel: isolateGit sets the environment, withWatchConf the config
func TestReleaseWatcherDerive(t *testing.T) { //nolint:paralleltest
	isolateGit(t)

	r := newStateRepo(t)
	now := time.Now()
	released := now.Add(-time.Hour)
	r.commit(authorAlice, released, map[string]string{"extra-x86_64/python": stateLine(setPython, "3.14.1-1")})
	r.commit(authorAlice, released.Add(10*time.Second), map[string]string{
		"extra-any/python-foo": stateLine(setPythonFoo, "2.4-1"),
	})
	withWatchConf(t, "file://"+r.dir)

	w := newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	if err := w.fetch(t.Context()); err != nil {
		t.Fatal(err)
	}

	idx := testDepIndex()
	if err := w.derive(t.Context(), idx, now); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{setPython: "3.14.1-1", setPythonFoo: "2.4-1"}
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

	if err := w.derive(t.Context(), testDepIndex(), now); err != nil {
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
