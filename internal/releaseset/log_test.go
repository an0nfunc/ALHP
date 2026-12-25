package releaseset

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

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

	got, err := Changes(t.Context(), filepath.Join(r.Dir, ".git"), "HEAD", base.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{Pkgbase: testkit.Giflib, Author: testkit.AuthorAlice, When: at(0), PkgVer: "1-2"},
		{Pkgbase: testkit.Libpng, Author: testkit.AuthorAlice, When: at(0), PkgVer: testkit.LibpngV1},
		{Pkgbase: "mv1", Author: testkit.AuthorBob, When: at(time.Minute), PkgVer: "1-1"},
		{Pkgbase: "ok", Author: testkit.AuthorAlice, When: at(2 * time.Minute), PkgVer: "1-1"},
		{Pkgbase: testkit.Libpng, Author: testkit.AuthorBob, When: at(3 * time.Minute), PkgVer: testkit.LibpngV2},
		{Pkgbase: testkit.Libpng, Author: testkit.AuthorBob, When: at(3 * time.Minute), PkgVer: testkit.LibpngV3},
	}
	if !slices.EqualFunc(got, want, func(a, b Change) bool {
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

	got, err := Changes(t.Context(), filepath.Join(r.Dir, ".git"), "HEAD", when.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if names := pkgbases(got); !slices.Equal(names, []string{testkit.Libpng}) {
		t.Errorf("with diff.noprefix set got %v, want [%s]", names, testkit.Libpng)
	}
}

func pkgbases(changes []Change) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		out = append(out, c.Pkgbase)
	}
	return out
}
