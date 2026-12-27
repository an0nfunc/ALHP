package builder

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jguer/go-alpm/v2"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// withArchPackages gives alpmHandle an extra repo that carries pkgnames, each its own
// pkgbase. Callers must not run in parallel with each other.
func withArchPackages(t *testing.T, pkgnames ...string) *alpm.Handle {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "sync")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, testkit.RepoExtra+".db"))
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for _, name := range pkgnames {
		desc := fmt.Sprintf("%%NAME%%\n%s\n\n%%BASE%%\n%s\n\n%%VERSION%%\n1.0-1\n\n%%ARCH%%\nx86_64\n\n", name, name)
		hdr := &tar.Header{Name: name + "-1.0-1/desc", Mode: 0o644, Size: int64(len(desc)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(desc)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), f.Close()); err != nil {
		t.Fatal(err)
	}

	h, err := alpm.Initialize(t.TempDir(), filepath.Dir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.RegisterSyncDB(testkit.RepoExtra, 0); err != nil {
		t.Fatal(err)
	}
	prev := alpmHandle
	alpmHandle = h
	t.Cleanup(func() {
		alpmHandle = prev
		_ = h.Release()
	})
	return h
}

// removeFiles deletes what matches pattern in dir.
func removeFiles(t *testing.T, dir, pattern string) {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil || len(files) == 0 {
		t.Fatalf("no files %s: %v", pattern, err)
	}
	for _, file := range files {
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
}

// newHandle returns a handle without sync databases.
func newHandle(t *testing.T) *alpm.Handle {
	t.Helper()

	h, err := alpm.Initialize(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Release() })
	return h
}

// not parallel: conf, db, buildManager and alpmHandle are shared
func TestHousekeepingRemovals(t *testing.T) { //nolint:paralleltest
	const (
		version = "1.0-1.1"
		foo     = testkit.Pkgbase
		split   = "foo-tools"
		bar     = testkit.Consumer
		baz     = "baz"
	)
	// row 1 is a split package
	names := [][]string{{foo, split}, {bar}, {baz}}
	all := []string{foo, split, bar, baz}
	states := []string{foo, bar, baz}

	tests := []struct {
		name string
		// arch are the packages Arch has, state those with a state file
		arch, state []string
		// harm changes the setup
		harm func(t *testing.T, fake *fakeDB, repoDir string)
		// purged are the packages withdrawn, orphans the number of files without a row,
		// deleted the rows deleted
		purged  []string
		orphans int
		// requeued are the rows queued again
		requeued []int
		deleted  []int
	}{
		{name: "nothing left Arch", arch: all, state: states},
		{name: "one left Arch", arch: []string{foo, split, baz}, state: states, purged: []string{bar}, deleted: []int{2}},
		{name: "a split package left Arch", arch: []string{bar, baz}, state: states, purged: []string{foo}, deleted: []int{1}},
		{name: "part of a split package left Arch", arch: []string{foo, bar, baz}, state: states,
			purged: []string{foo}, deleted: []int{1}},
		{name: "sync database empty", state: states},
		{name: "one without files left Arch", arch: []string{foo, split, baz}, state: states,
			harm: func(t *testing.T, fake *fakeDB, repoDir string) {
				t.Helper()
				fake.rows[1].Status, fake.rows[1].RepoVersion = dbpackage.StatusFailed, ""
				if err := os.Remove(filepath.Join(repoDir, "bar-"+version+"-x86_64.pkg.tar.zst")); err != nil {
					t.Fatal(err)
				}
			}, deleted: []int{2}},
		{name: "skipped", arch: all, state: states, harm: func(t *testing.T, fake *fakeDB, _ string) {
			t.Helper()
			fake.rows[1].Status, fake.rows[1].SkipReason = dbpackage.StatusSkipped, "memory limit exceeded"
		}, purged: []string{bar}},
		// says nothing about the version that is published
		{name: "skipped because Arch's next version is invalid", arch: all, state: states, harm: func(t *testing.T, fake *fakeDB, _ string) {
			t.Helper()
			fake.rows[1].Status, fake.rows[1].SkipReason = dbpackage.StatusSkipped, SkipReasonInvalidVersion
		}},
		{name: "one without a state file", arch: all, state: []string{foo, baz}, purged: []string{bar}},
		{name: "state checkout empty", arch: all},
		{name: "state file unreadable", arch: all, state: states, harm: func(t *testing.T, _ *fakeDB, _ string) {
			t.Helper()
			unreadable(t, filepath.Join(conf.Basedir.Work, stateDir, "extra-x86_64", bar))
		}},
		{name: "state file about another package", arch: all, state: states, harm: func(t *testing.T, _ *fakeDB, _ string) {
			t.Helper()
			path := filepath.Join(conf.Basedir.Work, stateDir, "extra-x86_64", bar)
			if err := os.WriteFile(path, []byte(testkit.StateLine(foo, "1.0-1")), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		// one removal per loop, which together are too many
		{name: "one left Arch, another without a state file", arch: []string{foo, split, baz}, state: []string{foo, bar}},
		{name: "a split package lacks a file", arch: all, state: states, harm: func(t *testing.T, _ *fakeDB, repoDir string) {
			t.Helper()
			removeFiles(t, repoDir, split+"-1*")
		}, purged: []string{foo}, requeued: []int{1}},
		{name: "two packages lack their files", arch: all, state: states, harm: func(t *testing.T, _ *fakeDB, repoDir string) {
			t.Helper()
			removeFiles(t, repoDir, "ba*")
		}},
		{name: "repo directory empty", arch: all, state: states, harm: func(t *testing.T, fake *fakeDB, repoDir string) {
			t.Helper()
			removeFiles(t, repoDir, "*")
			// within the limit and to be queued again, if the pass went on
			fake.rows = fake.rows[:2]
			fake.rows[0].RepoVersion = ""
		}},
		{name: "row can't be queued", arch: all, state: states, harm: func(t *testing.T, fake *fakeDB, repoDir string) {
			t.Helper()
			removeFiles(t, repoDir, split+"-1*")
			fake.failAll = errors.New("connection refused")
		}},
		{name: "files of one package without a row", arch: all, state: states, harm: func(t *testing.T, fake *fakeDB, _ string) {
			t.Helper()
			fake.rows = fake.rows[1:]
		}, orphans: 2},
		{name: "package database empty", arch: all, state: states, harm: func(t *testing.T, fake *fakeDB, _ string) {
			t.Helper()
			fake.rows = nil
		}},
		{name: "one left Arch, another without a row", arch: []string{foo, split, baz}, state: states,
			harm: func(t *testing.T, fake *fakeDB, _ string) {
				t.Helper()
				fake.rows = slices.Delete(fake.rows, 2, 3)
			}},
		{name: "blacklisted files without a row", arch: all, state: states, harm: func(t *testing.T, fake *fakeDB, _ string) {
			t.Helper()
			conf.Blacklist.Packages = []string{"*"}
			fake.rows = nil
		}, orphans: 4},
		{name: "all blacklisted", arch: all, state: states, harm: func(t *testing.T, fake *fakeDB, _ string) {
			t.Helper()
			conf.Blacklist.Packages = []string{"ba*"}
			fake.rows = fake.rows[1:]
		}, purged: []string{bar, baz}, orphans: 2, deleted: []int{2, 3}},
		{name: "row can't be deleted", arch: []string{foo, split, baz}, state: states, harm: func(t *testing.T, fake *fakeDB, _ string) {
			t.Helper()
			fake.failAll = errors.New("connection refused")
		}},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			_, repoDir, _ := withPublishDirs(t)
			b := withRepoManager(t)
			withArchPackages(t, tt.arch...)
			rows := make([]*ent.DBPackage, 0, len(names))
			for i, packages := range names {
				rows = append(rows, &ent.DBPackage{
					ID: i + 1, Pkgbase: packages[0], Packages: packages, Repository: testkit.RepoExtra, March: testkit.MarchV3,
					Status: dbpackage.StatusLatest, RepoVersion: version, LastVerified: time.Now(),
				})
				for _, name := range packages {
					testkit.StagedPackage(t, repoDir, name+"-"+version+"-x86_64.pkg.tar.zst", packages[0])
				}
			}
			fake := withFakeDB(t, rows...)
			for _, pkgbase := range tt.state {
				stateFile(t, pkgbase)
			}
			if tt.harm != nil {
				tt.harm(t, fake, repoDir)
			}

			var wg sync.WaitGroup
			wg.Add(1)
			if err := housekeeping(t.Context(), testkit.RepoExtra, testkit.MarchV3, soname.Index{}, &wg); err != nil {
				t.Fatal(err)
			}

			close(b.repoPurge[publishRepo])
			var purged []string
			orphans := 0
			for pkgs := range b.repoPurge[publishRepo] {
				if base := purgeBase(pkgs[0]); base != "" {
					purged = append(purged, base)
				} else {
					orphans += len(pkgs[0].PkgFiles)
				}
			}
			if orphans != tt.orphans {
				t.Errorf("purged %d files without a row, want %d", orphans, tt.orphans)
			}
			slices.Sort(purged)
			if !slices.Equal(purged, tt.purged) {
				t.Errorf("purged %q, want %q", purged, tt.purged)
			}
			var requeued []string
			for _, id := range tt.requeued {
				requeued = append(requeued, fmt.Sprintf(" %d]", id))
			}
			if got := fake.updated(`"repo_version" = NULL`); len(got) != len(requeued) || !slices.EqualFunc(got, requeued, strings.HasSuffix) {
				t.Errorf("queued again %q, want the rows %v", got, tt.requeued)
			}
			if got := fake.updated(`"tag_rev" = NULL`); len(got) != len(requeued) {
				t.Errorf("queued again %q, want the rows %v", got, tt.requeued)
			}
			var deleted []string
			for _, id := range tt.deleted {
				deleted = append(deleted, fmt.Sprintf("[%d]", id))
			}
			got := fake.updated("DELETE FROM")
			if len(got) != len(deleted) || !slices.EqualFunc(got, deleted, strings.HasSuffix) {
				t.Errorf("deleted %q, want the rows %v", got, tt.deleted)
			}
		})
	}
}

func TestRemovalsPlausible(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		// rows and published ones in the repo, and how many of each are to be removed
		rows, published, removed, withdrawn int
		want                                bool
	}{
		{0, 0, 0, 0, true},
		{3, 3, 1, 1, true},
		{3, 3, 2, 2, false},
		{100, 100, 10, 10, true},
		{100, 100, 11, 11, false},
		{100, 20, 10, 2, true},
		{100, 20, 3, 3, false},
		{100, 0, 11, 0, false},
	} {
		var rows []*ent.DBPackage
		for i := range tt.rows {
			row := &ent.DBPackage{ID: i}
			if i < tt.published {
				row.RepoVersion = "1.0-1.1"
			}
			rows = append(rows, row)
		}
		var r removals
		for i := range tt.removed {
			r.add(removal{pkg: &ProtoPackage{DBPackage: &ent.DBPackage{ID: i}}, purge: i < tt.withdrawn})
		}
		if got := r.plausible(rows); got != tt.want {
			t.Errorf("%+v: plausible() = %t", tt, got)
		}
	}
}

// not parallel: conf, db, buildManager and PATH are shared
func TestIsAvailable(t *testing.T) {
	withPublishDirs(t)
	withRepoManager(t)
	h := withArchPackages(t, testkit.Pkgbase)

	known := []string{testkit.Pkgbase}
	tests := []struct {
		name     string
		handle   *alpm.Handle
		packages []string
		// pacsift is what it does for a row without packages
		pacsift  string
		dbErr    error
		canceled bool
		want     bool
		wantErr  bool
	}{
		{name: "known package", handle: h, packages: known, want: true},
		{name: "not in Arch", handle: h, packages: []string{"absent"}},
		{name: "no sync databases", handle: newHandle(t), packages: known, wantErr: true},
		{name: "found by pacsift", handle: h, pacsift: "echo extra/foo", want: true},
		{name: "found with a warning", handle: h, pacsift: "echo 'warning: option /x not known'; echo extra/foo", want: true},
		{name: "not found by pacsift", handle: h, pacsift: "exit 0"},
		{name: "pacsift can't be run", handle: h, pacsift: "exit 1", wantErr: true},
		{name: "pacsift can't read its config", handle: h, pacsift: "echo \"error: reading '/etc/pacman.conf' failed\"", wantErr: true},
		{name: "canceled", handle: h, pacsift: "echo extra/foo", canceled: true, wantErr: true},
		{name: "row can't be updated", handle: h, pacsift: "echo extra/foo", dbErr: errors.New("connection refused"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			row := &ent.DBPackage{ID: 1, Pkgbase: testkit.Pkgbase, Packages: tt.packages, Repository: testkit.RepoExtra, March: testkit.MarchV3}
			fake := withFakeDB(t, row)
			fake.failAll = tt.dbErr
			// for the client of the row
			row, err := db.DBPackage.Get(t.Context(), 1)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "unbuffer"), []byte("#!/bin/sh\n"+tt.pacsift+"\n"), 0o755); err != nil { //nolint:gosec
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			ctx := t.Context()
			if tt.canceled {
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			}

			p := &ProtoPackage{Pkgbase: testkit.Pkgbase, Repo: testkit.RepoExtra, DBPackage: row}
			got, err := p.isAvailable(ctx, tt.handle)
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("isAvailable() = %t, %v, want %t and an error: %t", got, err, tt.want, tt.wantErr)
			}
			if p.DBPackage == nil {
				t.Error("the row is gone")
			}
		})
	}
}
