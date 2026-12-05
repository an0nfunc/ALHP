package main

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/c2h5oh/datasize"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
)

const (
	testPkgbase = "foo"
	testMarchV2 = "x86-64-v2"
	testMarchV3 = "x86-64-v3"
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
			candidate: pkg(testPkgbase, testMarchV3, "extra", profiled),
			want:      false,
		},
		{
			name:      "unrelated pkgbase runs in parallel",
			building:  []*ProtoPackage{pkg("bar", testMarchV3, "extra", profiled)},
			candidate: pkg(testPkgbase, testMarchV3, "extra", profiled),
			want:      false,
		},
		{
			name:      "same pkgbase same march blocked",
			building:  []*ProtoPackage{pkg(testPkgbase, testMarchV3, "extra", profiled)},
			candidate: pkg(testPkgbase, testMarchV3, "extra", profiled),
			want:      true,
		},
		{
			// they share build/<march>/<pkgbase>-<version>, the PKGBUILD
			// increasePkgRel rewrites, and logs/<march>/<pkgbase>.log, none of
			// which are repo-keyed. reachable during a core/extra repo move.
			name:      "same pkgbase same march different repo blocked",
			building:  []*ProtoPackage{pkg(testPkgbase, testMarchV3, "core", profiled)},
			candidate: pkg(testPkgbase, testMarchV3, "extra", profiled),
			want:      true,
		},
		{
			name:      "different march both profiled runs in parallel",
			building:  []*ProtoPackage{pkg(testPkgbase, testMarchV2, "extra", profiled)},
			candidate: pkg(testPkgbase, testMarchV3, "extra", profiled),
			want:      false,
		},
		{
			name:      "different march candidate unprofiled blocked",
			building:  []*ProtoPackage{pkg(testPkgbase, testMarchV2, "extra", profiled)},
			candidate: pkg(testPkgbase, testMarchV3, "extra", nil),
			want:      true,
		},
		{
			// MaxRss is per (pkgbase, march, repository), so a pair can be
			// profiled on one march and not the other
			name:      "different march building side unprofiled blocked",
			building:  []*ProtoPackage{pkg(testPkgbase, testMarchV2, "extra", nil)},
			candidate: pkg(testPkgbase, testMarchV3, "extra", profiled),
			want:      true,
		},
		{
			name:      "different march both unprofiled blocked",
			building:  []*ProtoPackage{pkg(testPkgbase, testMarchV2, "extra", nil)},
			candidate: pkg(testPkgbase, testMarchV3, "extra", nil),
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
	candidate := pkg(testPkgbase, testMarchV3, "extra", profiled)
	sibling := pkg(testPkgbase, testMarchV2, "extra", profiled)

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
		{Pkgbase: testPkgbase, March: testMarchV2, maxRSS: new(int64(1024))},
		{Pkgbase: "bar", March: testMarchV3, maxRSS: new(int64(2048))},
	}

	if got := pkgList2MaxMem(building); got != 3072*datasize.KB {
		t.Errorf("pkgList2MaxMem() = %v, want %v", got, 3072*datasize.KB)
	}

	// Same march, so the first pass returns before any DBPackage read. Guards the
	// promise that the first pass touches no DBPackage: if it did, this panics.
	sameMarch := &ProtoPackage{Pkgbase: testPkgbase, March: testMarchV2}
	if !buildingBlocks(building, sameMarch) {
		t.Error("same pkgbase and march must block without consulting DBPackage")
	}

	// Different march, so the first pass falls through and the second pass has to
	// read the in-flight package's recorded peak. That read must go to the maxRSS
	// snapshot: a regression to b.DBPackage.MaxRss nil-panics here, which is the
	// building-side half of the race and is otherwise untested.
	unprofiled := &ProtoPackage{Pkgbase: testPkgbase, March: testMarchV3}
	candidate := &ProtoPackage{
		Pkgbase:   testPkgbase,
		March:     testMarchV2,
		DBPackage: &ent.DBPackage{MaxRss: new(int64(1024))},
	}
	if !buildingBlocks([]*ProtoPackage{unprofiled}, candidate) {
		t.Error("an unprofiled in-flight build must block a same-pkgbase candidate on another march")
	}
}

func TestSplitFullRepo(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		fullRepo string
		repo     dbpackage.Repository
		march    string
	}{
		{"core-" + testMarchV3, dbpackage.RepositoryCore, testMarchV3},
		{"extra-" + testMarchV2, dbpackage.RepositoryExtra, testMarchV2},
		{"multilib-" + testMarchV4, dbpackage.RepositoryMultilib, testMarchV4},
	} {
		repo, march := splitFullRepo(tc.fullRepo)
		if repo != tc.repo || march != tc.march {
			t.Errorf("splitFullRepo(%q) = %q, %q, want %q, %q", tc.fullRepo, repo, march, tc.repo, tc.march)
		}
		if err := dbpackage.RepositoryValidator(repo); err != nil {
			t.Errorf("splitFullRepo(%q): %v", tc.fullRepo, err)
		}
	}
}

func TestStillListed(t *testing.T) {
	t.Parallel()

	repo := testRepoExt + "-" + testMarchV3
	const mesa = "mesa"
	e := withdrawal{FullRepo: repo, Pkgbase: mesa, Pkgs: []listedPkg{
		listed(mesa, mesa, relOld, repo),
		listed("vulkan-radeon", mesa, relOld, repo),
		listed("opencl-mesa", mesa, relOld, repo),
	}}
	listing := []listedPkg{
		// still at the classified version
		listed(mesa, mesa, relOld, repo),
		// replaced by a newer build since
		listed("vulkan-radeon", mesa, relNew, repo),
		// opencl-mesa is no longer listed at all; this one belongs to another pkgbase
		listed("opencl-mesa", "mesa-split", relOld, repo),
	}

	got := stillListed(listing, e)
	if len(got) != 1 || got[0].Name != mesa || got[0].Version != relOld {
		t.Errorf("got %+v, want only mesa at %s", got, relOld)
	}
}

func TestWithdrawnFiles(t *testing.T) {
	t.Parallel()

	dir := filepath.Join("/srv", "repo", "extra-"+testMarchV3, "os", "x86_64")
	pkgs := []listedPkg{
		// Name and Version disagree with the file on purpose: only Filename counts
		{Name: "something-else", Base: "julia", Version: "9.9-9", Filename: "julia-1:2.0-1.1-x86_64.pkg.tar.zst"},
		{Name: "julia-docs", Base: "julia", Version: "1:2.0-1.1", Filename: "julia-docs-1:2.0-1.1-any.pkg.tar.zst"},
	}

	want := []string{
		filepath.Join(dir, "julia-1:2.0-1.1-x86_64.pkg.tar.zst"),
		filepath.Join(dir, "julia-1:2.0-1.1-x86_64.pkg.tar.zst.sig"),
		filepath.Join(dir, "julia-docs-1:2.0-1.1-any.pkg.tar.zst"),
		filepath.Join(dir, "julia-docs-1:2.0-1.1-any.pkg.tar.zst.sig"),
	}
	if got := withdrawnFiles(dir, pkgs); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestWaitAll(t *testing.T) {
	t.Parallel()

	closed := make(chan struct{})
	close(closed)
	if !waitAll(t.Context(), closed, nil, closed) {
		t.Error("closed and nil channels did not count as done")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result := make(chan bool, 1)
	go func() { result <- waitAll(ctx, closed, make(chan struct{})) }()
	select {
	case ok := <-result:
		if ok {
			t.Error("an open channel counted as done")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("waitAll did not return on a canceled context")
	}
}

func TestAddable(t *testing.T) {
	t.Parallel()

	const file = "nettle-3.10-1.1-x86_64.pkg.tar.zst"
	for _, tc := range []struct {
		name    string
		members []tarMember
		raw     []byte
		ok      bool
		io      bool // the error is the filesystem's, not the file's
	}{
		{name: "pkgname and pkgver", members: []tarMember{{Name: pkginfoName, Content: pkginfo("nettle", "")}}, ok: true},
		{name: "no .PKGINFO", members: []tarMember{{Name: "usr/share/doc/README", Content: []byte("doc\n")}}},
		{name: "no pkgver", members: []tarMember{{Name: pkginfoName, Content: []byte("pkgname = nettle\narch = x86_64\n")}}},
		{name: "no pkgname", members: []tarMember{{Name: pkginfoName, Content: []byte("pkgver = 3.10-1.1\narch = x86_64\n")}}},
		{name: "random bytes", raw: []byte("not a package")},
		{name: "missing file", io: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), file)
			switch {
			case tc.members != nil:
				writeTestPackage(t, path, tc.members)
			case tc.raw != nil:
				if err := os.WriteFile(path, tc.raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := addable(Package(path))
			if (err == nil) != tc.ok {
				t.Errorf("addable() = %v, want ok %t", err, tc.ok)
			}
			if ioFault(err) != tc.io {
				t.Errorf("ioFault(%v) = %t, want %t", err, !tc.io, tc.io)
			}
		})
	}
}

func TestSettleAdded(t *testing.T) {
	t.Parallel()

	repo := testRepoExt + "-" + testMarchV3
	const (
		kernel    = "linux"
		kernelLTS = "linux-lts"
		compiler  = "ldc"
	)
	const newBuild = "linux-1.0-2.1-x86_64.pkg.tar.zst"
	repoFile := func(name string) string {
		return filepath.Join("/srv/repo", repo, "os/x86_64", name)
	}
	for _, tc := range []struct {
		name    string
		listing []listedPkg
		file    string
		want    addOutcome
	}{
		{
			name:    "listed",
			listing: []listedPkg{listed(testPkgLinux, testPkgLinux, relNew, repo)},
			file:    newBuild,
			want:    addListed,
		},
		{
			name:    "nothing of the pkgname listed",
			listing: []listedPkg{listed("other", "other", relNew, repo)},
			file:    newBuild,
			want:    addMissing,
		},
		{
			name:    "listed at an older version",
			listing: []listedPkg{listed(testPkgLinux, testPkgLinux, relOld, repo)},
			file:    newBuild,
			want:    addMissing,
		},
		{
			name:    "listed at a newer version",
			listing: []listedPkg{listed(kernel, kernel, relNew, repo)},
			file:    "linux-1.0-1.1-x86_64.pkg.tar.zst",
			want:    addSuperseded,
		},
		{
			name:    "an epoch on the listed side",
			listing: []listedPkg{listed(compiler, compiler, "1:1.0-1.1", repo)},
			file:    "ldc-2.0-1.1-x86_64.pkg.tar.zst",
			want:    addSuperseded,
		},
		{
			name:    "an epoch on the file side",
			listing: []listedPkg{listed(compiler, compiler, "2.0-1.1", repo)},
			file:    "ldc-1:1.0-1.1-x86_64.pkg.tar.zst",
			want:    addMissing,
		},
		{
			name:    "an epoch on both sides",
			listing: []listedPkg{listed(compiler, compiler, "2:1.0-1.1", repo)},
			file:    "ldc-1:9.0-1.1-x86_64.pkg.tar.zst",
			want:    addSuperseded,
		},
		{
			name: "an any file",
			listing: []listedPkg{{
				Name: "linux-docs", Base: kernel, Version: relNew, FullRepo: repo,
				Filename: "linux-docs-1.0-2.1-any.pkg.tar.zst",
			}},
			file: "linux-docs-1.0-2.1-any.pkg.tar.zst",
			want: addListed,
		},
		{
			name: "same version listed under another file name",
			listing: []listedPkg{{
				Name: testPkgLinux, Base: testPkgLinux, Version: relNew, FullRepo: repo,
				Filename: "linux-1.0-2.1-any.pkg.tar.zst",
			}},
			file: newBuild,
			want: addSuperseded,
		},
		{
			name:    "a newer pkgname sharing the prefix",
			listing: []listedPkg{listed(kernelLTS, kernelLTS, relNew, repo)},
			file:    "linux-1.0-1.1-x86_64.pkg.tar.zst",
			want:    addMissing,
		},
		{
			name:    "a newer prefix of the pkgname",
			listing: []listedPkg{listed(kernel, kernel, relNew, repo)},
			file:    "linux-lts-1.0-1.1-x86_64.pkg.tar.zst",
			want:    addMissing,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := settleAdded(tc.listing, repoFile(tc.file)); got != tc.want {
				t.Errorf("settleAdded(%s) = %d, want %d", tc.file, got, tc.want)
			}
		})
	}
}

func TestRowsListed(t *testing.T) {
	t.Parallel()

	repo := testRepoExt + "-" + testMarchV3
	const (
		qt     = "qt6-base"
		qtXcb  = "qt6-xcb-private-headers"
		nettle = "nettle"
	)
	file := func(name string) string {
		return filepath.Join("/srv/repo", repo, "os/x86_64", name+"-"+relNew+"-x86_64.pkg.tar.zst")
	}
	entry := func(id int, name string) *ProtoPackage {
		return &ProtoPackage{DBPackage: &ent.DBPackage{ID: id}, PkgFiles: []string{file(name)}}
	}
	both := []listedPkg{listed(qt, qt, relNew, repo), listed(qtXcb, qt, relNew, repo), listed(nettle, nettle, relNew, repo)}

	for _, tc := range []struct {
		name    string
		listing []listedPkg
		pkgs    []*ProtoPackage
		want    []int
	}{
		{
			name:    "both files of a row listed",
			listing: both,
			pkgs:    []*ProtoPackage{entry(1, qt), entry(1, qtXcb)},
			want:    []int{1},
		},
		{
			name:    "one file of a row missing",
			listing: both[:1],
			pkgs:    []*ProtoPackage{entry(1, qt), entry(1, qtXcb)},
		},
		{
			name:    "two rows judged separately",
			listing: both[1:],
			pkgs:    []*ProtoPackage{entry(1, qt), entry(1, qtXcb), entry(2, nettle)},
			want:    []int{2},
		},
		{
			name:    "an entry without a row is skipped",
			listing: both,
			pkgs:    []*ProtoPackage{{PkgFiles: []string{file(qt)}}, entry(2, nettle)},
			want:    []int{2},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := slices.Sorted(maps.Keys(rowsListed(tc.listing, tc.pkgs)))
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
