package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Morganamilo/go-srcinfo"
	"github.com/c2h5oh/datasize"
	"github.com/prometheus/client_golang/prometheus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// inRepo is a package as a repository database lists it.
func inRepo(name, base, version, fullRepo string) repodb.Entry {
	return repodb.Entry{
		Name: name, Base: base, Version: version, FullRepo: fullRepo,
		Filename: name + "-" + version + "-x86_64.pkg.tar.zst",
	}
}

// clonedBy returns an upstream client that gets its checkouts from clone and
// tries only once.
func clonedBy(t *testing.T, clone func(ctx context.Context, url, ref, dir string) error) *upstream {
	t.Helper()

	u, err := newUpstream(filepath.Join(t.TempDir(), sourceCacheDir), 0)
	if err != nil {
		t.Fatal(err)
	}
	u.clone = clone
	return u
}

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

func TestStillListed(t *testing.T) {
	t.Parallel()

	repo := testkit.RepoExtra + "-" + testkit.MarchV3
	const mesa = "mesa"
	e := withdrawal{FullRepo: repo, Pkgbase: mesa, Pkgs: []repodb.Entry{
		listed(mesa, mesa, testkit.VersionOld, repo),
		listed("vulkan-radeon", mesa, testkit.VersionOld, repo),
		listed("opencl-mesa", mesa, testkit.VersionOld, repo),
	}}
	listing := []repodb.Entry{
		// still at the classified version
		listed(mesa, mesa, testkit.VersionOld, repo),
		// replaced by a newer build since
		listed("vulkan-radeon", mesa, testkit.VersionNew, repo),
		// opencl-mesa is no longer listed at all; this one belongs to another pkgbase
		listed("opencl-mesa", "mesa-split", testkit.VersionOld, repo),
	}

	got := stillListed(listing, e)
	if len(got) != 1 || got[0].Name != mesa || got[0].Version != testkit.VersionOld {
		t.Errorf("got %+v, want only mesa at %s", got, testkit.VersionOld)
	}
}

func TestWithdrawnFiles(t *testing.T) {
	t.Parallel()

	dir := filepath.Join("/srv", "repo", "extra-"+testkit.MarchV3, "os", "x86_64")
	pkgs := []repodb.Entry{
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
		members []testkit.TarMember
		raw     []byte
		ok      bool
		io      bool // the error is the filesystem's, not the file's
	}{
		{name: "pkgname and pkgver", members: []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: testkit.PkgInfo("nettle", "")}}, ok: true},
		{name: "no .PKGINFO", members: []testkit.TarMember{{Name: "usr/share/doc/README", Content: []byte("doc\n")}}},
		{name: "no pkgver", members: []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: []byte("pkgname = nettle\narch = x86_64\n")}}},
		{name: "no pkgname", members: []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: []byte("pkgver = 3.10-1.1\narch = x86_64\n")}}},
		{name: "random bytes", raw: []byte("not a package")},
		{name: "missing file", io: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), file)
			switch {
			case tc.members != nil:
				testkit.WriteTestPackage(t, path, tc.members)
			case tc.raw != nil:
				if err := os.WriteFile(path, tc.raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := addable(pkgfile.Package(path))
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

	repo := testkit.RepoExtra + "-" + testkit.MarchV3
	const (
		kernelLTS = "linux-lts"
		compiler  = "ldc"
	)
	const newBuild = "linux-1.0-2.1-x86_64.pkg.tar.zst"
	repoFile := func(name string) string {
		return filepath.Join("/srv/repo", repo, "os/x86_64", name)
	}
	for _, tc := range []struct {
		name    string
		listing []repodb.Entry
		file    string
		want    addOutcome
	}{
		{
			name:    "listed",
			listing: []repodb.Entry{inRepo(testkit.Linux, testkit.Linux, testkit.VersionNew, repo)},
			file:    newBuild,
			want:    addListed,
		},
		{
			name:    "nothing of the pkgname listed",
			listing: []repodb.Entry{inRepo("other", "other", testkit.VersionNew, repo)},
			file:    newBuild,
			want:    addMissing,
		},
		{
			name:    "listed at an older version",
			listing: []repodb.Entry{inRepo(testkit.Linux, testkit.Linux, testkit.VersionOld, repo)},
			file:    newBuild,
			want:    addMissing,
		},
		{
			name:    "listed at a newer version",
			listing: []repodb.Entry{inRepo(testkit.Linux, testkit.Linux, testkit.VersionNew, repo)},
			file:    "linux-1.0-1.1-x86_64.pkg.tar.zst",
			want:    addSuperseded,
		},
		{
			name:    "an epoch on the listed side",
			listing: []repodb.Entry{inRepo(compiler, compiler, "1:1.0-1.1", repo)},
			file:    "ldc-2.0-1.1-x86_64.pkg.tar.zst",
			want:    addSuperseded,
		},
		{
			name:    "an epoch on the file side",
			listing: []repodb.Entry{inRepo(compiler, compiler, "2.0-1.1", repo)},
			file:    "ldc-1:1.0-1.1-x86_64.pkg.tar.zst",
			want:    addMissing,
		},
		{
			name:    "an epoch on both sides",
			listing: []repodb.Entry{inRepo(compiler, compiler, "2:1.0-1.1", repo)},
			file:    "ldc-1:9.0-1.1-x86_64.pkg.tar.zst",
			want:    addSuperseded,
		},
		{
			name: "an any file",
			listing: []repodb.Entry{{
				Name: "linux-docs", Base: testkit.Linux, Version: testkit.VersionNew, FullRepo: repo,
				Filename: "linux-docs-1.0-2.1-any.pkg.tar.zst",
			}},
			file: "linux-docs-1.0-2.1-any.pkg.tar.zst",
			want: addListed,
		},
		{
			name: "same version listed under another file name",
			listing: []repodb.Entry{{
				Name: testkit.Linux, Base: testkit.Linux, Version: testkit.VersionNew, FullRepo: repo,
				Filename: "linux-1.0-2.1-any.pkg.tar.zst",
			}},
			file: newBuild,
			want: addSuperseded,
		},
		{
			name:    "a newer pkgname sharing the prefix",
			listing: []repodb.Entry{inRepo(kernelLTS, kernelLTS, testkit.VersionNew, repo)},
			file:    "linux-1.0-1.1-x86_64.pkg.tar.zst",
			want:    addMissing,
		},
		{
			name:    "a newer prefix of the pkgname",
			listing: []repodb.Entry{inRepo(testkit.Linux, testkit.Linux, testkit.VersionNew, repo)},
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

	repo := testkit.RepoExtra + "-" + testkit.MarchV3
	const (
		qt     = "qt6-base"
		qtXcb  = "qt6-xcb-private-headers"
		nettle = "nettle"
	)
	file := func(name string) string {
		return filepath.Join("/srv/repo", repo, "os/x86_64", name+"-"+testkit.VersionNew+"-x86_64.pkg.tar.zst")
	}
	entry := func(id int, name string) *ProtoPackage {
		return &ProtoPackage{DBPackage: &ent.DBPackage{ID: id}, PkgFiles: []string{file(name)}}
	}
	both := []repodb.Entry{
		inRepo(qt, qt, testkit.VersionNew, repo), inRepo(qtXcb, qt, testkit.VersionNew, repo), inRepo(nettle, nettle, testkit.VersionNew, repo),
	}

	for _, tc := range []struct {
		name    string
		listing []repodb.Entry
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

func TestPurgeBase(t *testing.T) {
	t.Parallel()

	const gcc = "gcc"
	for _, tc := range []struct {
		name string
		pkg  *ProtoPackage
		want string
	}{
		{"the row wins", &ProtoPackage{Pkgbase: "gcc-old", DBPackage: &ent.DBPackage{Pkgbase: gcc}}, gcc},
		{"the request without a row", &ProtoPackage{Pkgbase: gcc}, gcc},
		{"neither", &ProtoPackage{PkgFiles: []string{"/r/gcc-1.0-1.1-x86_64.pkg.tar.zst"}}, ""},
	} {
		if got := purgeBase(tc.pkg); got != tc.want {
			t.Errorf("%s: purgeBase() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestPurgeEntries(t *testing.T) {
	t.Parallel()

	repo := testkit.RepoExtra + "-" + testkit.MarchV3
	const (
		baseA = "a"
		aLibs = "a-libs"
		taken = "p"
		loose = "x"
	)
	listing := []repodb.Entry{
		inRepo(baseA, baseA, testkit.VersionOld, repo),
		inRepo(aLibs, baseA, testkit.VersionOld, repo),
		inRepo(taken, "b", testkit.VersionOld, repo),
		inRepo(loose, loose, testkit.VersionNew, repo),
	}
	names := func(pkgs []repodb.Entry) []string {
		out := make([]string, 0, len(pkgs))
		for _, p := range pkgs {
			out = append(out, p.Name)
		}
		return out
	}

	row := &ProtoPackage{DBPackage: &ent.DBPackage{Pkgbase: baseA, Packages: []string{baseA, taken}}}
	if got := names(purgeEntries(row, listing)); !slices.Equal(got, []string{baseA, aLibs}) {
		t.Errorf("row of %s: owned %v, want [%s %s]", baseA, got, baseA, aLibs)
	}

	carried := &ProtoPackage{PkgFiles: []string{filepath.Join("/srv/repo", repo, "os/x86_64", "x-"+testkit.VersionOld+"-x86_64.pkg.tar.zst")}}
	if got := purgeEntries(carried, listing); len(got) != 0 {
		t.Errorf("a carried file owned %v, an entry of another version", got)
	}
	carried.PkgFiles = []string{filepath.Join("/srv/repo", repo, "os/x86_64", "x-"+testkit.VersionNew+"-x86_64.pkg.tar.zst")}
	if got := names(purgeEntries(carried, listing)); !slices.Equal(got, []string{loose}) {
		t.Errorf("a carried file owned %v, want [%s]", got, loose)
	}

	if got := purgeEntries(row, nil); len(got) != 0 {
		t.Errorf("nothing listed: owned %v", got)
	}
}

func TestPurgeNames(t *testing.T) {
	t.Parallel()

	repo := testkit.RepoExtra + "-" + testkit.MarchV3
	const (
		gcc     = "gcc"
		gccLibs = "gcc-libs"
		gccAda  = "gcc-ada"
		gccGo   = "gcc-go"
		gccObjc = "gcc-objc"
	)
	pkg := &ProtoPackage{
		DBPackage: &ent.DBPackage{Packages: []string{gccLibs, gcc}},
		Srcinfo:   &srcinfo.Srcinfo{Packages: []srcinfo.Package{{Pkgname: gcc}, {Pkgname: gccAda}}},
		PkgFiles:  []string{filepath.Join("/srv/repo", repo, "os/x86_64", gccGo+"-"+testkit.VersionOld+"-x86_64.pkg.tar.zst")},
	}
	owned := []repodb.Entry{inRepo(gccAda, gcc, testkit.VersionOld, repo), inRepo(gccObjc, gcc, testkit.VersionOld, repo)}

	want := []string{gcc, gccAda, gccGo, gccLibs, gccObjc}
	if got := purgeNames(pkg, owned); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := purgeNames(&ProtoPackage{}, nil); len(got) != 0 {
		t.Errorf("nothing to go by: got %v", got)
	}
}

func TestFilesOf(t *testing.T) {
	t.Parallel()

	const (
		older = "linux-6.12.1-1.1-x86_64.pkg.tar.zst"
		newer = "linux-6.12.2-1.1-x86_64.pkg.tar.zst"
		docs  = "linux-docs-6.12.2-1.1-any.pkg.tar.zst"
	)
	entries := []string{
		older, older + ".sig", newer, newer + ".sig", docs,
		"linux-lts-6.12.2-1.1-x86_64.pkg.tar.zst", "linux-lts-6.12.2-1.1-x86_64.pkg.tar.zst.sig",
		"extra-x86-64-v3.db", testkit.Linux,
	}

	if got, want := filesOf(entries, []string{testkit.Linux}), []string{older, newer}; !slices.Equal(got, want) {
		t.Errorf("linux: got %v, want %v", got, want)
	}
	if got, want := filesOf(entries, []string{"linux-docs"}), []string{docs}; !slices.Equal(got, want) {
		t.Errorf("linux-docs: got %v, want %v", got, want)
	}
	if got := filesOf(entries, nil); len(got) != 0 {
		t.Errorf("no names: got %v", got)
	}
}

func TestOwnFiles(t *testing.T) {
	t.Parallel()

	const (
		ownBase   = "vim"
		ownFile   = "vim-9.1-1.1-x86_64.pkg.tar.zst"
		otherFile = "vim-runtime-9.1-1.1-x86_64.pkg.tar.zst"
		badFile   = "gvim-9.1-1.1-x86_64.pkg.tar.zst"
	)
	dir := t.TempDir()
	files := []string{
		testkit.StagedPackage(t, dir, ownFile, ownBase),
		testkit.StagedPackage(t, dir, otherFile, "vim-other"),
		testkit.StagedPackage(t, dir, badFile, ""),
	}

	own, unreadable := ownFiles(files, ownBase)
	if !slices.Equal(own, []string{filepath.Join(dir, ownFile)}) {
		t.Errorf("own = %v", own)
	}
	if !slices.Equal(unreadable, []string{filepath.Join(dir, badFile)}) {
		t.Errorf("unreadable = %v", unreadable)
	}
}

func TestForeignFiles(t *testing.T) {
	t.Parallel()

	repo := testkit.RepoExtra + "-" + testkit.MarchV3
	const (
		vim   = "vim"
		other = "gvim"
	)
	ownEntry := inRepo(vim, vim, testkit.VersionOld, repo)
	otherEntry := inRepo(other, "vim-other", testkit.VersionOld, repo)

	for _, tc := range []struct {
		name    string
		listing []repodb.Entry
		owned   []repodb.Entry
		want    []string
	}{
		{"an owned entry protects nothing", []repodb.Entry{ownEntry}, []repodb.Entry{ownEntry}, nil},
		{
			"an entry of another pkgbase protects its file",
			[]repodb.Entry{ownEntry, otherEntry}, []repodb.Entry{ownEntry}, []string{otherEntry.Filename},
		},
		{"an empty listing protects nothing", nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := slices.Sorted(maps.Keys(foreignFiles(tc.listing, tc.owned)))
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStaleDBLock(t *testing.T) {
	t.Parallel()

	const pid = "4242"
	for _, tc := range []struct {
		name    string
		lock    *string
		cmdline *string
		mode    os.FileMode
		want    bool
		wantErr bool
	}{
		{name: "no lock file"},
		{name: "a pid without a process", lock: new(pid + "\n"), want: true},
		{name: "a running repo-add", lock: new(pid + "\n"), cmdline: new("bash\x00/usr/bin/repo-add\x00-s\x00-v\x00x.db.tar.xz\x00")},
		{name: "a running repo-remove", lock: new(pid + "\n"), cmdline: new("/bin/bash\x00/usr/bin/repo-remove\x00x.db.tar.xz\x00")},
		{name: "a recycled pid", lock: new(pid + "\n"), cmdline: new("sleep\x00100\x00"), want: true},
		{name: "an empty lock", lock: new(""), want: true},
		{name: "not a pid", lock: new("abc\n"), want: true},
		{name: "unreadable", lock: new(pid + "\n"), mode: 0o200, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if tc.mode != 0 && os.Geteuid() == 0 {
				t.Skip("root reads any file")
			}
			dir, procRoot := t.TempDir(), t.TempDir()
			lock := filepath.Join(dir, "extra-x86-64-v3.db.tar.xz.lck")
			if tc.lock != nil {
				mode := cmp.Or(tc.mode, 0o600)
				if err := os.WriteFile(lock, []byte(*tc.lock), mode); err != nil {
					t.Fatal(err)
				}
			}
			if tc.cmdline != nil {
				if err := os.MkdirAll(filepath.Join(procRoot, pid), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(procRoot, pid, "cmdline"), []byte(*tc.cmdline), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			stale, err := staleDBLock(lock, procRoot)
			if (err != nil) != tc.wantErr {
				t.Fatalf("staleDBLock() error = %v, want error %t", err, tc.wantErr)
			}
			if stale != tc.want {
				t.Errorf("staleDBLock() = %t, want %t", stale, tc.want)
			}
		})
	}
}

func TestPrebuildSkip(t *testing.T) {
	t.Parallel()

	const limit = time.Hour
	over, equal, under := int64(3601), int64(3600), int64(60)
	tests := []struct {
		name string
		c    prebuildCandidate
		want bool
	}{
		{"nothing against it", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &under, limit: limit}, false},
		{"held elsewhere", prebuildCandidate{heldElsewhere: true, limit: limit}, true},
		{"stable skipped", prebuildCandidate{stableStatus: dbpackage.StatusSkipped, limit: limit}, true},
		{"over the limit", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &over, limit: limit}, true},
		{"at the limit", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &equal, limit: limit}, false},
		{"unknown duration", prebuildCandidate{stableStatus: dbpackage.StatusLatest, limit: limit}, false},
		{"no limit", prebuildCandidate{stableStatus: dbpackage.StatusLatest, stableDuration: &over}, false},
		{"missing stable row", prebuildCandidate{limit: limit}, false},
	}
	for _, tt := range tests {
		reason, skip := tt.c.skip()
		if skip != tt.want {
			t.Errorf("%s: skip = %t (%q)", tt.name, skip, reason)
		}
		if skip && reason == "" {
			t.Errorf("%s: skipped without a reason", tt.name)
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

func TestCycleWait(t *testing.T) {
	t.Parallel()

	const interval = 10 * time.Minute
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		published time.Time
		want      time.Duration
	}{
		{"published just now", now, interval},
		{"half an interval ago", now.Add(-interval / 2), interval / 2},
		{"longer than an interval ago", now.Add(-3 * interval), 0},
	}
	for _, tt := range tests {
		if got := cycleWait(tt.published, now, interval); got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestSliceDeadlines(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name            string
		slice           time.Duration
		generate, build time.Time
	}{
		{"half an hour", 30 * time.Minute, start.Add(15 * time.Minute), start.Add(30 * time.Minute)},
		{"no slice", 0, start, start},
	}
	for _, tt := range tests {
		generate, build := sliceDeadlines(start, tt.slice)
		if !generate.Equal(tt.generate) || !build.Equal(tt.build) {
			t.Errorf("%s: got %s and %s", tt.name, generate, build)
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
	pkg.Version, pkg.State = verOldRel1, &StateInfo{TagVer: verOldRel1}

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

// TestResetStateRepoAfterKilledGit starts from a checkout whose reset or pull was
// killed: a half-written file and a leftover lock.
// not parallel: testkit.IsolateGit sets the environment
func TestResetStateRepoAfterKilledGit(t *testing.T) { //nolint:paralleltest
	for _, lock := range []string{"index.lock", "HEAD.lock", "refs/heads/main.lock", "refs/remotes/origin/main.lock"} { //nolint:paralleltest
		t.Run(lock, func(t *testing.T) {
			testkit.IsolateGit(t)

			src := testkit.NewStateRepo(t, shallowBoundary())
			dir := filepath.Join(t.TempDir(), stateDir)
			if res, err := gitCommand(t.Context(), "", "clone", "--depth=1", "file://"+src.Dir, dir).CombinedOutput(); err != nil {
				t.Fatalf("clone: %v: %s", err, res)
			}

			readme := filepath.Join(dir, "README.md")
			if err := os.WriteFile(readme, []byte("half written"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ".git", lock), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			src.Commit(testkit.AuthorBob, time.Now(), map[string]string{testkit.LibpngFile: testkit.StateLine(testkit.Libpng, testkit.LibpngV1)})

			if err := resetStateRepo(t.Context(), dir); err != nil {
				t.Fatalf("resetStateRepo: %v", err)
			}
			if got, err := os.ReadFile(readme); err != nil || string(got) != "state.git\n" {
				t.Errorf("README.md after the reset = %q, %v", got, err)
			}
			if res, err := gitCommand(t.Context(), dir, "pull").CombinedOutput(); err != nil {
				t.Errorf("pull after the reset: %v: %s", err, res)
			}
			if _, err := os.Stat(filepath.Join(dir, testkit.LibpngFile)); err != nil {
				t.Errorf("the pull did not bring the new commit: %v", err)
			}
		})
	}
}

// TestResetStateRepoDropsUntracked starts from a checkout whose pull was killed
// after it wrote a new file and before it recorded it.
// not parallel: testkit.IsolateGit sets the environment
func TestResetStateRepoDropsUntracked(t *testing.T) { //nolint:paralleltest
	testkit.IsolateGit(t)

	src := testkit.NewStateRepo(t, shallowBoundary())
	dir := filepath.Join(t.TempDir(), stateDir)
	if res, err := gitCommand(t.Context(), "", "clone", "--depth=1", "file://"+src.Dir, dir).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v: %s", err, res)
	}

	want := testkit.StateLine(testkit.Libpng, testkit.LibpngV1)
	src.Commit(testkit.AuthorBob, time.Now(), map[string]string{testkit.LibpngFile: want})
	written := filepath.Join(dir, testkit.LibpngFile)
	if err := os.MkdirAll(filepath.Dir(written), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(written, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := resetStateRepo(t.Context(), dir); err != nil {
		t.Fatalf("resetStateRepo: %v", err)
	}
	if res, err := gitCommand(t.Context(), dir, "pull").CombinedOutput(); err != nil {
		t.Errorf("pull after the reset: %v: %s", err, res)
	}
	if got, err := os.ReadFile(written); err != nil || string(got) != want {
		t.Errorf("%s after the pull = %q, %v, want %q", testkit.LibpngFile, got, err, want)
	}
}
