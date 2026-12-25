package builder

import (
	"cmp"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Morganamilo/go-srcinfo"
	"somegit.dev/ALHP/ALHP.GO/ent"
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
