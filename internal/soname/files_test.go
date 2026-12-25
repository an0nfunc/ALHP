package soname

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Jguer/go-alpm/v2"
	"github.com/klauspost/compress/zstd"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

const (
	codecGzip = "gz"
	codecZstd = "zst"

	soCmarkGfm13 = "libcmark-gfm.so.0.29.0.gfm.13"

	pkgCmarkGfm  = "cmark-gfm"
	pkgLib32Zlib = "lib32-zlib"
	pkgZstd      = "zstd"
	pkgLibmupdf  = "libmupdf"
	verMupdf     = "1.28.7-2"
	verFoo       = "3-1"
	fileLibfoo   = "usr/lib/libfoo.so.1"
)

// syncEntry is one package as a sync DB lists it.
type syncEntry struct {
	Name     string
	Version  string
	Provides []string
	Depends  []string
	Files    []string
}

func (e *syncEntry) dir() string {
	return e.Name + "-" + e.Version
}

func (e *syncEntry) desc() []byte {
	var b strings.Builder
	b.WriteString("%NAME%\n" + e.Name + "\n\n%VERSION%\n" + e.Version + "\n\n%ARCH%\nx86_64\n\n")
	if len(e.Depends) > 0 {
		b.WriteString("%DEPENDS%\n" + strings.Join(e.Depends, "\n") + "\n\n")
	}
	if len(e.Provides) > 0 {
		b.WriteString("%PROVIDES%\n" + strings.Join(e.Provides, "\n") + "\n\n")
	}
	return []byte(b.String())
}

// writeSyncArchive writes members as a sync DB tarball compressed with codec.
func writeSyncArchive(t *testing.T, path string, members []testkit.TarMember, codec string) {
	t.Helper()

	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = f.Close()
	}()

	var cw io.WriteCloser
	switch codec {
	case codecGzip:
		cw = gzip.NewWriter(f)
	case codecZstd:
		if cw, err = zstd.NewWriter(f); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown codec %q", codec)
	}
	tw := tar.NewWriter(cw)
	for _, m := range members {
		if err := tw.WriteHeader(&tar.Header{Name: m.Name, Mode: 0o644, Size: int64(len(m.Content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(m.Content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cw.Close(); err != nil {
		t.Fatal(err)
	}
}

// writeFilesDB writes entries as a .files DB: desc and files per package.
func writeFilesDB(t *testing.T, path string, entries []syncEntry, codec string) {
	t.Helper()

	members := make([]testkit.TarMember, 0, 2*len(entries))
	for _, e := range entries {
		files := "%FILES%\n" + strings.Join(e.Files, "\n") + "\n"
		members = append(members,
			testkit.TarMember{Name: e.dir() + "/desc", Content: e.desc()},
			testkit.TarMember{Name: e.dir() + "/files", Content: []byte(files)})
	}
	writeSyncArchive(t, path, members, codec)
}

// testSyncIndex lays out a dbpath whose .db and .files agree, opens a handle on
// it and builds the soname index through the production path.
func testSyncIndex(t *testing.T, dbs map[string][]syncEntry) (*alpm.Handle, Index) {
	t.Helper()

	root := t.TempDir()
	dbPath := filepath.Join(root, "db")
	syncDir := filepath.Join(dbPath, "sync")
	if err := os.MkdirAll(syncDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, entries := range dbs {
		members := make([]testkit.TarMember, 0, len(entries))
		for _, e := range entries {
			members = append(members, testkit.TarMember{Name: e.dir() + "/desc", Content: e.desc()})
		}
		writeSyncArchive(t, filepath.Join(syncDir, name+".db"), members, codecGzip)
		writeFilesDB(t, filepath.Join(syncDir, name+".files"), entries, codecGzip)
	}

	h, err := alpm.Initialize(root, dbPath)
	if err != nil {
		t.Fatalf("alpm init: %v", err)
	}
	t.Cleanup(func() {
		_ = h.Release()
	})
	for _, name := range slices.Sorted(maps.Keys(dbs)) {
		if _, err := h.RegisterSyncDB(name, 0); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}

	idx, err := CollectIndex(h, syncDir, "test")
	if err != nil {
		t.Fatalf("CollectIndex: %v", err)
	}
	return h, idx
}

func TestCollectFileSonames(t *testing.T) {
	t.Parallel()

	syncDir := t.TempDir()
	extra := []syncEntry{
		{Name: pkgCmarkGfm, Version: "0.29.0.gfm.13-1", Files: []string{
			"usr/", "usr/lib/", "usr/lib/libcmark-gfm.so", "usr/lib/" + soCmarkGfm13, "usr/include/cmark-gfm.h",
		}},
		{Name: pkgLib32Zlib, Version: "1.3.1-2", Files: []string{"usr/lib32/libz.so.1", "usr/lib32/libz.so.1.3.1"}},
		{Name: pkgZstd, Version: "1:1.5.6-1", Files: []string{"usr/lib/libzstd.so.1", "usr/lib/libzstd.so.1.5.6"}},
		{Name: "python-foo", Version: "2-1", Files: []string{
			"usr/lib/python3.13/site-packages/foo.cpython-313-x86_64-linux-gnu.so", "usr/share/doc/foo.so.notes/",
		}},
	}
	core := []syncEntry{
		{Name: testkit.Glibc, Version: "2.42-1", Files: []string{"usr/lib/libc.so.6", "usr/lib/ld-linux-x86-64.so.2"}},
	}
	writeFilesDB(t, filepath.Join(syncDir, "extra.files"), extra, codecGzip)
	writeFilesDB(t, filepath.Join(syncDir, "core.files"), core, codecZstd)

	files, byPkg, err := collectFileSonames(syncDir, map[string]map[string]string{
		testkit.RepoExtra: {pkgCmarkGfm: "0.29.0.gfm.13-1", pkgLib32Zlib: "1.3.1-2", pkgZstd: "1:1.5.6-1", "python-foo": "2-1"},
		"core":            {testkit.Glibc: "2.42-1"},
	})
	if err != nil {
		t.Fatalf("collectFileSonames: %v", err)
	}

	want := providedSonames{
		{Base: "libcmark-gfm.so", Bits: 64}: {"0.29.0.gfm.13": pkgCmarkGfm},
		{Base: "libz.so", Bits: 32}:         {"1": pkgLib32Zlib, "1.3.1": pkgLib32Zlib},
		{Base: "libzstd.so", Bits: 64}:      {"1": pkgZstd, "1.5.6": pkgZstd},
		{Base: "libc.so", Bits: 64}:         {"6": testkit.Glibc},
		{Base: baseLdLinux, Bits: 64}:       {"2": testkit.Glibc},
	}
	if !maps.EqualFunc(files, want, maps.Equal) {
		t.Errorf("files = %v, want %v", files, want)
	}

	wantByPkg := map[string][]sonameKey{
		pkgCmarkGfm:   {{Base: "libcmark-gfm.so", Bits: 64}},
		pkgLib32Zlib:  {{Base: "libz.so", Bits: 32}},
		pkgZstd:       {{Base: "libzstd.so", Bits: 64}},
		testkit.Glibc: {{Base: baseLdLinux, Bits: 64}, {Base: "libc.so", Bits: 64}},
	}
	if !maps.EqualFunc(byPkg, wantByPkg, slices.Equal) {
		t.Errorf("filesByPkg = %v, want %v", byPkg, wantByPkg)
	}
}

// A .files snapshot that is not the .db snapshot must be refused as a whole,
// per DB: a level handle carries the same pkgname in a testing and a stable DB.
func TestCollectFileSonamesSnapshotMismatch(t *testing.T) {
	t.Parallel()

	syncDir := t.TempDir()
	writeFilesDB(t, filepath.Join(syncDir, "extra.files"), []syncEntry{
		{Name: testkit.Pkgbase, Version: verFoo, Files: []string{fileLibfoo}},
	}, codecGzip)
	writeFilesDB(t, filepath.Join(syncDir, "extra-testing.files"), []syncEntry{
		{Name: testkit.Pkgbase, Version: verFoo, Files: []string{fileLibfoo}},
	}, codecGzip)

	tests := []struct {
		desc       string
		dbVersions map[string]map[string]string
		wantErr    bool
	}{
		{"both in step", map[string]map[string]string{
			testkit.RepoExtra: {testkit.Pkgbase: verFoo}, "extra-testing": {testkit.Pkgbase: verFoo},
		}, false},
		{"testing lags, stable in step", map[string]map[string]string{
			testkit.RepoExtra: {testkit.Pkgbase: verFoo}, "extra-testing": {testkit.Pkgbase: "2-1"},
		}, true},
		{"db carries a package the file list lacks", map[string]map[string]string{
			testkit.RepoExtra: {testkit.Pkgbase: verFoo, "bar": verFoo},
		}, true},
		{"file list carries a package the db lacks", map[string]map[string]string{
			testkit.RepoExtra: {},
		}, true},
		{"no file list for a registered db", map[string]map[string]string{
			testkit.RepoExtra: {testkit.Pkgbase: verFoo}, "core": {},
		}, true},
	}
	for _, tt := range tests {
		_, _, err := collectFileSonames(syncDir, tt.dbVersions)
		if (err != nil) != tt.wantErr {
			t.Errorf("%s: err = %v, want error %v", tt.desc, err, tt.wantErr)
		}
	}
}

// cmark-gfm declares no soname provides, so only its file list shows that a
// mupdf linked against gfm.13 went stale when gfm.14 replaced it.
func TestSonameIndexCmarkGfmRegression(t *testing.T) {
	t.Parallel()

	cmark := func(gfm string) syncEntry {
		return syncEntry{Name: pkgCmarkGfm, Version: "0.29.0.gfm." + gfm + "-1", Depends: []string{testkit.Glibc}, Files: []string{
			"usr/", "usr/lib/", "usr/lib/libcmark-gfm.so", "usr/lib/libcmark-gfm.so.0.29.0.gfm." + gfm,
		}}
	}
	glibc := syncEntry{Name: testkit.Glibc, Version: "2.42-1", Files: []string{"usr/lib/libc.so.6"}}
	libmupdf := syncEntry{Name: pkgLibmupdf, Version: verMupdf, Depends: []string{pkgCmarkGfm, testkit.Glibc}}
	scan := &Scan{
		Needed: map[soname]struct{}{
			{Name: soCmarkGfm13, Bits: 64}: {},
			{Name: soLibc6, Bits: 64}:      {},
		},
		Shipped: map[string]struct{}{},
	}

	_, before := testSyncIndex(t, map[string][]syncEntry{testkit.RepoExtra: {cmark("13"), glibc, libmupdf}})
	if !before.Complete {
		t.Fatal("index built from consistent .db and .files is not complete")
	}
	recorded, marked := before.Baseline(scan)
	if want := []string{"libc.so.6|64", soCmarkGfm13 + "|64"}; !slices.Equal(recorded, want) || !marked {
		t.Fatalf("baseline = %v marked %v, want %v marked", recorded, marked, want)
	}

	h, after := testSyncIndex(t, map[string][]syncEntry{testkit.RepoExtra: {cmark("14"), glibc, libmupdf}})
	if stale := staleRecorded(recorded, after.provided); len(stale) != 1 || stale[0].Needed.Name != soCmarkGfm13 {
		t.Errorf("staleRecorded = %v, want %s", MismatchStrings(stale), soCmarkGfm13)
	}

	scope := make(map[sonameKey]struct{})
	for _, key := range after.filesByPkg[pkgCmarkGfm] {
		scope[key] = struct{}{}
	}
	if stale := staleInScope(scan, scope, after.provided); len(stale) != 1 {
		t.Errorf("staleInScope = %v, want %s", MismatchStrings(stale), soCmarkGfm13)
	}

	stale, err := StaleAgainstDeps(scan, []string{pkgCmarkGfm, testkit.Glibc}, h, after)
	if err != nil {
		t.Fatalf("StaleAgainstDeps: %v", err)
	}
	if len(stale) != 1 || stale[0].Needed.Name != soCmarkGfm13 {
		t.Errorf("StaleAgainstDeps = %v, want %s", MismatchStrings(stale), soCmarkGfm13)
	}
}

// Two packages carrying the same key and version leave only one of them as the
// stored provider; a dependency on the other must still bring the key in scope.
func TestStaleAgainstDepsSharedKey(t *testing.T) {
	t.Parallel()

	h, idx := testSyncIndex(t, map[string][]syncEntry{testkit.RepoExtra: {
		{Name: "jack2", Version: "1.9.22-1", Provides: []string{"libjack.so=0-64"}},
		{Name: "pipewire-jack", Version: "1:1.4.9-1", Provides: []string{"libjack.so=0-64"}},
		{Name: "foo-a", Version: verFoo, Files: []string{fileLibfoo}},
		{Name: "foo-b", Version: verFoo, Files: []string{fileLibfoo}},
	}})

	for _, tt := range []struct {
		base, need string
		pkgs       [2]string
		version    string
	}{
		{"libjack.so", "libjack.so.1", [2]string{"jack2", "pipewire-jack"}, "0"},
		{"libfoo.so", "libfoo.so.2", [2]string{"foo-a", "foo-b"}, "1"},
	} {
		stored := idx.provided[sonameKey{Base: tt.base, Bits: 64}][tt.version]
		other := tt.pkgs[0]
		if stored == other {
			other = tt.pkgs[1]
		}
		scan := &Scan{Needed: map[soname]struct{}{{Name: tt.need, Bits: 64}: {}}, Shipped: map[string]struct{}{}}
		stale, err := StaleAgainstDeps(scan, []string{other}, h, idx)
		if err != nil {
			t.Fatalf("StaleAgainstDeps: %v", err)
		}
		if len(stale) != 1 {
			t.Errorf("%s: dep on %s (stored provider %s) found %v, want one mismatch", tt.need, other, stored,
				MismatchStrings(stale))
		}
	}
}

func TestSplitDepends(t *testing.T) {
	t.Parallel()

	h, _ := testSyncIndex(t, map[string][]syncEntry{testkit.RepoExtra: {
		{Name: pkgLibmupdf, Version: verMupdf, Depends: []string{pkgCmarkGfm, testkit.Glibc}},
		{Name: "mupdf", Version: verMupdf, Depends: []string{pkgLibmupdf, testkit.Glibc}},
		{Name: "mupdf-tools", Version: verMupdf, Depends: []string{pkgLibmupdf, "openssl"}},
	}})
	db, err := h.SyncDBByName(testkit.RepoExtra)
	if err != nil {
		t.Fatal(err)
	}

	got := SplitDepends(db, []string{"mupdf", "mupdf-tools", pkgLibmupdf, "absent"})
	if want := []string{pkgCmarkGfm, testkit.Glibc, pkgLibmupdf, "openssl"}; !slices.Equal(got, want) {
		t.Errorf("SplitDepends = %v, want %v", got, want)
	}
}
