package builder

import (
	"archive/tar"
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// pkgnames and files reused across the cases below
const (
	pkgNix  = "nix"
	fileNix = "nix-2.35.1-2.1-x86_64.pkg.tar.zst"
)

// listedSize is the size of every listed package in the cases below.
const listedSize = 1024

func diskState(files ...string) (diskFiles map[string]int64, diskByName map[string]string) {
	diskFiles = make(map[string]int64, len(files))
	diskByName = make(map[string]string, len(files))
	for _, f := range files {
		diskFiles[f] = listedSize
		diskByName[pkgfile.Package(f).Name()] = f
	}
	return diskFiles, diskByName
}

func TestDiffRepoDB(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		listed     map[string]string
		files      []string
		wantReadd  []string
		wantRemove []string
		// wantOrphans are the removals repoDBHK may re-check against the
		// directory. A removal paired with a re-add must never appear here:
		// re-checking it would strip the pairing and re-break the repair.
		wantOrphans []string
		// sizes are those of files that differ from the listed one
		sizes map[string]int64
	}{
		{
			name:   "db agrees with disk",
			listed: map[string]string{pkgNix: fileNix},
			files:  []string{fileNix},
		},
		{
			// the real extra-x86-64-v2 case: db advertises a deleted file while
			// a newer one sits on disk. Both directions must fire, because
			// repo-add -n/-p would otherwise skip the stale entry.
			name:       "db lists deleted file, newer one on disk",
			listed:     map[string]string{"heaptrack": "heaptrack-1.5.0-9.1-x86_64.pkg.tar.zst"},
			files:      []string{"heaptrack-1.5.0-10.1-x86_64.pkg.tar.zst"},
			wantReadd:  []string{"heaptrack-1.5.0-10.1-x86_64.pkg.tar.zst"},
			wantRemove: []string{"heaptrack"},
		},
		{
			// the real multilib-x86-64-v2 case: package invisible to clients
			name:      "on disk but absent from db",
			listed:    map[string]string{"other": testkit.OtherFile},
			files:     []string{testkit.OtherFile, "cmucl-21e-1.2-x86_64.pkg.tar.zst"},
			wantReadd: []string{"cmucl-21e-1.2-x86_64.pkg.tar.zst"},
		},
		{
			name:        "db entry with no package at all",
			listed:      map[string]string{"gone": "gone-1.0-1.1-x86_64.pkg.tar.zst"},
			files:       []string{testkit.OtherFile},
			wantReadd:   []string{testkit.OtherFile},
			wantRemove:  []string{"gone"},
			wantOrphans: []string{"gone"},
		},
		{
			// a partially applied repo-add leaves the old file in place, so the
			// filename still resolves and only the version reveals the drift
			name:       "db lists older version whose file still exists",
			listed:     map[string]string{pkgNix: fileNix},
			files:      []string{fileNix, "nix-2.35.1-2.2-x86_64.pkg.tar.zst"},
			wantReadd:  []string{"nix-2.35.1-2.2-x86_64.pkg.tar.zst"},
			wantRemove: []string{pkgNix},
		},
		{
			// epoch in the version must not confuse name/version parsing
			name:   "epoch version agrees",
			listed: map[string]string{"ldc": "ldc-3:1.42.0-1.1-x86_64.pkg.tar.zst"},
			files:  []string{"ldc-3:1.42.0-1.1-x86_64.pkg.tar.zst"},
		},
		{
			// repo-add -p refuses the downgrade, so the removal has to be paired
			// or the file is silently ignored and the entry stays broken
			name:        "db lists a newer version whose file is gone",
			listed:      map[string]string{pkgNix: "nix-2.35.1-3.1-x86_64.pkg.tar.zst"},
			files:       []string{fileNix},
			wantReadd:   []string{fileNix},
			wantRemove:  []string{pkgNix},
			wantOrphans: nil,
		},
		{
			// arch-any moved to a concrete arch: same version, different
			// filename, which repo-add -n skips unless the entry is dropped
			name:        "same version under a different filename",
			listed:      map[string]string{"foo": "foo-1.0-1.1-any.pkg.tar.zst"},
			files:       []string{"foo-1.0-1.1-x86_64.pkg.tar.zst"},
			wantReadd:   []string{"foo-1.0-1.1-x86_64.pkg.tar.zst"},
			wantRemove:  []string{"foo"},
			wantOrphans: nil,
		},
		{
			name:       "db lists another size than the file has",
			listed:     map[string]string{pkgNix: fileNix, "other": testkit.OtherFile},
			files:      []string{fileNix, testkit.OtherFile},
			sizes:      map[string]int64{fileNix: listedSize + 1},
			wantReadd:  []string{fileNix},
			wantRemove: []string{pkgNix},
		},
		{
			name:   "size of the file unknown",
			listed: map[string]string{pkgNix: fileNix},
			files:  []string{fileNix},
			sizes:  map[string]int64{fileNix: sizeUnknown},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			diskFiles, diskByName := diskState(tt.files...)
			maps.Copy(diskFiles, tt.sizes)
			listed := make(map[string]repodb.Entry, len(tt.listed))
			for name, file := range tt.listed {
				listed[name] = repodb.Entry{Name: name, Filename: file, Size: listedSize}
			}
			fix, orphans := diffRepoDB("extra-x86-64-v3", listed, diskFiles, diskByName)

			sorted := func(in []string) []string {
				out := slices.Clone(in)
				slices.Sort(out)
				return out
			}

			if got, want := sorted(fix.readd), sorted(tt.wantReadd); !slices.Equal(got, want) {
				t.Errorf("readd = %v, want %v", got, want)
			}
			if got, want := sorted(fix.remove), sorted(tt.wantRemove); !slices.Equal(got, want) {
				t.Errorf("remove = %v, want %v", got, want)
			}
			if got, want := sorted(orphans), sorted(tt.wantOrphans); !slices.Equal(got, want) {
				t.Errorf("orphans = %v, want %v", got, want)
			}
			// a paired removal must not be re-checked, or the pairing is lost
			for _, name := range orphans {
				if _, onDisk := diskByName[name]; onDisk {
					t.Errorf("%s reported as orphan while a file for it exists", name)
				}
			}
		})
	}
}

// withRepoConf points conf at a temporary repo dir. Callers must not run in
// parallel with each other.
func withRepoConf(t *testing.T, repos ...string) {
	t.Helper()

	withConf(t)
	conf.Arch, conf.Repos = "x86_64", repos
	conf.Basedir.Repo = t.TempDir()
}

// writeRepoDB writes a repo database as a plain tar at repoDBPath(fullRepo), with
// one desc member per entry.
func writeRepoDB(t *testing.T, fullRepo string, entries map[string]string) {
	t.Helper()

	var db bytes.Buffer
	tw := tar.NewWriter(&db)
	for _, dir := range slices.Sorted(maps.Keys(entries)) {
		if err := tw.WriteHeader(&tar.Header{Name: dir + "/", Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
			t.Fatal(err)
		}
		desc := entries[dir]
		hdr := &tar.Header{Name: dir + "/desc", Mode: 0o644, Size: int64(len(desc)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(desc)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	writeRepoDBRaw(t, fullRepo, db.Bytes())
}

// writeRepoDBRaw replaces the database of fullRepo with arbitrary content.
func writeRepoDBRaw(t *testing.T, fullRepo string, content []byte) {
	t.Helper()

	path := repoDBPath(fullRepo)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func listingNames(pkgs []repodb.Entry) []string {
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		out = append(out, p.FullRepo+"/"+p.Name)
	}
	slices.Sort(out)
	return out
}

// not parallel: withRepoConf mutates the package-level conf
func TestReadRepoListing(t *testing.T) { //nolint:paralleltest
	const fullRepo = "core-x86-64-v3"
	twoPkgs := map[string]string{
		"nettle-3.10-1.1": testkit.DescEntry("nettle-3.10-1.1-x86_64.pkg.tar.zst", "nettle", "nettle", "3.10-1.1"),
		"gmp-6.3.0-2.1":   testkit.DescEntry("gmp-6.3.0-2.1-x86_64.pkg.tar.zst", "gmp", "gmp", "6.3.0-2.1"),
	}

	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T)
		want    []string
		wantErr bool
	}{
		{name: "no database", setup: func(*testing.T) {}},
		{name: "database without members", setup: func(t *testing.T) {
			t.Helper()
			writeRepoDB(t, fullRepo, nil)
		}},
		{name: "two packages", setup: func(t *testing.T) {
			t.Helper()
			writeRepoDB(t, fullRepo, twoPkgs)
		}, want: []string{fullRepo + "/gmp", fullRepo + "/nettle"}},
		{name: "random bytes", setup: func(t *testing.T) {
			t.Helper()
			writeRepoDBRaw(t, fullRepo, []byte("\x8f\x02this is not an archive of any kind\x00\x17"))
		}, wantErr: true},
		{name: "zero bytes", setup: func(t *testing.T) {
			t.Helper()
			writeRepoDBRaw(t, fullRepo, nil)
		}, wantErr: true},
		{name: "directory in place of the database", setup: func(t *testing.T) {
			t.Helper()
			if err := os.MkdirAll(repoDBPath(fullRepo), 0o755); err != nil {
				t.Fatal(err)
			}
		}, wantErr: true},
	} {
		withRepoConf(t)
		tc.setup(t)

		got, err := readRepoListing(t.Context(), fullRepo)
		switch {
		case tc.wantErr && err == nil:
			t.Errorf("%s: got %+v, want an error", tc.name, got)
		case !tc.wantErr && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case !slices.Equal(listingNames(got), tc.want):
			t.Errorf("%s: got %v, want %v", tc.name, listingNames(got), tc.want)
		}
	}
}

// not parallel: withRepoConf mutates the package-level conf
func TestReadMarchListing(t *testing.T) { //nolint:paralleltest
	const (
		base = "qt6-base"
		core = "core-" + testkit.MarchV3
		ext  = "extra-" + testkit.MarchV3
	)
	splitPkgs := map[string]string{
		"qt6-base-6.10.1-1.1": testkit.DescEntry("qt6-base-6.10.1-1.1-x86_64.pkg.tar.zst", base, base, "6.10.1-1.1"),
		"qt6-xcb-private-headers-6.10.1-1.1": testkit.DescEntry("qt6-xcb-private-headers-6.10.1-1.1-x86_64.pkg.tar.zst",
			"qt6-xcb-private-headers", base, "6.10.1-1.1"),
	}

	for _, tc := range []struct {
		name    string
		dbs     map[string]map[string]string
		corrupt string
		want    []string
	}{
		{
			name: "one repo missing",
			dbs:  map[string]map[string]string{ext: splitPkgs},
			want: []string{ext + "/qt6-base", ext + "/qt6-xcb-private-headers"},
		},
		{
			name: "pkgbase in two repos",
			dbs: map[string]map[string]string{
				core: {"qt6-base-6.10.0-1.1": testkit.DescEntry("qt6-base-6.10.0-1.1-x86_64.pkg.tar.zst", base, base, "6.10.0-1.1")},
				ext:  splitPkgs,
			},
			want: []string{core + "/qt6-base", ext + "/qt6-base", ext + "/qt6-xcb-private-headers"},
		},
		{
			name:    "one repo corrupt",
			dbs:     map[string]map[string]string{core: splitPkgs},
			corrupt: ext,
		},
	} {
		withRepoConf(t, "core", "extra")
		for fullRepo, entries := range tc.dbs {
			writeRepoDB(t, fullRepo, entries)
		}
		if tc.corrupt != "" {
			writeRepoDBRaw(t, tc.corrupt, []byte("\x8f\x02corrupt"))
		}

		got, err := readMarchListing(t.Context(), testkit.MarchV3)
		if tc.corrupt != "" {
			if err == nil {
				t.Errorf("%s: got %v, want an error", tc.name, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if len(got) != 1 {
			t.Errorf("%s: got %v, want one pkgbase", tc.name, got)
		}
		if names := listingNames(got[base]); !slices.Equal(names, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, names, tc.want)
		}
	}
}

// not parallel: conf, db, buildManager and the keyring are shared
func TestRepoDBHKChecksFiles(t *testing.T) { //nolint:paralleltest
	const (
		oldFile = "foo-1.0-1.1-x86_64.pkg.tar.zst"
		newFile = "foo-1.0-2.1-x86_64.pkg.tar.zst"
		kept    = "nettle-1.0-1.1-x86_64.pkg.tar.zst"
	)
	withSigningKey(t)
	row := &ent.DBPackage{
		ID: 1, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase}, Repository: testkit.RepoExtra, March: testkit.MarchV3,
	}

	tests := []struct {
		name    string
		rows    []*ent.DBPackage
		pkgbase string
		harm    func(t *testing.T, path string)
		readd   bool
	}{
		{name: "valid", rows: []*ent.DBPackage{row}, pkgbase: testkit.Pkgbase, readd: true},
		{name: "invalid signature", rows: []*ent.DBPackage{row}, pkgbase: testkit.Pkgbase, harm: breakSignature},
		{name: "other pkgbase", rows: []*ent.DBPackage{row}, pkgbase: "bar"},
		{name: "no row to check against", pkgbase: testkit.Pkgbase},
		{name: "gpg not able to run", rows: []*ent.DBPackage{row}, pkgbase: testkit.Pkgbase, harm: breakGPG},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			_, repoDir, _ := withPublishDirs(t)
			withFakeDB(t, tt.rows...)
			b := withRepoManager(t)
			writeRepoDB(t, publishRepo, map[string]string{
				"foo-1.0-1.1":    testkit.DescEntry(oldFile, testkit.Pkgbase, testkit.Pkgbase, "1.0-1.1"),
				"nettle-1.0-1.1": testkit.DescEntry(kept, "nettle", "nettle", "1.0-1.1"),
			})
			path := signedPackage(t, repoDir, newFile, tt.pkgbase)
			if tt.harm != nil {
				tt.harm(t, path)
			}

			if err := repoDBHK(t.Context(), publishRepo, []string{path, filepath.Join(repoDir, kept)}); err != nil {
				t.Fatal(err)
			}
			close(b.repoFix[publishRepo])
			fix := <-b.repoFix[publishRepo]
			var want repoDBFix
			if tt.readd {
				want = repoDBFix{readd: []string{path}, remove: []string{testkit.Pkgbase}}
			}
			if !slices.Equal(fix.readd, want.readd) || !slices.Equal(fix.remove, want.remove) {
				t.Errorf("got %+v, want %+v", fix, want)
			}
		})
	}
}

// An entry with the right file name but another size is replaced, unless the file is
// the one that is wrong.
//
// not parallel: conf, db, buildManager and the keyring are shared
func TestRepoDBHKComparesSizes(t *testing.T) { //nolint:paralleltest
	const file = "foo-1.0-1.1-x86_64.pkg.tar.zst"
	withSigningKey(t)

	tests := []struct {
		name string
		// grow is added to the size the database lists
		grow  int64
		harm  func(t *testing.T, path string)
		readd bool
	}{
		{name: "same size"},
		{name: "other size", grow: 1, readd: true},
		{name: "other size, file invalid", grow: 1, harm: breakSignature},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			_, repoDir, _ := withPublishDirs(t)
			withFakeDB(t, &ent.DBPackage{
				ID: 1, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase}, Repository: testkit.RepoExtra, March: testkit.MarchV3,
			})
			b := withRepoManager(t)
			path := signedPackage(t, repoDir, file, testkit.Pkgbase)
			if tt.harm != nil {
				tt.harm(t, path)
			}
			desc := strings.Replace(testkit.DescEntry(file, testkit.Pkgbase, testkit.Pkgbase, "1.0-1.1"),
				"%CSIZE%\n1024", "%CSIZE%\n"+strconv.FormatInt(fileSize(path)+tt.grow, 10), 1)
			writeRepoDB(t, publishRepo, map[string]string{"foo-1.0-1.1": desc})

			if err := repoDBHK(t.Context(), publishRepo, []string{path}); err != nil {
				t.Fatal(err)
			}
			close(b.repoFix[publishRepo])
			fix := <-b.repoFix[publishRepo]
			if got := slices.Equal(fix.readd, []string{path}) && slices.Equal(fix.remove, []string{testkit.Pkgbase}); got != tt.readd {
				t.Errorf("got %+v, want it replaced: %t", fix, tt.readd)
			}
			if !tt.readd && len(fix.readd)+len(fix.remove) > 0 {
				t.Errorf("got %+v, want no change", fix)
			}
		})
	}
}
