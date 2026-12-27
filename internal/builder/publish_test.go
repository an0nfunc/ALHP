package builder

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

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
			if noVerdict(err) != tc.io {
				t.Errorf("noVerdict(%v) = %t, want %t", err, !tc.io, tc.io)
			}
		})
	}
}

func TestMoveDisposition(t *testing.T) {
	t.Parallel()

	// deliberately no os.IsNotExist case: that predicate belongs to
	// stateDisposition, and asserting it here would pin the conflation the two
	// classifiers exist to keep apart
	tests := []struct {
		name string
		err  error
		want disposition
	}{
		{name: "no error", err: nil, want: dispPublish},
		{name: "not found", err: &ent.NotFoundError{}, want: dispDelete},
		{name: "not singular", err: &ent.NotSingularError{}, want: dispResolve},
		{name: "unclassified", err: errors.New("connection refused"), want: dispKeep},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := moveDisposition(tt.err); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStateDisposition(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want disposition
	}{
		{
			name: "not exist",
			err:  &fs.PathError{Op: "open", Path: "state/foo", Err: syscall.ENOENT},
			want: dispDelete,
		},
		{
			name: "permission denied",
			err:  &fs.PathError{Op: "open", Path: "state/foo", Err: syscall.EACCES},
			want: dispKeep,
		},
		{
			name: "io error",
			err:  &fs.PathError{Op: "read", Path: "state/foo", Err: syscall.EIO},
			want: dispKeep,
		},
		{
			name: "unclassified",
			err:  errors.New("boom"),
			want: dispKeep,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := stateDisposition(tt.err); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

const publishRepo = testkit.RepoExtra + "-" + testkit.MarchV3

// withPublishDirs sets up the repo, work and debug directory of publishRepo and
// returns where its packages are staged, published and where debug ones go.
func withPublishDirs(t *testing.T) (waiting, repoDir, debugDir string) {
	t.Helper()

	withRepoConf(t, testkit.RepoExtra)
	conf.March = []string{testkit.MarchV3}
	conf.Basedir.Work, conf.Basedir.Debug = t.TempDir(), t.TempDir()
	waiting = filepath.Join(conf.Basedir.Work, waitingDir, publishRepo)
	repoDir = filepath.Join(conf.Basedir.Repo, publishRepo, "os", conf.Arch)
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return waiting, repoDir, filepath.Join(conf.Basedir.Debug, testkit.MarchV3)
}

func stateFile(t *testing.T, pkgbase string) {
	t.Helper()

	dir := filepath.Join(conf.Basedir.Work, stateDir, testkit.RepoExtra+"-"+conf.Arch)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, pkgbase), []byte(testkit.StateLine(pkgbase, "1.0-1")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// signedByLostKey signs path with a key that is then gone from the keyring, so gpg
// reaches no verdict.
func signedByLostKey(t *testing.T, path string) {
	t.Helper()

	key := testkit.NewKey(t, "lost", "never")
	testkit.GPG(t, "--yes", "--local-user", key, "--output", path+".sig", "--detach-sign", path)
	testkit.GPG(t, "--yes", "--delete-secret-and-public-key", key)
}

// unreadable has every read of path fail.
func unreadable(t *testing.T, path string) {
	t.Helper()

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

// not parallel: conf, db, buildManager and the keyring are shared
func TestMovePackagesLive(t *testing.T) { //nolint:paralleltest
	const (
		good      = "nettle-1.0-1.1-x86_64.pkg.tar.zst"
		goodDebug = "nettle-debug-1.0-1.1-x86_64.pkg.tar.zst"
		split     = "foo-1.0-1.1-x86_64.pkg.tar.zst"
		splitLib  = "foo-libs-1.0-1.1-x86_64.pkg.tar.zst"
		splitDbg  = "foo-debug-1.0-1.1-x86_64.pkg.tar.zst"
	)
	rows := []*ent.DBPackage{
		{ID: 1, Pkgbase: "nettle", Packages: []string{"nettle"}, Repository: testkit.RepoExtra, March: testkit.MarchV3,
			Status: dbpackage.StatusBuilt, LastVersionBuild: testkit.VersionOld},
		{ID: 2, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase, "foo-libs"}, Repository: testkit.RepoExtra, March: testkit.MarchV3,
			Status: dbpackage.StatusBuilt, LastVersionBuild: testkit.VersionOld},
	}
	resign := func(t *testing.T, dir, file, pkginfo string) {
		t.Helper()
		if err := os.Remove(filepath.Join(dir, file+".sig")); err != nil {
			t.Fatal(err)
		}
		signedArchive(t, dir, file, pkginfo)
	}
	withSigningKey(t)

	tests := []struct {
		name string
		// harm changes the staged files of foo
		harm func(t *testing.T, dir string)
		// row changes the row of foo
		row func(row *ent.DBPackage)
		// refused: nothing of foo is published, and it is queued again
		refused bool
		// fault: the publish ends with an error and everything stays staged
		fault bool
		// kept: foo stays staged, with its files counted by reason
		kept map[string]int
	}{
		{name: "everything valid"},
		{name: "row not built", row: func(row *ent.DBPackage) { row.Status = dbpackage.StatusFailed }, refused: true},
		{name: "last build of another version", row: func(row *ent.DBPackage) { row.LastVersionBuild = "1.0-1.2" }, refused: true},
		{name: "package of the row missing", row: func(row *ent.DBPackage) { row.Packages = append(row.Packages, "foo-docs") },
			refused: true},
		{name: "row not built and a package kept back", harm: func(t *testing.T, dir string) {
			t.Helper()
			unreadable(t, filepath.Join(dir, splitLib))
		}, row: func(row *ent.DBPackage) { row.Status = dbpackage.StatusFailed }, kept: map[string]int{keptReasonUnresolved: 3}},
		{name: "invalid signature", harm: func(t *testing.T, dir string) {
			t.Helper()
			breakSignature(t, filepath.Join(dir, splitLib))
		}, refused: true},
		{name: "missing signature", harm: func(t *testing.T, dir string) {
			t.Helper()
			if err := os.Remove(filepath.Join(dir, splitLib+".sig")); err != nil {
				t.Fatal(err)
			}
		}, refused: true},
		{name: "invalid signature on the debug package", harm: func(t *testing.T, dir string) {
			t.Helper()
			breakSignature(t, filepath.Join(dir, splitDbg))
		}, refused: true},
		{name: "other pkgbase", harm: func(t *testing.T, dir string) {
			t.Helper()
			resign(t, dir, splitLib, "pkgname = foo-libs\npkgbase = bar\npkgver = 1.0-1.1\narch = x86_64\n")
		}, refused: true},
		{name: "other version", harm: func(t *testing.T, dir string) {
			t.Helper()
			resign(t, dir, splitLib, "pkgname = foo-libs\npkgbase = foo\npkgver = 1.0-1.2\narch = x86_64\n")
		}, refused: true},
		{name: "built for another level", harm: func(t *testing.T, dir string) {
			t.Helper()
			resign(t, dir, splitLib, "pkgname = foo-libs\npkgbase = foo\npkgver = 1.0-1.1\narch = x86_64\npackager = ALHP x86-64-v2 <a@b>\n")
		}, refused: true},
		{name: "repo-add would reject it", harm: func(t *testing.T, dir string) {
			t.Helper()
			resign(t, dir, splitLib, "pkgbase = foo\n")
		}, refused: true},
		{name: "unreadable debug package", harm: func(t *testing.T, dir string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, splitDbg), []byte("text"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, refused: true},
		// opens, and fails on the first read
		{name: "signature file unreadable", harm: func(t *testing.T, dir string) {
			t.Helper()
			if err := os.Remove(filepath.Join(dir, splitLib+".sig")); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, splitLib+".sig"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, fault: true},
		// signed by a key gpg does not have
		{name: "no verdict", harm: func(t *testing.T, dir string) {
			t.Helper()
			signedByLostKey(t, filepath.Join(dir, splitLib))
		}, kept: map[string]int{keptReasonUnchecked: 3}},
		{name: "key makepkg did not write so far", harm: func(t *testing.T, dir string) {
			t.Helper()
			resign(t, dir, splitLib, "pkgname = foo-libs\npkgbase = foo\npkgver = 1.0-1.1\nnewkey = 1\n")
		}, kept: map[string]int{keptReasonUnchecked: 3}},
		{name: "package kept back", harm: func(t *testing.T, dir string) {
			t.Helper()
			unreadable(t, filepath.Join(dir, splitLib))
		}, kept: map[string]int{keptReasonUnresolved: 3}},
		{name: "debug package kept back", harm: func(t *testing.T, dir string) {
			t.Helper()
			unreadable(t, filepath.Join(dir, splitDbg))
		}, kept: map[string]int{keptReasonUnresolved: 3}},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			waiting, repoDir, debugDir := withPublishDirs(t)
			conf.March = []string{testkit.MarchV2, testkit.MarchV3}
			foo := *rows[1]
			foo.Packages = slices.Clone(foo.Packages)
			if tt.row != nil {
				tt.row(&foo)
			}
			fake, b := withFakeDB(t, rows[0], &foo), withRepoManager(t)
			stateFile(t, "nettle")
			stateFile(t, testkit.Pkgbase)
			signedPackage(t, waiting, good, "nettle")
			signedPackage(t, waiting, goodDebug, "nettle", "xdata = pkgtype=debug")
			signedPackage(t, waiting, split, testkit.Pkgbase)
			signedPackage(t, waiting, splitLib, testkit.Pkgbase)
			signedPackage(t, waiting, splitDbg, testkit.Pkgbase, "xdata = pkgtype=debug")
			if tt.harm != nil {
				tt.harm(t, waiting)
			}
			for _, leftover := range []string{good + partSuffix, "gone-1-1-any.pkg.tar.zst" + partSuffix + ".sig"} {
				if err := os.WriteFile(filepath.Join(repoDir, leftover), []byte("cut off"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before := dirNames(t, waiting)

			_, err := movePackagesLive(t.Context(), publishRepo)
			if (err != nil) != tt.fault {
				t.Fatalf("movePackagesLive() = %v, want error %t", err, tt.fault)
			}

			staged, published, debug := before, []string{}, []string{}
			switch {
			case tt.fault:
			case tt.refused:
				staged, published, debug = withSig(good), withSig(good), withSig(goodDebug)
			case tt.kept != nil:
				staged = withSig(good, split, splitLib, splitDbg)
				published, debug = withSig(good), withSig(goodDebug)
			default:
				staged = withSig(good, split, splitLib)
				published, debug = staged, withSig(goodDebug, splitDbg)
			}
			for _, dir := range []struct {
				name, path string
				want       []string
			}{{"staged", waiting, staged}, {"published", repoDir, published}, {"debug", debugDir, debug}} {
				if got := dirNames(t, dir.path); !slices.Equal(got, dir.want) {
					t.Errorf("%s: got %v, want %v", dir.name, got, dir.want)
				}
			}
			if got := len(fake.updated(`"tag_rev" = NULL`, "queued", testkit.Pkgbase)) == 1; got != tt.refused {
				t.Errorf("foo queued again: %t, want %t (%v)", got, tt.refused, fake.updates)
			}
			for _, reason := range []string{keptReasonUnresolved, keptReasonState, keptReasonUnchecked} {
				if n := testutil.ToFloat64(b.metrics.waitingUnmovable.WithLabelValues(publishRepo, reason)); int(n) != tt.kept[reason] {
					t.Errorf("%v files kept as %s, want %d", n, reason, tt.kept[reason])
				}
			}
			if tt.fault {
				return
			}
			added := make([]string, 0, len(published))
			for _, pkg := range (<-b.repoAdd[publishRepo]).pkgs {
				added = append(added, filepath.Base(pkg.PkgFiles[0]))
			}
			slices.Sort(added)
			if !slices.Equal(withSig(added...), published) {
				t.Errorf("queued %v for repo-add, published %v", added, published)
			}
		})
	}
}

// A file that repo-add would reject and two rows claim has no known owner. Left
// staged, it would have both rows count as built for good.
//
// not parallel: the keyring, db and buildManager are shared
func TestMovePackagesLiveUnattributed(t *testing.T) { //nolint:paralleltest
	const lib = "foo-libs-1.0-1.1-x86_64.pkg.tar.zst"
	claimed := []string{pkgfile.Package(lib).Name()}
	withSigningKey(t)
	waiting, repoDir, _ := withPublishDirs(t)
	withRepoManager(t)
	withFakeDB(t,
		&ent.DBPackage{ID: 1, Pkgbase: testkit.Pkgbase, Packages: claimed, Repository: testkit.RepoExtra, March: testkit.MarchV3},
		&ent.DBPackage{ID: 2, Pkgbase: "stale", Packages: claimed, Repository: testkit.RepoExtra, March: testkit.MarchV3})
	signedArchive(t, waiting, lib, "pkgbase = foo\n")

	if _, err := movePackagesLive(t.Context(), publishRepo); err != nil {
		t.Fatal(err)
	}
	if got := dirNames(t, waiting); len(got) != 0 {
		t.Errorf("kept %v", got)
	}
	if got := dirNames(t, repoDir); len(got) != 0 {
		t.Errorf("published %v", got)
	}
}

// Without a working gpg everything waits, debug packages without a row included.
//
// not parallel: the keyring, db and buildManager are shared
func TestMovePackagesLiveNoGPG(t *testing.T) { //nolint:paralleltest
	const debug = "foo-debug-1.0-1.1-x86_64.pkg.tar.zst"
	withSigningKey(t)
	waiting, repoDir, debugDir := withPublishDirs(t)
	b := withRepoManager(t)
	fake := withFakeDB(t)
	signedPackage(t, waiting, debug, testkit.Pkgbase, "xdata = pkgtype=debug")
	breakGPG(t, "")

	if _, err := movePackagesLive(t.Context(), publishRepo); err != nil {
		t.Fatal(err)
	}
	if got := dirNames(t, waiting); !slices.Equal(got, withSig(debug)) {
		t.Errorf("staged: got %v, want %v", got, withSig(debug))
	}
	if got := append(dirNames(t, repoDir), dirNames(t, debugDir)...); len(got) != 0 {
		t.Errorf("published %v", got)
	}
	if n := testutil.ToFloat64(b.metrics.waitingUnmovable.WithLabelValues(publishRepo, keptReasonUnchecked)); n != 1 {
		t.Errorf("counted %v unchecked files, want 1", n)
	}
	if len(fake.updates) != 0 {
		t.Errorf("changed the row: %v", fake.updates)
	}
}

// A debug package can be all that is left of a row that is published already. A
// refused one is dropped and leaves the row alone.
//
// not parallel: the keyring, db and buildManager are shared
func TestMovePackagesLiveDebugOnly(t *testing.T) { //nolint:paralleltest
	const debug = "foo-debug-1.0-1.1-x86_64.pkg.tar.zst"
	withSigningKey(t)
	waiting, _, debugDir := withPublishDirs(t)
	withRepoManager(t)
	fake := withFakeDB(t)
	breakSignature(t, signedPackage(t, waiting, debug, testkit.Pkgbase, "xdata = pkgtype=debug"))

	if _, err := movePackagesLive(t.Context(), publishRepo); err != nil {
		t.Fatal(err)
	}
	if got := append(dirNames(t, waiting), dirNames(t, debugDir)...); len(got) != 0 {
		t.Errorf("kept %v", got)
	}
	if len(fake.updates) != 0 {
		t.Errorf("changed the row: %v", fake.updates)
	}
}

// Mirrors and clients keep a published file for good, so its name must never get
// other content.
//
// not parallel: conf and the keyring are shared
func TestPublishFilesExisting(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	const (
		file  = "foo-1.0-1.1-x86_64.pkg.tar.zst"
		debug = "foo-debug-1.0-1.1-x86_64.pkg.tar.zst"
	)
	for _, tt := range []struct { //nolint:paralleltest
		name, file string
		// change turns the staged content into the published one
		change  func(content []byte) []byte
		refused bool
	}{
		{name: "same content", file: file, change: func(content []byte) []byte { return content }},
		{name: "other size", file: file, change: func(content []byte) []byte { return append(content, 0) }, refused: true},
		{name: "same size", file: file, change: func(content []byte) []byte { content[len(content)-1] ^= 1; return content }, refused: true},
		{name: "debug package", file: debug, change: func(content []byte) []byte { return append(content, 0) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			waiting, dir, debugDir := withPublishDirs(t)
			if tt.file == debug {
				dir = debugDir
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			staged := signedPackage(t, waiting, tt.file, testkit.Pkgbase)
			content, err := os.ReadFile(staged)
			if err != nil {
				t.Fatal(err)
			}
			published := tt.change(slices.Clone(content))
			if err := os.WriteFile(filepath.Join(dir, tt.file), published, 0o600); err != nil {
				t.Fatal(err)
			}

			refusal, err := publishFiles(destinations([]string{staged}, dir), testkit.Pkgbase, testkit.MarchV3)
			if err != nil || (refusal != "") != tt.refused {
				t.Errorf("publishFiles() = %q, %v, want refused %t", refusal, err, tt.refused)
			}
			want := content
			if tt.refused {
				want = published
			}
			if got, err := os.ReadFile(filepath.Join(dir, tt.file)); err != nil || !slices.Equal(got, want) {
				t.Errorf("wrong content in place, %v", err)
			}
		})
	}
}

// One published file that cannot be read must not end the publish of its repo.
//
// not parallel: conf and the keyring are shared
func TestPublishFilesExistingUnreadable(t *testing.T) { //nolint:paralleltest
	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	withSigningKey(t)
	waiting, dir, _ := withPublishDirs(t)
	staged := signedPackage(t, waiting, "foo-1.0-1.1-x86_64.pkg.tar.zst", testkit.Pkgbase)
	content, err := os.ReadFile(staged)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.Base(staged)), content, 0o000); err != nil { //nolint:gosec
		t.Fatal(err)
	}

	refusal, err := publishFiles(destinations([]string{staged}, dir), testkit.Pkgbase, testkit.MarchV3)
	if refusal != "" || !errors.Is(err, pkgfile.ErrNoVerdict) {
		t.Errorf("publishFiles() = %q, %v, want no verdict", refusal, err)
	}
}

// A copy that cannot be written is a fault of the host.
//
// not parallel: the keyring is shared
func TestPublishFilesCopyFails(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	withConf(t)
	const first, second = "foo-1.0-1.1-x86_64.pkg.tar.zst", "foo-libs-1.0-1.1-x86_64.pkg.tar.zst"
	staged, repoDir := t.TempDir(), t.TempDir()
	dests := map[string]string{
		signedPackage(t, staged, first, testkit.Pkgbase):  filepath.Join(repoDir, first),
		signedPackage(t, staged, second, testkit.Pkgbase): filepath.Join(repoDir, "absent", second),
	}

	refusal, err := publishFiles(dests, testkit.Pkgbase, testkit.MarchV3)
	if err == nil || refusal != "" {
		t.Errorf("publishFiles() = %q, %v, want an error", refusal, err)
	}
	if got := dirNames(t, repoDir); len(got) != 0 {
		t.Errorf("left %v in the repo", got)
	}
}
