package builder

import (
	"cmp"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Morganamilo/go-srcinfo"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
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

// repo-add keeps an entry of the same version, and clients refuse a file of another
// size than the entry says.
func TestSettleAddedSize(t *testing.T) {
	t.Parallel()

	const content = "package"
	file := filepath.Join(t.TempDir(), "linux-1.0-2.1-x86_64.pkg.tar.zst")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := inRepo(testkit.Linux, testkit.Linux, testkit.VersionNew, publishRepo)
	for size, want := range map[int64]addOutcome{int64(len(content)): addListed, int64(len(content)) + 1: addMissing} {
		entry.Size = size
		if got := settleAdded([]repodb.Entry{entry}, file); got != want {
			t.Errorf("size %d: settleAdded() = %d, want %d", size, got, want)
		}
	}
}

// An entry with the file name alone may still be of another package.
func TestSettleAddedWholeEntry(t *testing.T) {
	t.Parallel()

	file := filepath.Join("/srv/repo", publishRepo, "os/x86_64", "linux-1.0-2.1-x86_64.pkg.tar.zst")
	for name, change := range map[string]func(entry *repodb.Entry){
		"other name":    func(entry *repodb.Entry) { entry.Name = "other" },
		"older version": func(entry *repodb.Entry) { entry.Version = testkit.VersionOld },
		"newer version": func(entry *repodb.Entry) { entry.Version = "9.0-1.1" },
	} {
		entry := inRepo(testkit.Linux, testkit.Linux, testkit.VersionNew, publishRepo)
		change(&entry)
		if got := settleAdded([]repodb.Entry{entry}, file); got != addMissing {
			t.Errorf("%s: settleAdded() = %d, want %d", name, got, addMissing)
		}
	}
}

// Either all files of a row stay staged or none, since the next publish refuses an
// incomplete build.
//
// not parallel: conf, db, the keyring and PATH are shared
func TestAddStagedKeepsRowTogether(t *testing.T) { //nolint:paralleltest
	const lib, libFile = "foo-libs", "foo-libs-1.0-1.1-x86_64.pkg.tar.zst"
	withSigningKey(t)
	// repo-add lists the file of foo only
	listed, _ := withRepoTools(t)
	shadowTool(t, "repo-add", "exit 1")
	repoDir, waiting := filepath.Dir(listed), filepath.Join(conf.Basedir.Work, waitingDir, publishRepo)
	buildManager.metrics.publishFailed = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "failed_total", Help: "failed"},
		[]string{labelRepository})
	row := &ent.DBPackage{ID: 1, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase, lib}}
	fake := withFakeDB(t, row)
	var req repoAddRequest
	req.done = make(chan struct{})
	for _, file := range []string{filepath.Base(listed), libFile} {
		req.pkgs = append(req.pkgs, &ProtoPackage{
			DBPackage: row, Version: testkit.VersionOld, March: testkit.MarchV3, stagedFile: signedPackage(t, waiting, file, testkit.Pkgbase),
			PkgFiles: []string{filepath.Join(repoDir, file)},
		})
	}
	signedPackage(t, repoDir, libFile, testkit.Pkgbase)

	buildManager.addStaged(t.Context(), publishRepo, req)
	if got, want := dirNames(t, waiting), withSig(filepath.Base(listed), libFile); !slices.Equal(got, want) {
		t.Errorf("staged %v, want %v", got, want)
	}
	if _, err := os.Stat(filepath.Join(repoDir, libFile)); !os.IsNotExist(err) {
		t.Errorf("left the file that is not listed in the repo: %v", err)
	}
	if _, err := os.Stat(listed); err != nil {
		t.Errorf("removed the listed file: %v", err)
	}
	if len(fake.updates) != 0 {
		t.Errorf("changed the row: %v", fake.updates)
	}
}

// The tag is that of the build, which the state may have moved past since.
//
// not parallel: conf, db, the keyring and PATH are shared
func TestAddStagedKeepsTag(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	_, unlisted := withRepoTools(t)
	testkit.NeedTools(t, "paccache")
	shadowTool(t, "paccache", "exit 0")
	fake := withFakeDB(t, &ent.DBPackage{ID: 1, Pkgbase: testkit.Consumer, Packages: []string{testkit.Consumer}})

	buildManager.addStaged(t.Context(), publishRepo, repoAddRequest{done: make(chan struct{}), pkgs: []*ProtoPackage{{
		DBPackage: dbRow(t, 1), Version: testkit.VersionOld, March: testkit.MarchV3, PkgFiles: []string{unlisted},
		State: &upstream.StateInfo{TagRev: "newer"},
	}}})
	if got := fake.updated(string(dbpackage.StatusLatest), testkit.VersionOld); len(got) != 1 {
		t.Errorf("not marked as published: %v", fake.updates)
	}
	if got := fake.updated(dbpackage.FieldTagRev); len(got) != 0 {
		t.Errorf("changed the tag: %v", got)
	}
}

func TestSettleRows(t *testing.T) {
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
	rows := []*ent.DBPackage{nil, {ID: 1}, {ID: 2}}
	entry := func(id int, name string) *ProtoPackage {
		return &ProtoPackage{DBPackage: rows[id], PkgFiles: []string{file(name)}}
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
			pkgs:    []*ProtoPackage{entry(0, qt), entry(2, nettle)},
			want:    []int{2},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, outcomes := settleRows(tc.listing, tc.pkgs)
			var got []int
			for id, row := range rows {
				if outcome, ok := outcomes[row]; ok && row != nil && outcome == addListed {
					got = append(got, id)
				}
			}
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

// withRepoTools sets up publishRepo with one package in a signed database, and a
// second package that is not listed yet.
func withRepoTools(t *testing.T) (listed, unlisted string) {
	t.Helper()

	testkit.NeedTools(t, "repo-add", "repo-remove", "bsdtar")
	_, repoDir, _ := withPublishDirs(t)
	withRepoManager(t)
	listed = signedPackage(t, repoDir, "foo-1.0-1.1-x86_64.pkg.tar.zst", testkit.Pkgbase)
	unlisted = signedPackage(t, repoDir, "bar-1.0-1.1-x86_64.pkg.tar.zst", "bar")
	changed, err := updateRepoDB(t.Context(), publishRepo, "repo-add", addOpts, []string{listed})
	if err != nil || !changed || buildManager.announcer.isHeld(publishRepo) {
		t.Fatalf("setting up the database: changed %t, %v", changed, err)
	}
	return listed, unlisted
}

// options that tell who runs gpg to sign
const (
	signsRepoAdd = "--use-agent"
	signsUs      = "--output"
	signsAnyone  = "--detach-sign"
)

// failSigning makes gpg fail when it is given option.
func failSigning(t *testing.T, option string) {
	t.Helper()
	shadowTool(t, "gpg", `for a in "$@"; do [ "$a" = `+option+` ] && exit 2; done`)
}

// repoArchive is the .db or .files archive of publishRepo.
func repoArchive(kind string) string {
	return filepath.Join(filepath.Dir(repoDBPath(publishRepo)), publishRepo+kind+".tar.xz")
}

// cutOffFiles has the compressor of repo-add cut off the .files archive, as a full
// disk does: xz fails, repo-add goes on, signs what there is and exits 0.
func cutOffFiles(t *testing.T) {
	t.Helper()
	// the .files archive is the second one repo-add writes
	count := filepath.Join(t.TempDir(), "count")
	shadowTool(t, "xz", `echo x >>'`+count+`'
if [ $(wc -l <'`+count+`') = 2 ]; then '`+lookPath(t, "xz")+`' "$@" | head -c 100; exit 1; fi`)
}

func lookPath(t *testing.T, tool string) string {
	t.Helper()

	path, err := exec.LookPath(tool)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// announced reports whether lastupdate was written, and removes it.
func announced(t *testing.T) bool {
	t.Helper()

	err := os.Remove(filepath.Join(conf.Basedir.Repo, lastUpdate))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// not parallel: conf, the keyring and PATH are shared
func TestUpdateRepoDB(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	tests := []struct {
		name string
		harm func(t *testing.T)
		// add the unlisted package, otherwise the listed one again
		add     bool
		changed bool
		// held: the database is broken
		held     bool
		wantErr  bool
		unsigned float64
	}{
		{name: "repo-add signs with our key", harm: func(t *testing.T) { t.Helper(); failSigning(t, signsUs) },
			add: true, changed: true},
		{name: "nothing to change"},
		{name: "repo-add fails to sign", harm: func(t *testing.T) { t.Helper(); failSigning(t, signsRepoAdd) },
			add: true, changed: true},
		{name: "nobody can sign", harm: func(t *testing.T) { t.Helper(); failSigning(t, signsAnyone) },
			add: true, changed: true, held: true, unsigned: 2},
		// repo-add refuses the database until it is signed again
		{name: "signature of other content", harm: func(t *testing.T) { t.Helper(); breakSignature(t, repoArchive(".files")) },
			add: true, wantErr: true},
		{name: "signature gpg cannot judge", harm: func(t *testing.T) { t.Helper(); signedByLostKey(t, repoArchive(".files")) },
			add: true, wantErr: true},
		{name: "unreadable archive is not signed", harm: func(t *testing.T) {
			t.Helper()
			if err := os.WriteFile(repoArchive(".files"), []byte("cut off"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, add: true, held: true, wantErr: true, unsigned: 1},
		{name: "archive cut off by a full disk", harm: cutOffFiles, add: true, changed: true, held: true, unsigned: 1},
		{name: "leftover temporary signature", harm: func(t *testing.T) {
			t.Helper()
			temp := filepath.Join(filepath.Dir(repoDBPath(publishRepo)), ".tmp."+publishRepo+".db.tar.xz.sig")
			if err := os.WriteFile(temp, []byte("cut off"), 0o600); err != nil {
				t.Fatal(err)
			}
			failSigning(t, signsUs)
		}, add: true, changed: true},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			listed, unlisted := withRepoTools(t)
			if tt.harm != nil {
				tt.harm(t)
			}
			target := listed
			if tt.add {
				target = unlisted
			}
			counted := testutil.ToFloat64(repoDBUnsigned.WithLabelValues(publishRepo))

			got, err := updateRepoDB(t.Context(), publishRepo, "repo-add", addOpts, []string{target})
			if got != tt.changed || (err != nil) != tt.wantErr {
				t.Errorf("updateRepoDB() = %t, %v, want %t, error %t", got, err, tt.changed, tt.wantErr)
			}
			if held := buildManager.announcer.isHeld(publishRepo); held != tt.held {
				t.Errorf("held = %t, want %t", held, tt.held)
			}
			if n := testutil.ToFloat64(repoDBUnsigned.WithLabelValues(publishRepo)) - counted; n != tt.unsigned {
				t.Errorf("counted %v unsigned archives, want %v", n, tt.unsigned)
			}
			if temps, _ := filepath.Glob(filepath.Join(filepath.Dir(repoDBPath(publishRepo)), ".tmp.*")); len(temps) != 0 {
				t.Errorf("left %v behind", temps)
			}

			announceIf(got)
			if written := announced(t); written != (tt.changed && !tt.held) {
				t.Errorf("lastupdate written: %t", written)
			}
		})
	}
}

// A name is never read as an option.
//
// not parallel: conf, the keyring and PATH are shared
func TestUpdateRepoDBOptionAsName(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	withRepoTools(t)

	// repo-remove fails on a name that is not listed
	if _, err := updateRepoDB(t.Context(), publishRepo, "repo-remove", nil, []string{"--nocolor"}); err == nil {
		t.Error("took the name for an option")
	}
}

// repo-add can succeed on a damaged database, and then keeps only what it could
// read and replaces the backups the repair needs.
//
// not parallel: conf, the keyring and PATH are shared
func TestUpdateRepoDBLeavesDamaged(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	_, unlisted := withRepoTools(t)
	if err := os.WriteFile(repoArchive(".db"), []byte("cut off"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkRepoDB(t.Context(), publishRepo)
	ran := filepath.Join(t.TempDir(), "ran")
	shadowTool(t, "repo-add", "touch '"+ran+"'")

	changed, err := updateRepoDB(t.Context(), publishRepo, "repo-add", addOpts, []string{unlisted})
	if changed || err == nil {
		t.Errorf("updateRepoDB() = %t, %v, want an error", changed, err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("ran repo-add on a damaged database")
	}
}

// not parallel: conf, the keyring and PATH are shared
func TestCheckAllRepoDBs(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	withRepoTools(t)
	db := repoDBPath(publishRepo)
	link := strings.TrimSuffix(db, ".tar.xz") + ".sig"
	for _, path := range []string{db + ".sig", link} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}

	checkAllRepoDBs(t.Context())
	if valid, err := pkgfile.Package(db).HasValidSignature(); err != nil || !valid {
		t.Errorf("database signature valid = %t, %v", valid, err)
	}
	if target, err := os.Readlink(link); err != nil || target != filepath.Base(db)+".sig" {
		t.Errorf("%s points at %q, %v", filepath.Base(link), target, err)
	}
}

// not parallel: conf is shared
func TestRemoveDBTempsWhileRunning(t *testing.T) { //nolint:paralleltest
	withPublishDirs(t)
	temp := filepath.Join(filepath.Dir(repoDBPath(publishRepo)), ".tmp."+publishRepo+".db.tar.xz")
	if err := os.WriteFile(temp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// a process whose command line looks like repo-add
	cmd := exec.Command("sh", "-c", "echo ready; read _", "repo-add")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// its command line is only complete once it runs
	if _, err := stdout.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(repoDBPath(publishRepo)+".lck", []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
		t.Fatal(err)
	}

	removeDBTemps(publishRepo)
	if _, err := os.Stat(temp); err != nil {
		t.Errorf("removed the file of a running repo-add: %v", err)
	}
	_ = stdin.Close()
	_ = cmd.Wait()
	removeDBTemps(publishRepo)
	if _, err := os.Stat(temp); !os.IsNotExist(err) {
		t.Errorf("leftover not removed: %v", err)
	}
}

// One broken repo keeps the changes of every other back, since the mirrors copy all
// of them.
//
// not parallel: conf, the keyring and PATH are shared
func TestAnnounceWaitsForBrokenRepo(t *testing.T) { //nolint:paralleltest
	const changing = testkit.RepoCore + "-" + testkit.MarchV3
	withSigningKey(t)
	_, unlisted := withRepoTools(t)
	other := signedPackage(t, filepath.Dir(repoDBPath(changing)), "nettle-1.0-1.1-x86_64.pkg.tar.zst", "nettle")

	t.Run("break", func(t *testing.T) {
		cutOffFiles(t)
		applyFix(t.Context(), publishRepo, repoDBFix{readd: []string{unlisted}})
	})
	files := pkgfile.Package(repoArchive(".files"))
	if valid, err := files.HasValidSignature(); err != nil || !valid {
		t.Fatalf("the cut off archive has to be signed: %t, %v", valid, err)
	}
	applyFix(t.Context(), changing, repoDBFix{readd: []string{other}})
	if announced(t) {
		t.Fatal("announced with a broken repo")
	}
	applyFix(t.Context(), publishRepo, repoDBFix{})
	if announced(t) {
		t.Fatal("announced although nothing was repaired")
	}

	// the repair the error asks for
	for _, kind := range []string{".db", ".files"} {
		for _, sig := range []string{"", ".sig"} {
			if err := os.Rename(repoArchive(kind)+".old"+sig, repoArchive(kind)+sig); err != nil {
				t.Fatal(err)
			}
		}
	}
	applyFix(t.Context(), publishRepo, repoDBFix{})
	if !announced(t) {
		t.Error("not announced after the repair")
	}
	applyFix(t.Context(), publishRepo, repoDBFix{})
	if announced(t) {
		t.Error("announced twice")
	}
}

// While a fix is between its two commands, the entry it adds again is missing.
//
// not parallel: conf, the keyring and PATH are shared
func TestApplyFixAnnouncesOnce(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	listed, _ := withRepoTools(t)
	buildManager.announcer.changed()
	announced(t)
	early := filepath.Join(t.TempDir(), "early")
	// a change of another repo that waits is announced as soon as nothing is held
	buildManager.announcer.pending = true
	shadowTool(t, "repo-add", "[ -e '"+filepath.Join(conf.Basedir.Repo, lastUpdate)+"' ] && touch '"+early+"'")

	applyFix(t.Context(), publishRepo, repoDBFix{remove: []string{testkit.Pkgbase}, readd: []string{listed}})
	if _, err := os.Stat(early); err == nil {
		t.Error("announced between the two commands")
	}
	if !announced(t) {
		t.Error("not announced after the fix")
	}
}
