package builder

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

const (
	heldTag     = "1.0-2"
	heldBase    = "foo"
	heldFile    = "foo-1.0-2.1-x86_64.pkg.tar.zst"
	heldLibFile = "foo-libs-1.0-2.1-x86_64.pkg.tar.zst"
	heldDbgFile = "foo-debug-1.0-2.1-x86_64.pkg.tar.zst"
)

// heldPackage writes a package of pkgbase into dir whose .PKGINFO carries the
// given extra lines.
func heldPackage(t *testing.T, dir, file, pkgbase string, lines ...string) string {
	t.Helper()

	body := "pkgname = " + pkgfile.Package(file).Name() + "\npkgbase = " + pkgbase + "\npkgver = 1.0-2.1\n" +
		strings.Join(lines, "\n") + "\n"
	path := filepath.Join(dir, file)
	testkit.WriteTestPackage(t, path, []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: []byte(body)}})
	return path
}

func TestHeldOutcome(t *testing.T) {
	t.Parallel()

	mismatch := []soname.Mismatch{{Version: "2"}}
	syncErr := errors.New("sync DB unreadable")
	tests := []struct {
		name       string
		j          heldJudgement
		want       heldOutcome
		wantReason string
	}{
		{"files missing", heldJudgement{numberClear: true}, heldDrop, dropReasonUnusable},
		{"number not clear", heldJudgement{filesOK: true}, heldDrop, dropReasonUnusable},
		{"sync DBs unreadable", heldJudgement{filesOK: true, numberClear: true, syncErr: syncErr}, heldWait, "waiting for mirror"},
		{"dependency behind", heldJudgement{filesOK: true, numberClear: true, depBehind: "libfoo==2-1"}, heldWait,
			"waiting for libfoo==2-1"},
		{"soname mismatch", heldJudgement{filesOK: true, numberClear: true, stale: mismatch}, heldDrop, dropReasonSoname},
		{"built with a newer dependency", heldJudgement{filesOK: true, numberClear: true, newer: "glibc 2-1"}, heldDrop, dropReasonDependency},
		{"signatures not checked", heldJudgement{filesOK: true, numberClear: true, checkErr: errors.New("no gpg")}, heldWait,
			"waiting for a check of its files"},
		{"promote", heldJudgement{filesOK: true, numberClear: true}, heldPromote, ""},
		{"files missing and mirror behind", heldJudgement{numberClear: true, depBehind: "libfoo==2-1"}, heldDrop, dropReasonUnusable},
		{"mirror behind and soname mismatch", heldJudgement{filesOK: true, numberClear: true, depBehind: "libfoo==2-1", stale: mismatch},
			heldWait, "waiting for libfoo==2-1"},
	}
	for _, tt := range tests {
		got, reason := tt.j.outcome()
		if got != tt.want || reason != tt.wantReason {
			t.Errorf("%s: got %d %q, want %d %q", tt.name, got, reason, tt.want, tt.wantReason)
		}
	}
}

func TestPickHeld(t *testing.T) {
	t.Parallel()

	otherTag := "1.0-1"
	tag := heldTag
	testingLevel, stagingLevel := &level{name: levelTesting}, &level{name: levelStaging}
	built := func(l *level, tag *string) heldRow {
		return heldRow{level: l, row: &ent.DBPackage{Status: dbpackage.StatusBuilt, TagRev: tag}}
	}
	queued := heldRow{level: testingLevel, row: &ent.DBPackage{Status: dbpackage.StatusQueued, TagRev: &tag}}

	tests := []struct {
		name   string
		rows   []heldRow
		want   *level
		wantOK bool
	}{
		{"built with the tag", []heldRow{built(testingLevel, &tag)}, testingLevel, true},
		{"built with another tag", []heldRow{built(testingLevel, &otherTag)}, nil, false},
		{"built without a tag", []heldRow{built(testingLevel, nil)}, nil, false},
		{"the tag on a row that is not built", []heldRow{queued}, nil, false},
		{"two levels with the tag", []heldRow{built(testingLevel, &tag), built(stagingLevel, &tag)}, testingLevel, true},
		{"no rows", nil, nil, false},
	}
	for _, tt := range tests {
		got, ok := pickHeld(tt.rows, heldTag)
		if ok != tt.wantOK || (ok && got.level != tt.want) {
			t.Errorf("%s: got %v %t", tt.name, got.level, ok)
		}
	}
}

func TestHeldFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	own := heldPackage(t, dir, heldFile, heldBase)
	dbg := heldPackage(t, dir, heldDbgFile, heldBase, "xdata = pkgtype=debug")
	other := heldPackage(t, dir, "bar-1.0-1.1-x86_64.pkg.tar.zst", "bar")
	bad := filepath.Join(dir, "foo-doc-1.0-2.1-x86_64.pkg.tar.zst")
	if err := os.WriteFile(bad, []byte("not a package"), 0o600); err != nil {
		t.Fatal(err)
	}
	badOther := filepath.Join(dir, "baz-1.0-1.1-x86_64.pkg.tar.zst")
	if err := os.WriteFile(badOther, []byte("not a package"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := []string{own, own + ".sig", dbg, dbg + ".sig", other, bad, badOther}

	got := heldFiles(files, &ent.DBPackage{Pkgbase: heldBase, Packages: []string{heldBase, "foo-doc"}})
	if !slices.Equal(got, []string{own, dbg, bad}) {
		t.Errorf("heldFiles() = %v", got)
	}
}

func TestHeldComplete(t *testing.T) {
	t.Parallel()

	const dir = "/held"
	pkgFile, libFile, dbgFile := filepath.Join(dir, heldFile), filepath.Join(dir, heldLibFile), filepath.Join(dir, heldDbgFile)
	names := []string{heldBase, "foo-libs"}
	own := []string{pkgFile, libFile, dbgFile}
	sigs := []string{pkgFile + ".sig", libFile + ".sig", dbgFile + ".sig"}

	tests := []struct {
		name  string
		own   []string
		sigs  []string
		names []string
		want  bool
	}{
		{"all there", own, sigs, names, true},
		{"one split package missing", []string{pkgFile, dbgFile}, sigs, names, false},
		{"a runtime signature missing", own, []string{pkgFile + ".sig", dbgFile + ".sig"}, names, false},
		{"the debug signature missing", own, sigs[:2], names, false},
		{"no debug package", own[:2], sigs[:2], names, true},
		{"no names", own, sigs, nil, false},
	}
	for _, tt := range tests {
		if got := heldComplete(tt.own, tt.sigs, tt.names); got != tt.want {
			t.Errorf("%s: got %t", tt.name, got)
		}
	}
}

func TestHeldDepends(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	single := heldPackage(t, dir, heldFile, heldBase, "depend = glibc", "makedepend = cmake")
	lib := heldPackage(t, dir, heldLibFile, heldBase, "depend = glibc>=2.38", "depend = libbar.so=2-64", "depend = zlib")
	bare := heldPackage(t, dir, "foo-data-1.0-2.1-any.pkg.tar.zst", heldBase)
	dbg := heldPackage(t, dir, heldDbgFile, heldBase, "xdata = pkgtype=debug", "depend = only-in-debug")
	bad := filepath.Join(dir, "foo-doc-1.0-2.1-x86_64.pkg.tar.zst")
	if err := os.WriteFile(bad, []byte("not a package"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		files []string
		// want are all of them, wantRun those without the make dependencies
		want, wantRun []string
		wantErr       bool
	}{
		{"one package", []string{single}, []string{"cmake", testkit.Glibc}, []string{testkit.Glibc}, false},
		{"split packages, versions stripped", []string{single, lib}, []string{"cmake", testkit.Glibc, "libbar.so", "zlib"},
			[]string{testkit.Glibc, "libbar.so", "zlib"}, false},
		{"no depends", []string{bare}, nil, nil, false},
		{"debug package not read", []string{single, dbg}, []string{"cmake", testkit.Glibc}, []string{testkit.Glibc}, false},
		{"unreadable", []string{single, bad}, nil, nil, true},
	}
	for _, tt := range tests {
		run, got, err := heldDepends(tt.files)
		if (err != nil) != tt.wantErr {
			t.Errorf("%s: err = %v", tt.name, err)
			continue
		}
		if !slices.Equal(got, tt.want) || !slices.Equal(run, tt.wantRun) {
			t.Errorf("%s: got %q and %q, want %q and %q", tt.name, run, got, tt.wantRun, tt.want)
		}
	}
}

func TestNewTakeover(t *testing.T) {
	t.Parallel()

	rss, ioIn, ioOut, uTime, sTime, dur, disk := int64(1), int64(2), int64(3), int64(4), int64(5), int64(6), int64(7)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tag := "abc123"
	state := &upstream.StateInfo{Pkgbase: heldBase, PkgVer: heldTag, TagVer: heldTag, TagRev: tag}
	sonames := []string{"libbar.so.2-64"}

	full := &ent.DBPackage{
		Packages: []string{heldBase, "foo-libs"}, MaxVersionBase: heldTag, BuildNo: 3,
		Lto: dbpackage.LtoAutoDisabled, LastVersionBuild: "1.0-2.3", BuildTimeStart: start,
		MaxRss: &rss, MaxDisk: &disk, IoIn: &ioIn, IoOut: &ioOut, UTime: &uTime, STime: &sTime, BuildDuration: &dur,
	}
	got := newTakeover(full, state, sonames, true)
	want := takeover{
		packages: full.Packages, counter: buildCounter{heldTag, 3}, version: heldTag, tagRev: tag, sonames: sonames, sonamesFiles: true,
		lto: dbpackage.LtoAutoDisabled, lastVersionBuild: "1.0-2.3", buildTimeStart: start,
		maxRSS: &rss, maxDisk: &disk, ioIn: &ioIn, ioOut: &ioOut, uTime: &uTime, sTime: &sTime, buildDuration: &dur,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("with statistics: got %+v, want %+v", got, want)
	}

	bare := &ent.DBPackage{Packages: []string{heldBase}, MaxVersionBase: heldTag, BuildNo: 1, Lto: dbpackage.LtoEnabled,
		LastVersionBuild: testkit.VersionNew, BuildTimeStart: start}
	got = newTakeover(bare, state, nil, false)
	want = takeover{packages: bare.Packages, counter: buildCounter{heldTag, 1}, version: heldTag, tagRev: tag,
		lto: dbpackage.LtoEnabled, lastVersionBuild: testkit.VersionNew, buildTimeStart: start}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("without statistics: got %+v, want %+v", got, want)
	}
}

func TestTakeoverCounter(t *testing.T) {
	t.Parallel()

	held := buildCounter{base: verOldRel2, no: 3}
	tests := []struct {
		name   string
		stable buildCounter
		wantOK bool
	}{
		{"stable on an older base", buildCounter{verOldRel1, 7}, true},
		{"same base, lower", buildCounter{verOldRel2, 2}, true},
		{"same base, equal", buildCounter{verOldRel2, 3}, false},
		{"same base, higher", buildCounter{verOldRel2, 4}, false},
		{"stable on a newer base", buildCounter{verNewRel1, 1}, false},
		{"empty stable counter", buildCounter{}, true},
	}
	for _, tt := range tests {
		got, ok := takeoverCounter(tt.stable, held)
		if ok != tt.wantOK || (ok && got != held) {
			t.Errorf("%s: got %+v %t", tt.name, got, ok)
		}
	}
}

// not parallel: conf, db and buildManager are shared
func TestPromote(t *testing.T) { //nolint:paralleltest
	const built = `"last_version_build" = `
	tests := []struct {
		name string
		// fail is part of the update that fails
		fail string
		// blocked: the waiting directory cannot be written
		blocked bool
		// done: the package is not to be built
		done bool
		// staged: the held build is in the waiting directory
		staged bool
		// undone: the row was made ready for a build
		undone bool
	}{
		{name: "row written and staged", done: true, staged: true},
		{name: "row not written", fail: `"tag_rev" = $`, undone: true},
		{name: "not staged", blocked: true, undone: true},
		{name: "neither staged nor undone", blocked: true, fail: `"tag_rev" = NULL`, done: true},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			withPublishDirs(t)
			b := withRepoManager(t)
			b.metrics.prebuildPromoted = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "promoted_total", Help: "promotions"},
				[]string{labelRepository})
			b.metrics.prebuildDropped = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dropped_total", Help: "drops"},
				[]string{"level", "reason"})
			fake := withFakeDB(t, &ent.DBPackage{ID: 1, Pkgbase: heldBase, Packages: []string{heldBase},
				Status: dbpackage.StatusQueued, LastVersionBuild: testkit.VersionOld, Lto: dbpackage.LtoDisabled})
			row := dbRow(t, 1)
			fake.rows = append(fake.rows, &ent.DBPackage{ID: 2, Pkgbase: heldBase, Lto: dbpackage.LtoEnabled})
			levelRow := dbRow(t, 2)
			waiting := (*level)(nil).targetDir(publishRepo)
			if tt.blocked {
				if err := os.MkdirAll(filepath.Dir(filepath.Dir(waiting)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Dir(waiting), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			file := heldPackage(t, t.TempDir(), heldFile, heldBase)
			if err := os.WriteFile(file+".sig", nil, 0o600); err != nil {
				t.Fatal(err)
			}
			fake.fail = tt.fail

			pkg := &ProtoPackage{Pkgbase: heldBase, FullRepo: publishRepo, DBPackage: row}
			done := b.promote(t.Context(), pkg, heldRow{level: &level{name: levelTesting}, row: levelRow}, []string{file}, &takeover{
				packages: []string{heldBase}, counter: buildCounter{base: heldTag, no: 1}, version: heldTag, tagRev: "tag",
				lto: dbpackage.LtoEnabled, lastVersionBuild: testkit.VersionNew,
			})
			if done != tt.done {
				t.Errorf("promote() = %t, want %t", done, tt.done)
			}
			var want []string
			if tt.staged {
				want = withSig(heldFile)
			}
			if !tt.blocked {
				if got := dirNames(t, waiting); !slices.Equal(got, want) {
					t.Errorf("staged %v, want %v", got, want)
				}
			}
			// what the publish asks of a row
			recorded := fake.updated(built, string(dbpackage.StatusBuilt), testkit.VersionNew, `"tag_rev" = $`, heldBase)
			if got := len(recorded) == 1; got != (tt.fail != `"tag_rev" = $`) {
				t.Errorf("recorded the build: %t (%v)", got, fake.updates)
			}
			undone := fake.updated(built, string(dbpackage.StatusQueued), testkit.VersionOld, string(dbpackage.LtoDisabled),
				`"tag_rev" = NULL`, `"sonames" = NULL`)
			if got := len(undone) == 1; got != tt.undone {
				t.Errorf("made the row ready for a build: %t, want %t (%v)", got, tt.undone, fake.updates)
			}
		})
	}
}

func TestHeldFate(t *testing.T) {
	t.Parallel()

	const (
		keep    = 24 * time.Hour
		tag     = "abc"
		otherTg = "def"
	)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name       string
		h          heldState
		want       heldFate
		wantReason string
	}{
		{"in its own level", heldState{tag: tag, levelTags: []string{tag, ""}}, fateKeep, ""},
		{"in another level", heldState{tag: tag, levelTags: []string{otherTg, tag}}, fateKeep, ""},
		{"in stable's state", heldState{tag: tag, levelTags: []string{otherTg}, stableStateTag: tag}, fateKeep, ""},
		{"stable row already has it", heldState{tag: tag, levelTags: []string{tag}, stableStateTag: tag, stableRowTag: tag},
			fateDrop, dropReasonAlreadyBuilt},
		{"nowhere without a mark", heldState{tag: tag, levelTags: []string{otherTg}, stableStateTag: otherTg}, fateMark, ""},
		{"nowhere with a young mark", heldState{tag: tag, missingSince: now.Add(-time.Hour)}, fateKeep, ""},
		{"nowhere with a mark exactly keep old", heldState{tag: tag, missingSince: now.Add(-keep)}, fateKeep, ""},
		{"nowhere with an older mark", heldState{tag: tag, missingSince: now.Add(-keep - time.Second)}, fateDrop, dropReasonSuperseded},
		{"reappeared with a mark", heldState{tag: tag, levelTags: []string{tag}, missingSince: now.Add(-2 * keep)}, fateKeep, ""},
	}
	for _, tt := range tests {
		got, reason := tt.h.fate(now, keep)
		if got != tt.want || reason != tt.wantReason {
			t.Errorf("%s: got %d %q, want %d %q", tt.name, got, reason, tt.want, tt.wantReason)
		}
	}
}

func TestOrphanHeld(t *testing.T) {
	t.Parallel()

	const dir = "/held"
	pkgFile, dbgFile := filepath.Join(dir, heldFile), filepath.Join(dir, heldDbgFile)
	stray := filepath.Join(dir, "bar-1.0-1.1-x86_64.pkg.tar.zst")
	bad := filepath.Join(dir, "foo-doc-1.0-2.1-x86_64.pkg.tar.zst")
	owned := map[string]struct{}{pkgFile: {}, pkgFile + ".sig": {}, dbgFile: {}, dbgFile + ".sig": {}}

	tests := []struct {
		name  string
		files []string
		want  []string
	}{
		{"all owned", []string{pkgFile, pkgFile + ".sig"}, nil},
		{"debug package of a built row", []string{pkgFile, dbgFile, dbgFile + ".sig"}, nil},
		{"an unowned package", []string{pkgFile, stray}, []string{stray}},
		{"an unowned signature", []string{pkgFile, stray + ".sig"}, []string{stray + ".sig"}},
		{"an unreadable file", []string{pkgFile, bad}, []string{bad}},
		{"empty directory", nil, nil},
	}
	for _, tt := range tests {
		if got := orphanHeld(tt.files, owned); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

// not parallel: buildManager, alpmHandle and the keyring are shared
func TestJudgeHeldChecksFiles(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	withConf(t)
	withRepoManager(t)
	withHandle(t, newHandle(t, t.TempDir()))

	tests := []struct {
		name string
		// version is what the row recorded
		version string
		pkgbase string
		harm    func(t *testing.T, path string)
		want    heldOutcome
	}{
		{name: "valid", version: testkit.VersionNew, pkgbase: heldBase, want: heldPromote},
		{name: "invalid signature on the debug package", version: testkit.VersionNew, pkgbase: heldBase, harm: breakSignature, want: heldDrop},
		{name: "other pkgbase", version: testkit.VersionNew, pkgbase: "bar", want: heldDrop},
		{name: "other version", version: "1.0-2.2", pkgbase: heldBase, want: heldDrop},
		{name: "package not readable", version: testkit.VersionNew, pkgbase: heldBase, harm: func(t *testing.T, path string) {
			t.Helper()
			unreadable(t, filepath.Join(filepath.Dir(path), heldFile))
		}, want: heldWait},
		{name: "package damaged", version: testkit.VersionNew, pkgbase: heldBase, harm: func(t *testing.T, path string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(filepath.Dir(path), heldFile), []byte("cut off"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: heldDrop},
		{name: "gpg not able to run", version: testkit.VersionNew, pkgbase: heldBase, harm: breakGPG, want: heldWait},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			own := []string{
				signedPackage(t, dir, heldFile, tt.pkgbase),
				signedPackage(t, dir, heldDbgFile, tt.pkgbase, "xdata = pkgtype=debug"),
			}
			if tt.harm != nil {
				tt.harm(t, own[1])
			}
			held := heldRow{level: &level{name: levelTesting}, row: &ent.DBPackage{
				Pkgbase: heldBase, Packages: []string{heldBase}, MaxVersionBase: "1.0-2", BuildNo: 1, LastVersionBuild: tt.version,
			}}

			sigs := []string{own[0] + ".sig", own[1] + ".sig"}
			j := judgeHeld(&ProtoPackage{Pkgbase: heldBase, March: testkit.MarchV3, DBPackage: &ent.DBPackage{}}, held,
				heldFiles(own, held.row), sigs)
			if got, reason := j.outcome(); got != tt.want {
				t.Errorf("got outcome %d (%s), want %d", got, reason, tt.want)
			}
		})
	}
}

// Housekeeping deletes what no row accounts for, but a file that can't be read may
// belong to any of them.
//
// not parallel: conf is shared
func TestHeldDirHKUnreadable(t *testing.T) { //nolint:paralleltest
	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	const (
		split      = "foo-tools-1.0-2.1-x86_64.pkg.tar.zst"
		incomplete = testkit.Provider + "-1.0-1.1-x86_64.pkg.tar.zst"
		orphan     = testkit.Consumer + "-1.0-1.1-x86_64.pkg.tar.zst"
	)
	withPublishDirs(t)
	b := withRepoManager(t)
	b.metrics.prebuildDropped = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "dropped_total", Help: "drops"},
		[]string{"level", "why"})
	fake := withFakeDB(t,
		&ent.DBPackage{ID: 1, Pkgbase: heldBase, Packages: []string{heldBase, "foo-tools"},
			Repository: testkit.RepoExtra, March: testkit.MarchV3},
		// not signed, so its build is dropped
		&ent.DBPackage{ID: 2, Pkgbase: testkit.Provider, Packages: []string{testkit.Provider},
			Repository: testkit.RepoExtra, March: testkit.MarchV3})
	rows := []*ent.DBPackage{dbRow(t, 1), dbRow(t, 2)}
	l := &level{name: levelTesting, entClient: db}
	dir := l.targetDir(publishRepo)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	testkit.StagedPackage(t, dir, incomplete, testkit.Provider)
	testkit.StagedPackage(t, dir, orphan, testkit.Consumer)
	testkit.StagedPackage(t, dir, split, heldBase)
	unread := testkit.StagedPackage(t, dir, heldFile, heldBase)
	for _, file := range []string{unread, filepath.Join(dir, split)} {
		if err := os.WriteFile(file+".sig", nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(unread, 0); err != nil {
		t.Fatal(err)
	}

	if err := heldDirHK(t.Context(), l, publishRepo, rows); err != nil {
		t.Fatal(err)
	}
	if got, want := dirNames(t, dir), withSig(heldFile, split); !slices.Equal(got, want) {
		t.Errorf("left %q, want %q", got, want)
	}
	if got := fake.updated("[queued 2]"); len(got) != 1 {
		t.Errorf("the other row was not judged: %v", fake.updates)
	}
	if got := slices.DeleteFunc(slices.Clone(fake.updates), func(u string) bool { return !strings.HasSuffix(u, " 1]") }); len(got) != 0 {
		t.Errorf("the row of the unreadable file was judged: %v", got)
	}

	// without a row of its own it stays as well, until it can be read
	if err := heldDirHK(t.Context(), l, publishRepo, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := dirNames(t, dir), withSig(heldFile); !slices.Equal(got, want) {
		t.Errorf("left %q, want %q", got, want)
	}
	if err := os.Chmod(unread, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := heldDirHK(t.Context(), l, publishRepo, nil); err != nil {
		t.Fatal(err)
	}
	if got := dirNames(t, dir); len(got) != 0 {
		t.Errorf("left %q, want the orphans gone", got)
	}
}

// A held build was made against a testing repo, whose packages can be newer than what
// its users have.
//
// not parallel: conf, buildManager, alpmHandle and the keyring are shared
func TestJudgeHeldNewerDependency(t *testing.T) { //nolint:paralleltest
	withSigningKey(t)
	path, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no binary linked against glibc")
	}
	linked, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		// depends is what the package declares
		depends string
		// installed is the .BUILDINFO
		installed string
		// state is the version of glibc that Arch released, "-" for no state file
		state  string
		want   heldOutcome
		reason string
	}{
		{name: "same version", depends: "depend = bar\n", installed: "installed = bar-1.0-1-x86_64\ninstalled = glibc-1.0-1-x86_64\n"},
		{name: "stable is newer", depends: "depend = bar\n", installed: "installed = bar-0.9-1-x86_64\n"},
		{name: "declared dependency newer", depends: "depend = bar>=1\n", installed: "installed = bar-1.0-2-x86_64\n",
			want: heldDrop, reason: dropReasonDependency},
		{name: "build tool newer", depends: "makedepend = bar\n", installed: "installed = bar-1.0-2-x86_64\n"},
		{name: "library newer, not declared", installed: "installed = glibc-1.1-1-x86_64\n", want: heldDrop, reason: dropReasonDependency},
		{name: "library released, mirror behind", installed: "installed = glibc-1.1-1-x86_64\n", state: "1.1-1",
			want: heldWait, reason: "waiting for glibc==1.1-1"},
		{name: "library newer, state not readable", installed: "installed = glibc-1.1-1-x86_64\n", state: "-",
			want: heldWait, reason: "waiting for mirror"},
		// bar stands in for it in stable
		{name: "not in stable", depends: "depend = baz\n", installed: "installed = baz-1.0-1-x86_64\n", want: heldDrop,
			reason: dropReasonDependency},
		{name: "other package newer", installed: "installed = cmake-9.0-1-x86_64\n"},
		{name: "no .BUILDINFO", want: heldDrop, reason: dropReasonUnusable},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			withPublishDirs(t)
			withRepoManager(t)
			withSyncDB(t, map[string]string{testkit.Consumer: "baz", testkit.Glibc: "libc.so=6-64"})
			stateFile(t, testkit.Consumer)
			stateFile(t, testkit.Glibc)
			state := filepath.Join(conf.Basedir.Work, stateDir, testkit.RepoExtra+"-"+conf.Arch, testkit.Glibc)
			switch tt.state {
			case "":
			case "-":
				if err := os.Remove(state); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.WriteFile(state, []byte(testkit.StateLine(testkit.Glibc, tt.state)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			members := []testkit.TarMember{{Name: "usr/bin/foo", Content: linked}}
			if tt.installed != "" {
				members = append(members, testkit.TarMember{Name: ".BUILDINFO", Content: []byte(tt.installed)})
			}
			file := signedArchive(t, t.TempDir(), heldFile,
				"pkgname = foo\npkgbase = foo\npkgver = 1.0-2.1\narch = x86_64\n"+tt.depends, members...)
			held := heldRow{level: &level{name: levelTesting}, row: &ent.DBPackage{
				Pkgbase: heldBase, Packages: []string{heldBase}, MaxVersionBase: "1.0-2", BuildNo: 1, LastVersionBuild: testkit.VersionNew,
			}}

			j := judgeHeld(&ProtoPackage{Pkgbase: heldBase, March: testkit.MarchV3, DBPackage: &ent.DBPackage{}}, held,
				[]string{file}, []string{file + ".sig"})
			if got, reason := j.outcome(); got != tt.want || reason != tt.reason {
				t.Errorf("got outcome %d (%s), want %d (%s): %+v", got, reason, tt.want, tt.reason, j)
			}
		})
	}
}
