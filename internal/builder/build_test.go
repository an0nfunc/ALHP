package builder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Morganamilo/go-srcinfo"
	"github.com/c2h5oh/datasize"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgver"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// Versions shared by the build-number tests, named to keep the tables readable.
const (
	verOldRel1 = "1.0-1"
	verOldRel2 = "1.0-2"
	verNewRel1 = "1.1-1"
	verNewRel2 = "1.1-2"
	// upstream carrying a build number of its own
	verOldRel1Sub1 = "1.0-1.1"
	verOldRel1Sub3 = "1.0-1.3"
	verOldRel1Sub2 = "1.0-1.2"
)

type nextBuildNoCase struct {
	name           string
	version        string
	upstreamPkgRel string
	maxVersionBase string
	buildNo        int
	wantBuildNo    int
	wantMaxVersion string
}

// nextBuildNoCases is shared with TestLevelBuildNo, where a stable counter of
// zero must give the same numbers.
var nextBuildNoCases = []nextBuildNoCase{
	{
		name:           "first build of a package",
		version:        verOldRel1,
		upstreamPkgRel: "1",
		wantBuildNo:    1,
		wantMaxVersion: verOldRel1,
	},
	{
		name:           "new upstream version restarts",
		version:        verNewRel1,
		upstreamPkgRel: "1",
		maxVersionBase: verOldRel1,
		buildNo:        3,
		wantBuildNo:    1,
		wantMaxVersion: verNewRel1,
	},
	{
		name:           "rebuild of the published version",
		version:        verOldRel1,
		upstreamPkgRel: "1",
		maxVersionBase: verOldRel1,
		buildNo:        1,
		wantBuildNo:    2,
		wantMaxVersion: verOldRel1,
	},
	{
		// the kpipewire case: a drift build from main published 1.0-2.1,
		// housekeeping purged it because upstream never released -2, the
		// rebuild went to -1, and upstream then released -2 for real
		name:           "upstream walking a version back",
		version:        verOldRel1,
		upstreamPkgRel: "1",
		maxVersionBase: verOldRel2,
		buildNo:        1,
		wantBuildNo:    2,
		wantMaxVersion: verOldRel2,
	},
	{
		name:           "returning to a version already published",
		version:        verOldRel2,
		upstreamPkgRel: "2",
		maxVersionBase: verOldRel2,
		buildNo:        2,
		wantBuildNo:    3,
		wantMaxVersion: verOldRel2,
	},
	{
		// the mark records the base, not the version: upstream 1 and
		// upstream 1.4 both publish into 1.N and share a namespace
		name:           "clears a build number upstream owns",
		version:        "1.0-1.4",
		upstreamPkgRel: "1.4",
		wantBuildNo:    5,
		wantMaxVersion: verOldRel1,
	},
	{
		name:           "upstream fractional bump does not restart",
		version:        "1.0-1.1",
		upstreamPkgRel: "1.1",
		maxVersionBase: verOldRel1,
		buildNo:        2,
		wantBuildNo:    3,
		wantMaxVersion: verOldRel1,
	},
}

func TestNextBuildNo(t *testing.T) {
	t.Parallel()

	for _, tt := range nextBuildNoCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := &ProtoPackage{
				Version:   tt.version,
				Srcinfo:   &srcinfo.Srcinfo{PackageBase: srcinfo.PackageBase{Pkgrel: tt.upstreamPkgRel}},
				DBPackage: &ent.DBPackage{MaxVersionBase: tt.maxVersionBase, BuildNo: tt.buildNo},
			}

			buildNo, maxVersionBase, err := p.nextBuildNo()
			if err != nil {
				t.Fatalf("nextBuildNo: %v", err)
			}
			if buildNo != tt.wantBuildNo {
				t.Errorf("nextBuildNo: expected build number %d, got %d", tt.wantBuildNo, buildNo)
			}
			if maxVersionBase != tt.wantMaxVersion {
				t.Errorf("nextBuildNo: expected max version %s, got %s", tt.wantMaxVersion, maxVersionBase)
			}
		})
	}
}

// Reuse is what breaks mirrors and pacman caches, so it is the property worth
// pinning rather than any individual number these histories happen to produce.
func TestNextBuildNoNeverReusesAFilename(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// stands in for what seedBuildNo would have written, so a history
		// starting mid-life is covered too
		seed     ent.DBPackage
		versions []string
	}{
		{
			name:     "upstream walking back and forth",
			versions: []string{verOldRel1, verOldRel2, verOldRel1, verOldRel2, verNewRel1, verOldRel2, verNewRel1, verNewRel2},
		},
		{
			// upstream 1 and upstream 1.1 both publish into 1.N, so a
			// fractional bump must not be read as a new namespace
			name:     "upstream bumping its own pkgrel fraction",
			versions: []string{verOldRel1, verOldRel1, verOldRel1Sub1, verOldRel1Sub1, verOldRel1Sub2, verOldRel1},
		},
		{
			// a row purged before the counters existed: repo_version is gone,
			// last_version_build is what seedBuildNo has to read
			name:     "seeded from a prior life",
			seed:     seededRow("", verOldRel1Sub3),
			versions: []string{verOldRel1, verOldRel2, verOldRel1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pkgbuild := filepath.Join(t.TempDir(), "PKGBUILD")
			dbPkg := tc.seed
			published := make(map[string]bool, len(tc.versions))

			for i, version := range tc.versions {
				upstreamPkgRel := pkgver.PkgRel(version)
				if err := os.WriteFile(pkgbuild, []byte("pkgrel="+upstreamPkgRel+"\n"), 0o600); err != nil {
					t.Fatalf("unable to write temp. PKGBUILD: %v", err)
				}

				p := &ProtoPackage{
					Version:   version,
					Pkgbuild:  pkgbuild,
					Srcinfo:   &srcinfo.Srcinfo{PackageBase: srcinfo.PackageBase{Pkgrel: upstreamPkgRel}},
					DBPackage: &dbPkg,
				}

				buildNo, maxVersionBase, err := p.nextBuildNo()
				if err != nil {
					t.Fatalf("build %d of %s: nextBuildNo: %v", i, version, err)
				}
				dbPkg.BuildNo, dbPkg.MaxVersionBase = buildNo, maxVersionBase

				if err := p.increasePkgRel(t.Context(), buildNo); err != nil {
					t.Fatalf("build %d of %s: increasePkgRel: %v", i, version, err)
				}
				if published[p.Version] {
					t.Fatalf("build %d of %s republished %s", i, version, p.Version)
				}
				published[p.Version] = true
			}
		})
	}
}

// TestClassifySetupErr pins which setupBuildDir failures may reach buildQueue's
// purge: only an error nothing anticipates. A gitlab outage is a delay, and a
// host fault or a shutdown leaves the published build alone.
func TestClassifySetupErr(t *testing.T) {
	t.Parallel()

	unavailable := fmt.Errorf("%w: cloning pkg at 1-1: %w", upstream.ErrSourceUnavailable, upstream.ErrUpstreamUnavailable)
	for _, tc := range []struct {
		name     string
		canceled bool
		err      error
		want     setupOutcome
	}{
		{"invalid meta", false, upstream.CheckMetaName("pkgbase", "a/b"), setupInvalidMeta},
		{"source unavailable", false, unavailable, setupSourceDelayed},
		{"host fault", false, fmt.Errorf("%w: copying: %w", ErrorNotEligible, syscall.ENOSPC), setupNotEligible},
		{"source unavailable at shutdown", true, unavailable, setupNotEligible},
		{"unknown", false, errors.New("something new"), setupFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.canceled {
				cancel()
			}
			if got := classifySetupErr(ctx, tc.err); got != tc.want {
				t.Errorf("classifySetupErr(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}
}

func TestStageArtifacts(t *testing.T) {
	t.Parallel()

	const (
		first  = "foo-1.0-1.1-x86_64.pkg.tar.zst"
		second = "foo-docs-1.0-1.1-any.pkg.tar.zst"
	)
	sources := func(t *testing.T, missing string) []string {
		t.Helper()

		dir := t.TempDir()
		var files []string
		for _, name := range []string{first, first + ".sig", second} {
			path := filepath.Join(dir, name)
			files = append(files, path)
			if name == missing {
				continue
			}
			if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return files
	}
	staged := func(t *testing.T, dir string) []string {
		t.Helper()

		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}

	t.Run("all copied", func(t *testing.T) {
		t.Parallel()

		holding := filepath.Join(t.TempDir(), waitingDir)
		got, err := stageArtifacts(sources(t, ""), holding)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{filepath.Join(holding, first), filepath.Join(holding, second)}
		if !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
		if names := staged(t, holding); !slices.Equal(names, []string{first, first + ".sig", second}) {
			t.Errorf("staged %v", names)
		}
	})

	for _, missing := range []string{first + ".sig", second} {
		t.Run("missing "+missing, func(t *testing.T) {
			t.Parallel()

			holding := t.TempDir()
			if _, err := stageArtifacts(sources(t, missing), holding); err == nil {
				t.Fatal("no error for a missing source")
			}
			if names := staged(t, holding); len(names) != 0 {
				t.Errorf("a failed staging left %v behind", names)
			}
		})
	}

	t.Run("holding dir not creatable", func(t *testing.T) {
		t.Parallel()

		parent := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(parent, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := stageArtifacts(sources(t, ""), filepath.Join(parent, waitingDir)); err == nil {
			t.Error("no error for a holding dir below a regular file")
		}
	})
}

// The publish takes a staged build only if its row says built, so the row is written
// before anything is staged.
//
// not parallel: conf, db and the keyring are shared
func TestStageBuild(t *testing.T) { //nolint:paralleltest
	const file = "foo-1.0-1.1-x86_64.pkg.tar.zst"
	withSigningKey(t)
	for _, tt := range []struct { //nolint:paralleltest
		name string
		// fail is part of the update that fails
		fail string
		// stop: the build was over when a shutdown came
		stop bool
		// blocked: the waiting directory cannot be written
		blocked bool
		staged  bool
	}{
		{name: "staged", staged: true},
		{name: "shutdown", stop: true, staged: true},
		{name: "row not written", fail: verOldRel1Sub1},
		{name: "not staged", blocked: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			waiting, _, _ := withPublishDirs(t)
			withRepoManager(t)
			fake := withFakeDB(t, &ent.DBPackage{ID: 1, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase}})
			row := dbRow(t, 1)
			fake.fail = tt.fail
			if tt.blocked {
				if err := os.WriteFile(filepath.Dir(waiting), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.stop {
				cancel()
			}
			built := filepath.Join(t.TempDir(), file)
			testkit.WriteTestPackage(t, built, []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: testkit.PkgInfo("foo", "foo")}})
			p := &ProtoPackage{Pkgbase: testkit.Pkgbase, FullRepo: publishRepo, DBPackage: row, PkgFiles: []string{built}}

			err := p.stageBuild(ctx, row.Update().SetStatus(dbpackage.StatusBuilt).SetLastVersionBuild(verOldRel1Sub1).SetTagRev("tag"))
			if tt.staged != (err == nil) || err != nil && !errors.Is(err, ErrorNotEligible) {
				t.Errorf("stageBuild() = %v, want staged %t", err, tt.staged)
			}
			var want []string
			if tt.staged {
				want = withSig(file)
			}
			if !tt.blocked {
				if got := dirNames(t, waiting); !slices.Equal(got, want) {
					t.Errorf("staged %v, want %v", got, want)
				}
			}
			if got := len(fake.updated(string(dbpackage.StatusBuilt), verOldRel1Sub1)) == 1; got != (tt.fail == "") {
				t.Errorf("row written: %t (%v)", got, fake.updates)
			}
			// with the tag of the state, the queue would pass over it
			if got := len(fake.updated(string(dbpackage.StatusQueued), `"tag_rev" = NULL`)) == 1; got == tt.staged {
				t.Errorf("queued again: %t (%v)", got, fake.updates)
			}
		})
	}
}

// not parallel: conf, db and buildManager are shared
func TestCheckArtifacts(t *testing.T) { //nolint:paralleltest
	setup := func(t *testing.T, member string) (p *ProtoPackage, fake *fakeDB, logFile string) {
		t.Helper()
		withPublishDirs(t)
		withRepoManager(t)
		fake = withFakeDB(t, &ent.DBPackage{ID: 1, Pkgbase: testkit.Linux, Packages: []string{testkit.Linux}})
		file := filepath.Join(t.TempDir(), "linux-7.3.6.arch1-2.1-x86_64.pkg.tar.zst")
		testkit.WriteTestPackage(t, file, []testkit.TarMember{
			{Name: pkgfile.PkginfoName, Content: testkit.PkgInfo(testkit.Linux, testkit.Linux)}, {Name: member, Content: []byte("image")}})
		p = &ProtoPackage{Pkgbase: testkit.Linux, FullRepo: publishRepo, March: testkit.MarchV3, Version: "7.3.6.arch1-2.1",
			DBPackage: dbRow(t, 1), State: &upstream.StateInfo{TagRev: "tag"}, PkgFiles: []string{file}}
		logFile = filepath.Join(p.level.logDir(p.March), p.Pkgbase+".log")
		return p, fake, logFile
	}

	t.Run("kernel release refused", func(t *testing.T) { //nolint:paralleltest
		p, fake, logFile := setup(t, "usr/lib/modules/7.3.6-arch1-2.1/vmlinuz")
		_, _, err := p.checkArtifacts(t.Context(), time.Now(), "")
		if err == nil || errors.Is(err, ErrorNotEligible) {
			t.Errorf("checkArtifacts() = %v, want a refusal", err)
		}
		if got := dirNames(t, p.level.targetDir(p.FullRepo)); len(got) != 0 {
			t.Errorf("staged %v", got)
		}
		if len(fake.updated(string(dbpackage.StatusFailed), SkipReasonKernelRelease)) != 1 {
			t.Errorf("not recorded as failed: %v", fake.updates)
		}
		if _, err := os.Stat(logFile); err != nil {
			t.Error(err)
		}
	})
	t.Run("stale log not removable", func(t *testing.T) { //nolint:paralleltest
		p, fake, logFile := setup(t, "usr/bin/foo")
		// a directory with something in it
		if err := os.MkdirAll(filepath.Join(logFile, "x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := p.checkArtifacts(t.Context(), time.Now(), ""); !errors.Is(err, ErrorNotEligible) {
			t.Errorf("%v would withdraw the published version", err)
		}
		if len(fake.updated(string(dbpackage.StatusQueued))) != 1 {
			t.Errorf("not queued again: %v", fake.updates)
		}
	})
}

func TestLevelBuildNo(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		versionBase string
		upstreamNo  int
		own, stable buildCounter
		wantBuildNo int
		wantMaxBase string
	}{
		{name: "new base", versionBase: verOldRel1, wantBuildNo: 1, wantMaxBase: verOldRel1},
		{name: "base the level row numbered", versionBase: verOldRel1, own: buildCounter{verOldRel1, 2},
			wantBuildNo: 3, wantMaxBase: verOldRel1},
		{name: "stable numbered the base higher", versionBase: verOldRel1, own: buildCounter{verOldRel1, 1},
			stable: buildCounter{verOldRel1, 4}, wantBuildNo: 5, wantMaxBase: verOldRel1},
		{name: "stable numbered the base lower", versionBase: verOldRel1, own: buildCounter{verOldRel1, 3},
			stable: buildCounter{verOldRel1, 1}, wantBuildNo: 4, wantMaxBase: verOldRel1},
		{name: "new base for the level, stable numbered it", versionBase: verOldRel2, own: buildCounter{verOldRel1, 2},
			stable: buildCounter{verOldRel2, 3}, wantBuildNo: 4, wantMaxBase: verOldRel2},
		{name: "upstream's own number above both", versionBase: verOldRel1, upstreamNo: 6, own: buildCounter{verOldRel1, 2},
			stable: buildCounter{verOldRel1, 3}, wantBuildNo: 7, wantMaxBase: verOldRel1},
		{name: "stable counter on another base", versionBase: verOldRel2, own: buildCounter{verOldRel2, 1},
			stable: buildCounter{verOldRel1, 9}, wantBuildNo: 2, wantMaxBase: verOldRel2},
	}
	for _, tt := range tests {
		buildNo, maxBase := levelBuildNo(tt.versionBase, tt.upstreamNo, tt.own, tt.stable)
		if buildNo != tt.wantBuildNo || maxBase != tt.wantMaxBase {
			t.Errorf("%s: got %d %s, want %d %s", tt.name, buildNo, maxBase, tt.wantBuildNo, tt.wantMaxBase)
		}
	}

	for _, tt := range nextBuildNoCases {
		_, upstreamNo, err := pkgver.SplitPkgRel(tt.upstreamPkgRel)
		if err != nil {
			t.Fatal(err)
		}
		buildNo, maxBase := levelBuildNo(pkgver.Upstream(tt.version), upstreamNo,
			buildCounter{tt.maxVersionBase, tt.buildNo}, buildCounter{})
		if buildNo != tt.wantBuildNo || maxBase != tt.wantMaxVersion {
			t.Errorf("zero stable counter, %s: got %d %s, want %d %s", tt.name, buildNo, maxBase,
				tt.wantBuildNo, tt.wantMaxVersion)
		}
	}
}

// TestRuntimePkgFiles pins which artifacts the soname and version-bound scans
// see: debug packages drop out, a package merely named *-debug stays in, and so
// does an archive that cannot be read, so the scan reports it instead of this
// filter hiding it.
func TestRuntimePkgFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, pkgname, pkgbase, xdata string) string {
		path := filepath.Join(dir, name)
		body := append(testkit.PkgInfo(pkgname, pkgbase), xdata...)
		testkit.WriteTestPackage(t, path, []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: body}})
		return path
	}

	plain := write("ruby-3.4.3-2.1-x86_64.pkg.tar.zst", "ruby", "ruby", "xdata = pkgtype=pkg\n")
	debug := write("ruby-debug-3.4.3-2.1-x86_64.pkg.tar.zst", "ruby-debug", "ruby", "xdata = pkgtype=debug\n")
	gem := write("ruby-debug-1.11.1-1.1-x86_64.pkg.tar.zst", "ruby-debug", "ruby-debug", "xdata = pkgtype=pkg\n")
	corrupt := filepath.Join(dir, "foo-debug-1.0-1-x86_64.pkg.tar.zst")
	if err := os.WriteFile(corrupt, []byte("not a zstd stream"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &ProtoPackage{PkgFiles: []string{plain, debug, gem, corrupt}}
	if got, want := p.runtimePkgFiles(), []string{plain, gem, corrupt}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestSetupBuildDirCopiesCachedTree covers what the per-march copy exists for:
// the build edits its tree in place, and the cached checkout every other march
// copies from must not see it.
// not parallel: withConf mutates the package-level conf
func TestSetupBuildDirCopiesCachedTree(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Basedir.Work = t.TempDir()

	var calls atomic.Int64
	u := clonedBy(t, testkit.FakeClone(&calls))

	state := &upstream.StateInfo{TagVer: testkit.Tag, TagRev: testkit.TagRev(t, testkit.Tag)}
	setup := func(march string) string {
		t.Helper()
		p := &ProtoPackage{Pkgbase: testkit.Pkgbase, Version: testkit.Tag, March: march, State: state}
		dir, err := p.setupBuildDir(t.Context(), u)
		if err != nil {
			t.Fatalf("setupBuildDir(%s): %v", march, err)
		}
		if p.Pkgbuild != filepath.Join(dir, "PKGBUILD") {
			t.Errorf("Pkgbuild = %q, want it inside %q", p.Pkgbuild, dir)
		}

		return dir
	}

	v3 := setup(testkit.MarchV3)
	if want := filepath.Join(conf.Basedir.Work, buildDir, testkit.MarchV3, testkit.Pkgbase+"-"+testkit.Tag); v3 != want {
		t.Errorf("build dir = %q, want %q", v3, want)
	}
	if err := os.Truncate(filepath.Join(v3, "PKGBUILD"), 0); err != nil {
		t.Fatal(err)
	}

	cache, err := u.Tree(t.Context(), testkit.Pkgbase, state.TagVer, state.TagRev)
	if err != nil {
		t.Fatal(err)
	}
	cached, err := os.ReadFile(filepath.Join(cache, "PKGBUILD"))
	if err != nil || len(cached) == 0 {
		t.Fatalf("editing a march's PKGBUILD reached the cached checkout (%q, %v)", cached, err)
	}

	v4 := setup("x86-64-v4")
	if got, err := os.ReadFile(filepath.Join(v4, "PKGBUILD")); err != nil || !bytes.Equal(got, cached) {
		t.Errorf("second march's PKGBUILD = %q, %v; want %q", got, err, cached)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("two marches cloned %d times, want 1", n)
	}
}

// TestSetupBuildDirHostFault covers the local steps after the fetch: a host that
// cannot create the build dir says nothing about the package, so it must neither
// purge nor read as an outage.
// not parallel: withConf mutates the package-level conf
func TestSetupBuildDirHostFault(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Basedir.Work = t.TempDir()
	if err := os.WriteFile(filepath.Join(conf.Basedir.Work, buildDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	u := clonedBy(t, testkit.FakeClone(new(atomic.Int64)))
	p := &ProtoPackage{
		Pkgbase: testkit.Pkgbase, Version: testkit.Tag, March: testkit.MarchV3,
		State: &upstream.StateInfo{TagVer: testkit.Tag, TagRev: testkit.TagRev(t, testkit.Tag)},
	}
	_, err := p.setupBuildDir(t.Context(), u)

	if !errors.Is(err, ErrorNotEligible) || errors.Is(err, upstream.ErrSourceUnavailable) {
		t.Errorf("setupBuildDir = %v, want ErrorNotEligible and not ErrSourceUnavailable", err)
	}
	if got := classifySetupErr(t.Context(), err); got != setupNotEligible {
		t.Errorf("classifySetupErr(%v) = %d, want setupNotEligible", err, got)
	}
}

// not parallel: withConf mutates the package-level conf
func TestSetupBuildDirLeavesNothingOnFetchFailure(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Basedir.Work = t.TempDir()

	u := clonedBy(t, testkit.TransientClone(new(atomic.Int64)))

	p := &ProtoPackage{
		Pkgbase: testkit.Pkgbase, Version: testkit.Tag, March: testkit.MarchV3,
		State: &upstream.StateInfo{TagVer: testkit.Tag, TagRev: testkit.TagRev(t, testkit.Tag)},
	}
	_, err := p.setupBuildDir(t.Context(), u)
	if got := classifySetupErr(t.Context(), err); got != setupSourceDelayed {
		t.Errorf("classifySetupErr(%v) = %d, want setupSourceDelayed", err, got)
	}
	if _, err := os.Stat(filepath.Join(conf.Basedir.Work, buildDir, testkit.MarchV3)); !os.IsNotExist(err) {
		t.Errorf("a failed fetch left a build dir behind: %v", err)
	}
}

// TestKillReasonCoversEveryCause guards the pairing housekeeping depends on: a
// cause we kill for must map to a skip reason, and that skip reason must be in the
// set the requeue path refuses, or the build is rebuilt straight back into the hang.
func TestKillReasonCoversEveryCause(t *testing.T) {
	t.Parallel()

	for _, cause := range []error{sandbox.ErrBuildStalled, sandbox.ErrBuildSilent, sandbox.ErrBuildTimeout} {
		metric, skipReason, ok := killReason(cause)
		if !ok {
			t.Errorf("killReason(%v) reported the build was not killed by us", cause)
			continue
		}
		if metric == "" || skipReason == "" {
			t.Errorf("killReason(%v) = %q, %q, want both non-empty", cause, metric, skipReason)
		}
		if !slices.Contains(killSkipReasons, skipReason) {
			t.Errorf("skip reason %q for %v is missing from killSkipReasons, "+
				"housekeeping would requeue the build into the same hang", skipReason, cause)
		}
	}

	if _, _, ok := killReason(errors.New("some build error")); ok {
		t.Error("killReason reported an unrelated error as one of our kills")
	}
}

// Only a pinned build whose PKGBUILD can't be read may withdraw the published build.
func TestReadVersionUnreadable(t *testing.T) {
	t.Parallel()
	needMakepkg(t)

	const good = "pkgbase = nettle\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = any\n\npkgname = nettle\n"
	for _, tt := range []struct {
		name, drift string
		srcinfo     string
		link        bool
		keeps       bool
	}{
		{name: "pinned build", srcinfo: good},
		{name: "drift build without .SRCINFO", drift: testkit.Tag, keeps: true},
		{name: "drift build with a broken .SRCINFO", drift: testkit.Tag, srcinfo: "pkgver\n", keeps: true},
		{name: "drift build with a linked .SRCINFO", drift: testkit.Tag, srcinfo: good, link: true, keeps: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			info := filepath.Join(dir, ".SRCINFO")
			if tt.link {
				outside := filepath.Join(t.TempDir(), "srcinfo")
				if err := os.Symlink(outside, info); err != nil {
					t.Fatal(err)
				}
				info = outside
			}
			p := &ProtoPackage{Pkgbase: testkit.Pkgbase, DriftVersion: tt.drift, Pkgbuild: filepath.Join(dir, "PKGBUILD")}
			for file, body := range map[string]string{p.Pkgbuild: "exit 1\n", info: tt.srcinfo} {
				if body == "" {
					continue
				}
				if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			err := p.readVersion(t.Context())
			if err == nil {
				t.Fatalf("read version %q", p.Version)
			}
			if got := errors.Is(err, ErrorNotEligible); got != tt.keeps {
				t.Errorf("%v keeps the published build: %t, want %t", err, got, tt.keeps)
			}
		})
	}
}

// A kill for lack of memory says nothing about the package. The published build stays,
// the version is tried again and the memory it used is recorded.
// not parallel: db and buildManager are shared
func TestRetryOutOfMemory(t *testing.T) { //nolint:paralleltest
	for _, tt := range []struct { //nolint:paralleltest
		name     string
		recorded *int64
		peak     int64
		want     string
	}{
		{name: "never measured", peak: 33_000_000, want: "33000000"},
		{name: "needs more than before", recorded: new(int64(12_000_000)), peak: 33_000_000, want: "33000000"},
		{name: "killed early", recorded: new(int64(12_000_000)), peak: 5_000_000, want: "12000000"},
		{name: "needs more than the limit", peak: 90_000_000, want: "83886080"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			withRepoManager(t)
			withConf(t)
			conf.Build.MemoryLimit, conf.Build.SoloMemoryLimit = 50*datasize.GB, 80*datasize.GB
			fake := withFakeDB(t, &ent.DBPackage{
				ID: 1, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase}, Repository: testkit.RepoExtra,
				March: testkit.MarchV3, Status: dbpackage.StatusBuilding,
			})
			p := &ProtoPackage{
				Pkgbase: testkit.Pkgbase, Version: testkit.Tag, March: testkit.MarchV3, FullRepo: publishRepo,
				Srcinfo: &srcinfo.Srcinfo{}, DBPackage: dbRow(t, 1),
			}
			p.DBPackage.MaxRss = tt.recorded

			for i := range maxMemoryRetries {
				if !p.retryOutOfMemory(t.Context(), tt.peak) {
					t.Fatalf("try %d was not queued again", i+1)
				}
			}
			if got := len(fake.updated(string(dbpackage.StatusQueued), `"max_rss"`, tt.want)); got != maxMemoryRetries {
				t.Errorf("queued again with %s kB %d times, want %d (%v)", tt.want, got, maxMemoryRetries, fake.updates)
			}
			if p.retryOutOfMemory(t.Context(), tt.peak) {
				t.Error("queued again past the limit, so the failure is never recorded")
			}
		})
	}
}
