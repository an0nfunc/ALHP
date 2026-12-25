package builder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Jguer/go-alpm/v2"
	"github.com/Morganamilo/go-srcinfo"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgver"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// mozillaPrimary is the shape validpgpkeys takes: a primary fingerprint, with
// the signing subkey it carries named nowhere.
const mozillaPrimary = "14F26682D0916CDD81E37B6D61B7B526D98F0353"

const PkgbuildTest = `# Maintainer: Jan Alexander Steffens (heftig) <heftig@archlinux.org>

pkgname=gnome-todo
pkgver=41.0+r69+ga9a5b7cd
pkgrel=1
pkgdesc="Task manager for GNOME"
url="https://wiki.gnome.org/Apps/Todo"
arch=(x86_64)
license=(GPL)
depends=(evolution-data-server libpeas python gtk4 libportal-gtk4 libadwaita)
makedepends=(gobject-introspection appstream-glib git meson yelp-tools)
groups=(gnome-extra)
_commit=a9a5b7cdde0244331d2d49220f04018be60c018e  # master
source=("git+https://gitlab.gnome.org/GNOME/gnome-todo.git#commit=$_commit")
sha256sums=('SKIP')

pkgver() {
  cd $pkgname
  git describe --tags | sed 's/^GNOME_TODO_//;s/_/./g;s/[^-]*-g/r&/;s/-/+/g'

}

prepare() {
  cd $pkgname
}

build() {
  arch-meson $pkgname build
  meson compile -C build
}

check() (
  glib-compile-schemas "${GSETTINGS_SCHEMA_DIR:=$PWD/$pkgname/data}"
  export GSETTINGS_SCHEMA_DIR

  meson test -C build --print-errorlogs
)

package() {
  meson install -C build --destdir "$pkgdir"
}

# vim:set sw=2 et:
`

const PkgbuildTestWithPkgrelSub = `# Maintainer: Jan Alexander Steffens (heftig) <heftig@archlinux.org>

pkgname=gnome-todo
pkgver=41.0+r69+ga9a5b7cd
pkgrel=1.1
pkgdesc="Task manager for GNOME"
url="https://wiki.gnome.org/Apps/Todo"
arch=(x86_64)
license=(GPL)
depends=(evolution-data-server libpeas python gtk4 libportal-gtk4 libadwaita)
makedepends=(gobject-introspection appstream-glib git meson yelp-tools)
groups=(gnome-extra)
_commit=a9a5b7cdde0244331d2d49220f04018be60c018e  # master
source=("git+https://gitlab.gnome.org/GNOME/gnome-todo.git#commit=$_commit")
sha256sums=('SKIP')

pkgver() {
  cd $pkgname
  git describe --tags | sed 's/^GNOME_TODO_//;s/_/./g;s/[^-]*-g/r&/;s/-/+/g'

}

prepare() {
  cd $pkgname
}

build() {
  arch-meson $pkgname build
  meson compile -C build
}

check() (
  glib-compile-schemas "${GSETTINGS_SCHEMA_DIR:=$PWD/$pkgname/data}"
  export GSETTINGS_SCHEMA_DIR

  meson test -C build --print-errorlogs
)

package() {
  meson install -C build --destdir "$pkgdir"
}

# vim:set sw=2 et:
`

const PkgbuildTestKernel = `pkgbase=linux
pkgname=("$pkgbase")
pkgver=7.3.6.arch1
pkgrel=2
pkgdesc="Linux"
url="https://example.org"
arch=(x86_64)
license=(GPL-2.0-only)

export KBUILD_BUILD_HOST=archlinux

prepare() {
  echo "-$pkgrel" > localversion.10-pkgrel
}

package() {
  :
}
`

func TestCloneBranch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		useLatest bool
		tagVer    string
		want      string
	}{
		{"state-tag-default", false, "3.3-4", "3.3-4"},
		{"main-when-drift", true, "3.3-4", "main"},
		{"main-ignores-empty-tag", true, "", "main"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := &ProtoPackage{
				UseLatest: tc.useLatest,
				State:     &upstream.StateInfo{TagVer: tc.tagVer},
			}
			if got := p.cloneBranch(); got != tc.want {
				t.Errorf("cloneBranch() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSkipReasonsDistinct(t *testing.T) { //nolint:paralleltest
	if SkipReasonAnyArch == SkipReasonAnyArchMoved {
		t.Fatal("any-arch skip reasons must remain distinguishable: callers and operators inspect skip_reason to tell why a package was dropped")
	}
}

func TestIncreasePkgRel(t *testing.T) { //nolint:paralleltest
	pkgbuild, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal("unable to setup temp. PKGBUILD")
	}
	defer func(name string) {
		_ = os.Remove(name)
	}(pkgbuild.Name())

	_, err = pkgbuild.WriteString(PkgbuildTest)
	if err != nil {
		t.Fatal("unable to write to temp. PKGBUILD")
	}
	_ = pkgbuild.Close()

	buildPkg := &ProtoPackage{
		Pkgbase:  "gnome-todo",
		Pkgbuild: pkgbuild.Name(),
	}

	err = buildPkg.increasePkgRel(t.Context(), 1)
	if err != nil {
		t.Logf("increasePkgRel: %v", err)
		t.Fail()
	}

	versionSplit := strings.Split(buildPkg.Version, "-")
	if versionSplit[len(versionSplit)-1] != "1.1" {
		t.Logf("increasePkgRel: expected 1.1 pkgrel, got: %s", buildPkg.Version)
		t.Fail()
	}

	buildPkg.Srcinfo = nil
	err = buildPkg.genSrcinfo(t.Context())
	if err != nil {
		t.Logf("increasePkgRel: %v", err)
		t.Fail()
	}

	if buildPkg.Srcinfo.Pkgrel != "1.1" {
		t.Logf("increasePkgRel: expected 1.1 pkgrel, got: %s", buildPkg.Srcinfo.Pkgrel)
		t.Fail()
	}
}

func TestIncreasePkgRelWithPkgSub(t *testing.T) { //nolint:paralleltest
	pkgbuild, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal("unable to setup temp. PKGBUILD")
	}
	defer func(name string) {
		_ = os.Remove(name)
	}(pkgbuild.Name())

	_, err = pkgbuild.WriteString(PkgbuildTestWithPkgrelSub)
	if err != nil {
		t.Fatal("unable to write to temp. PKGBUILD")
	}
	_ = pkgbuild.Close()

	buildPkg := &ProtoPackage{
		Pkgbase:  "gnome-todo",
		Pkgbuild: pkgbuild.Name(),
	}

	// upstream already owns 1.1, so the build number has to clear it; passing
	// one that does not is a caller bug and must not silently republish 1.1
	if err := buildPkg.increasePkgRel(t.Context(), 1); err == nil {
		t.Logf("increasePkgRel: expected build number 1 to be rejected against upstream pkgrel 1.1, got %s",
			buildPkg.Version)
		t.Fail()
	}

	err = buildPkg.increasePkgRel(t.Context(), 2)
	if err != nil {
		t.Logf("increasePkgRel: %v", err)
		t.Fail()
	}

	versionSplit := strings.Split(buildPkg.Version, "-")
	if versionSplit[len(versionSplit)-1] != "1.2" {
		t.Logf("increasePkgRel: expected 1.2 pkgrel, got: %s", buildPkg.Version)
		t.Fail()
	}

	buildPkg.Srcinfo = nil
	err = buildPkg.genSrcinfo(t.Context())
	if err != nil {
		t.Logf("increasePkgRel: %v", err)
		t.Fail()
	}

	if buildPkg.Srcinfo.Pkgrel != "1.2" {
		t.Logf("increasePkgRel: expected 1.2 pkgrel, got: %s", buildPkg.Srcinfo.Pkgrel)
		t.Fail()
	}
}

func TestIncreasePkgRelPinsKernelRelease(t *testing.T) { //nolint:paralleltest
	pkgbuild := filepath.Join(t.TempDir(), "PKGBUILD")
	if err := os.WriteFile(pkgbuild, []byte(PkgbuildTestKernel), 0o600); err != nil {
		t.Fatalf("unable to write temp. PKGBUILD: %v", err)
	}

	buildPkg := &ProtoPackage{
		Pkgbase:  "linux",
		Pkgbuild: pkgbuild,
	}
	if err := buildPkg.increasePkgRel(t.Context(), 1); err != nil {
		t.Fatalf("increasePkgRel: %v", err)
	}

	if !strings.HasSuffix(buildPkg.Version, "-2.1") {
		t.Errorf("expected version to end in -2.1, got %s", buildPkg.Version)
	}

	content, err := os.ReadFile(pkgbuild)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"pkgrel=2.1", `echo "-2" > localversion.10-pkgrel`, "KBUILD_BUILD_HOST=alhp"} {
		if !strings.Contains(string(content), want) {
			t.Errorf("PKGBUILD lacks %q:\n%s", want, content)
		}
	}
	if strings.Contains(string(content), "$pkgrel") {
		t.Errorf("PKGBUILD still references $pkgrel:\n%s", content)
	}
}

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

// seededRow goes through the real seed helper so the histories below exercise
// the handoff into nextBuildNo rather than a hand-picked pair.
func seededRow(versions ...string) ent.DBPackage {
	base, buildNo := raiseBuildNo("", 0, versions...)
	return ent.DBPackage{MaxVersionBase: base, BuildNo: buildNo}
}

func TestRaiseBuildNo(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		base           string
		buildNo        int
		versions       []string
		wantMaxVersion string
		wantBuildNo    int
	}{
		{name: "nothing recorded", versions: []string{"", ""}},
		{name: "published version only", versions: []string{verOldRel1Sub3, ""}, wantMaxVersion: verOldRel1, wantBuildNo: 3},
		{
			// a purged row: repo_version is cleared, last_version_build is not
			name: "last build only", versions: []string{"", verOldRel1Sub2},
			wantMaxVersion: verOldRel1, wantBuildNo: 2,
		},
		{
			// the two dimensions peak in different versions, so taking either
			// version wholesale would walk the other one backwards. Both
			// orderings, since the caller's argument order is fixed
			name: "dimensions raised apart", versions: []string{"1.0-2.1", verOldRel1Sub3},
			wantMaxVersion: verOldRel2, wantBuildNo: 3,
		},
		{
			name: "dimensions raised apart, reversed", versions: []string{verOldRel1Sub3, "1.0-2.1"},
			wantMaxVersion: verOldRel2, wantBuildNo: 3,
		},
		{name: "unreadable version is skipped", versions: []string{"1.0-1.beta", verOldRel1Sub2}, wantMaxVersion: verOldRel1, wantBuildNo: 2},
		{name: "all unreadable", versions: []string{"1.0-1.beta"}},
		{
			// housekeeping reconciling a row against what is on disk: the row is
			// ahead in both dimensions, so nothing may move
			name: "row ahead of disk holds", base: verOldRel2, buildNo: 4, versions: []string{verOldRel1Sub2},
			wantMaxVersion: verOldRel2, wantBuildNo: 4,
		},
		{
			name: "disk ahead of row raises both", base: verOldRel1, buildNo: 1, versions: []string{"1.0-2.5"},
			wantMaxVersion: verOldRel2, wantBuildNo: 5,
		},
		{
			// the counter may not follow the base backwards
			name: "higher counter on a lower base", base: verOldRel2, buildNo: 1, versions: []string{"1.0-1.7"},
			wantMaxVersion: verOldRel2, wantBuildNo: 7,
		},
		{
			name: "unreadable disk version leaves the row alone", base: verOldRel1, buildNo: 2, versions: []string{"1.0-1.beta"},
			wantMaxVersion: verOldRel1, wantBuildNo: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			base, buildNo := raiseBuildNo(tc.base, tc.buildNo, tc.versions...)
			if base != tc.wantMaxVersion || buildNo != tc.wantBuildNo {
				t.Errorf("raiseBuildNo(%q, %d, %q) = %q, %d, want %q, %d", tc.base, tc.buildNo, tc.versions,
					base, buildNo, tc.wantMaxVersion, tc.wantBuildNo)
			}
		})
	}
}

// gpgStub puts a gpg on PATH that records every --recv-keys invocation and
// answers --list-keys as asked, so importKeys can be exercised without a keyring
// or a network. --recv-keys exits zero without importing, which is what a
// keyserver holding a key with no user IDs produces. Returns the path the calls
// are recorded to, which does not exist until one is made.
func gpgStub(t *testing.T, keysResolve bool) string {
	t.Helper()

	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")

	listExit := "1"
	if keysResolve {
		listExit = "0"
	}

	stub := "#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in\n" +
		"    --recv-keys) echo \"$@\" >> '" + calls + "'; exit 0 ;;\n" +
		"    --list-keys) exit " + listExit + " ;;\n  esac\ndone\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "gpg"), []byte(stub), 0o755); err != nil { //nolint:gosec
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	return calls
}

// TestAbsentKeysReportsUnknown covers the check importKeys reports on. GNUPGHOME
// is redirected because gpg creates a keybox and a trustdb on first use, and the
// suite must not write into the keyring of whoever runs it.
func TestAbsentKeysReportsUnknown(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not available")
	}
	t.Setenv("GNUPGHOME", t.TempDir())

	// a syntactically valid long key id that no keyring can resolve
	const unknown = "0000000000000000"

	absent := absentKeys(t.Context(), []string{unknown})
	if len(absent) != 1 || absent[0] != unknown {
		t.Errorf("absentKeys(%q) = %v, want [%q]", unknown, absent, unknown)
	}

	if absent := absentKeys(t.Context(), nil); absent != nil {
		t.Errorf("absentKeys(nil) = %v, want nil", absent)
	}

	// validpgpkeys is upstream text, and gpg has no positional boundary: read as
	// an option this one exits zero and lists the whole keyring, which without the
	// end-of-options guard reads as a key that is present
	const optionShaped = "--with-colons"

	absent = absentKeys(t.Context(), []string{optionShaped})
	if len(absent) != 1 || absent[0] != optionShaped {
		t.Errorf("absentKeys(%q) = %v, want [%q]", optionShaped, absent, optionShaped)
	}
}

// TestImportKeysWithoutValidPGPKeys guards the common case: most packages declare
// none, and those must not reach a keyserver at all.
func TestImportKeysWithoutValidPGPKeys(t *testing.T) { //nolint:paralleltest
	calls := gpgStub(t, true)

	p := &ProtoPackage{Srcinfo: &srcinfo.Srcinfo{}}
	if err := p.importKeys(t.Context()); err != nil {
		t.Fatalf("importKeys() with no validpgpkeys = %v, want nil", err)
	}

	if recorded, err := os.ReadFile(calls); err == nil {
		t.Errorf("a package declaring no keys still queried a keyserver: %s", recorded)
	}
}

// TestImportKeysFetchesEvenWhenKeysResolve pins the property that makes a key
// rotation recoverable. validpgpkeys names primary fingerprints, so a primary
// imported by an earlier build resolves even when the signing subkey upstream
// moved to is absent. Fetching only the keys that fail to resolve therefore
// fetches nothing in exactly the case that needs it.
func TestImportKeysFetchesEvenWhenKeysResolve(t *testing.T) { //nolint:paralleltest
	calls := gpgStub(t, true)

	p := &ProtoPackage{Srcinfo: &srcinfo.Srcinfo{
		PackageBase: srcinfo.PackageBase{ValidPGPKeys: []string{mozillaPrimary}},
	}}
	if err := p.importKeys(t.Context()); err != nil {
		t.Fatalf("importKeys() = %v, want nil", err)
	}

	recorded, err := os.ReadFile(calls)
	if err != nil {
		t.Fatalf("no --recv-keys was attempted, so a rotated subkey would never arrive: %v", err)
	}
	if !strings.Contains(string(recorded), mozillaPrimary) {
		t.Errorf("--recv-keys did not ask for the declared key: %s", recorded)
	}

	// the fetch takes the same upstream text the probe does, so it needs the same
	// end-of-options guard: an option-shaped entry is otherwise read as an option,
	// and one gpg accepts makes the round exit zero having fetched nothing
	if !strings.Contains(string(recorded), "--recv-keys -- ") {
		t.Errorf("--recv-keys was not given an end-of-options marker: %s", recorded)
	}
}

// TestImportKeysTriesEveryKeyserver guards the other half of the same property.
// A zero exit does not mean the key arrived: a server holding it without user IDs
// skips the import and still exits zero. Stopping at the first such server leaves
// the key absent when a later one would have supplied it.
func TestImportKeysTriesEveryKeyserver(t *testing.T) { //nolint:paralleltest
	calls := gpgStub(t, false)

	p := &ProtoPackage{Srcinfo: &srcinfo.Srcinfo{
		PackageBase: srcinfo.PackageBase{ValidPGPKeys: []string{mozillaPrimary}},
	}}
	err := p.importKeys(t.Context())
	if err == nil {
		t.Fatal("importKeys() = nil, want an error naming the key still absent")
	}
	if !strings.Contains(err.Error(), mozillaPrimary) {
		t.Errorf("error does not name the absent key: %v", err)
	}

	recorded, readErr := os.ReadFile(calls)
	if readErr != nil {
		t.Fatalf("no keyserver was queried: %v", readErr)
	}
	for _, keyserver := range keyservers {
		if !strings.Contains(string(recorded), keyserver) {
			t.Errorf("keyserver %q was never queried although the key stayed absent:\n%s", keyserver, recorded)
		}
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

// not parallel: withConf mutates the package-level conf
func TestIsBuilt(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Basedir.Work = t.TempDir()

	fullRepo := testkit.RepoExtra + "-" + testkit.MarchV3
	dir := filepath.Join(conf.Basedir.Work, waitingDir, fullRepo)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stage := func(file string) {
		if err := os.WriteFile(filepath.Join(dir, file), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	row := &ProtoPackage{FullRepo: fullRepo, DBPackage: &ent.DBPackage{Packages: []string{testkit.Linux}}}

	stage("linux-lts-6.12.1-1.1-x86_64.pkg.tar.zst")
	if built, err := row.IsBuilt(); err != nil || built {
		t.Errorf("a staged linux-lts made linux built: %t, %v", built, err)
	}

	stage("linux-6.12.1-1.1-x86_64.pkg.tar.zst")
	if built, err := row.IsBuilt(); err != nil || !built {
		t.Errorf("a staged linux did not make linux built: %t, %v", built, err)
	}

	if built, err := (&ProtoPackage{FullRepo: fullRepo}).IsBuilt(); err != nil || built {
		t.Errorf("a package without a row counted as built: %t, %v", built, err)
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

func TestBuildCap(t *testing.T) {
	t.Parallel()

	testingLevel := &level{name: levelTesting}
	tests := []struct {
		name           string
		level          *level
		timeout, limit time.Duration
		want           time.Duration
		wantCause      error
	}{
		{"stable without timeout", nil, 0, time.Hour, 0, sandbox.ErrBuildTimeout},
		{"stable with timeout", &level{}, 3 * time.Hour, time.Hour, 3 * time.Hour, sandbox.ErrBuildTimeout},
		{"pre-build without timeout", testingLevel, 0, time.Hour, time.Hour, errPrebuildLimit},
		{"pre-build, timeout above the limit", testingLevel, 3 * time.Hour, time.Hour, time.Hour, errPrebuildLimit},
		{"pre-build, timeout below the limit", testingLevel, 30 * time.Minute, time.Hour, 30 * time.Minute, sandbox.ErrBuildTimeout},
		{"pre-build without a limit", testingLevel, 3 * time.Hour, 0, 3 * time.Hour, sandbox.ErrBuildTimeout},
	}
	for _, tt := range tests {
		got, cause := buildCap(tt.level, tt.timeout, tt.limit)
		if got != tt.want || !errors.Is(cause, tt.wantCause) {
			t.Errorf("%s: got %s %v, want %s %v", tt.name, got, cause, tt.want, tt.wantCause)
		}
	}
}

// Every attempt at one upstream version gets a new build number, and the retry
// limit only works if they all count against the same key.
func TestSourceKeyAcrossAttempts(t *testing.T) { //nolint:paralleltest
	var counter retryCounter
	keys := make(map[string]struct{})
	for attempt := 1; attempt <= maxSourceRetries+1; attempt++ {
		pkgbuild, err := os.CreateTemp(t.TempDir(), "")
		if err != nil {
			t.Fatal("unable to setup temp. PKGBUILD")
		}
		if _, err := pkgbuild.WriteString(PkgbuildTest); err != nil {
			t.Fatal("unable to write to temp. PKGBUILD")
		}
		_ = pkgbuild.Close()

		p := &ProtoPackage{Pkgbase: "gnome-todo", FullRepo: "extra-x86-64-v3", Pkgbuild: pkgbuild.Name()}
		if err := p.increasePkgRel(t.Context(), attempt); err != nil {
			t.Fatalf("attempt %d: increasePkgRel: %v", attempt, err)
		}
		keys[p.sourceKey()] = struct{}{}
		if got, want := counter.again(p.sourceKey(), maxSourceRetries), attempt <= maxSourceRetries; got != want {
			t.Errorf("attempt %d (version %s): retried %t, want %t", attempt, p.Version, got, want)
		}
	}
	if len(keys) != 1 {
		t.Errorf("attempts at one upstream version used %d keys: %v", len(keys), keys)
	}
}

// syncPkg is a sync database package with nothing but make dependencies.
type syncPkg struct {
	alpm.IPackage

	makeDepends dependList
}

func (p syncPkg) MakeDepends() alpm.IDependList { return p.makeDepends } //nolint:ireturn

type dependList struct {
	alpm.IDependList

	depends []alpm.Depend
}

func (l dependList) Slice() []alpm.Depend { return l.depends }

func TestIsHaskell(t *testing.T) {
	t.Parallel()

	sync := func(names ...string) alpm.IPackage {
		var p syncPkg
		for _, name := range names {
			p.makeDepends.depends = append(p.makeDepends.depends, alpm.Depend{Name: name})
		}
		return p
	}
	src := func(makeDepends ...string) *srcinfo.Srcinfo {
		var s srcinfo.Srcinfo
		for _, name := range makeDepends {
			s.MakeDepends = append(s.MakeDepends, srcinfo.ArchString{Value: name})
		}
		return &s
	}

	tests := []struct {
		name string
		pkg  ProtoPackage
		want bool
	}{
		{"nothing known", ProtoPackage{}, false},
		{"sync ghc", ProtoPackage{SyncPkg: sync("haskell-hspec", "ghc")}, true},
		{"sync haskell-ghc", ProtoPackage{SyncPkg: sync("haskell-ghc")}, true},
		{"sync without ghc", ProtoPackage{SyncPkg: sync("ghc-libs", "cmake")}, false},
		{"srcinfo ghc", ProtoPackage{Srcinfo: src("ghc")}, true},
		{"srcinfo dropped ghc", ProtoPackage{Srcinfo: src("cmake"), SyncPkg: sync("ghc")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.pkg.isHaskell(); got != tt.want {
				t.Errorf("isHaskell() = %v, want %v", got, tt.want)
			}
		})
	}
}
