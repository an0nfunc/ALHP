package builder

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Morganamilo/go-srcinfo"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// clonedBy returns an upstream client that gets its checkouts from clone and
// tries only once.
func clonedBy(t *testing.T, clone func(ctx context.Context, url, ref, dir string) error) *upstream.Client {
	t.Helper()

	u, err := upstream.New(filepath.Join(t.TempDir(), sourceCacheDir), 0)
	if err != nil {
		t.Fatal(err)
	}
	u.Clone = clone
	return u
}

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

// TestSourceRefs covers which sources a package is built from: the recorded
// revision, or the tag of upstream's version when state.git lags behind it.
func TestSourceRefs(t *testing.T) {
	t.Parallel()

	rev := testkit.TagRev(t, "3.3-4")
	for _, tc := range []struct {
		name     string
		drift    string
		tagRev   string
		wantTag  string
		wantRef  string
		wantFail bool
	}{
		{"pinned", "", rev, "3.3-4", rev, false},
		{"pinned to another revision", "", testkit.Rev, "3.3-4", testkit.Rev, true},
		{"drift", "1:3.4~rc1-1", testkit.Rev, "1-3.4.rc1-1", "1-3.4.rc1-1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var cloned string
			clone := testkit.FakeClone(new(atomic.Int64))
			up := clonedBy(t, func(ctx context.Context, url, ref, dir string) error {
				cloned = ref
				return clone(ctx, url, ref, dir)
			})
			p := &ProtoPackage{
				Pkgbase:      testkit.Pkgbase,
				DriftVersion: tc.drift,
				State:        &upstream.StateInfo{TagVer: "3.3-4", TagRev: tc.tagRev},
			}

			_, err := p.checkout(t.Context(), up)
			if errors.Is(err, upstream.ErrSourceUnavailable) != tc.wantFail || (err != nil) != tc.wantFail {
				t.Errorf("checkout = %v, want ErrSourceUnavailable: %t", err, tc.wantFail)
			}
			if cloned != tc.wantTag {
				t.Errorf("cloned %q, want %q", cloned, tc.wantTag)
			}
			if got := p.srcinfoRef(); got != tc.wantRef {
				t.Errorf("srcinfoRef() = %q, want %q", got, tc.wantRef)
			}
		})
	}
}

// TestUnreleased covers a drift build whose tag has another version than
// upstream's repo, also when the .SRCINFO fetched for the queue does not say so.
func TestUnreleased(t *testing.T) {
	t.Parallel()

	const released, other = "7.3.6.arch1-2", "7.3.6.arch1-1"
	for _, tc := range []struct {
		name  string
		drift string
		want  bool
	}{
		{"drift to the version of the checkout", released, false},
		{"drift to a newer version", "7.3.6.arch1-3", true},
		{"drift to an older version", other, true},
		{"pinned", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			body := PkgbuildTestKernel
			if tc.drift != "" {
				// not to be run before the version is known to be released
				body = "exit 1\n"
				if err := os.WriteFile(filepath.Join(dir, ".SRCINFO"), []byte("pkgbase = linux\n"+
					"\tpkgver = 7.3.6.arch1\n\tpkgrel = 2\n\tarch = x86_64\n\npkgname = linux\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			pkgbuild := filepath.Join(dir, "PKGBUILD")
			if err := os.WriteFile(pkgbuild, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			p := &ProtoPackage{Pkgbase: "linux", Pkgbuild: pkgbuild, DriftVersion: tc.drift}
			if tc.drift != "" {
				ver, rel, _ := strings.Cut(tc.drift, "-")
				p.Srcinfo = &srcinfo.Srcinfo{PackageBase: srcinfo.PackageBase{Pkgver: ver, Pkgrel: rel}}
			}

			if err := p.readVersion(t.Context()); err != nil {
				t.Fatalf("readVersion: %v", err)
			}
			if p.Version != released {
				t.Errorf("Version = %q, want the %q of the checkout", p.Version, released)
			}
			if got := p.unreleased(); got != tc.want {
				t.Errorf("unreleased() = %t, want %t", got, tc.want)
			}
		})
	}
}

// TestReadVersionChecksSrcinfo covers a .SRCINFO that must not be worked with: the
// published build stays, whatever tag the sources are from.
func TestReadVersionChecksSrcinfo(t *testing.T) {
	t.Parallel()

	const head = "\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\n"
	for name, body := range map[string]string{
		"another pkgbase":   "pkgbase = bar\n" + head + "pkgname = foo\n",
		"option as pkgname": "pkgbase = foo\n" + head + "pkgname = --root=x\n",
	} {
		for _, drift := range []string{"", "1.0-1"} {
			t.Run(name+" "+drift, func(t *testing.T) {
				t.Parallel()

				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, ".SRCINFO"), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				p := &ProtoPackage{Pkgbase: testkit.Pkgbase, Pkgbuild: filepath.Join(dir, "PKGBUILD"), DriftVersion: drift}
				if drift == "" {
					// a pinned build goes on with the one it was queued with
					info, err := srcinfo.Parse(body)
					if err != nil {
						t.Fatal(err)
					}
					p.Srcinfo = info
				}

				if err := p.readVersion(t.Context()); !errors.Is(err, ErrorNotEligible) || !errors.Is(err, upstream.ErrInvalidMeta) {
					t.Errorf("readVersion = %v, want ErrorNotEligible and ErrInvalidMeta", err)
				}
			})
		}
	}
}

func TestCheckoutSrcinfoLimit(t *testing.T) {
	t.Parallel()

	const head = "pkgbase = foo\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\npkgname = foo\n"
	file := filepath.Join(t.TempDir(), ".SRCINFO")
	for _, tt := range []struct {
		size    int
		wantErr bool
	}{{upstream.MaxSrcinfoSize, false}, {upstream.MaxSrcinfoSize + 1, true}} {
		content := head + strings.Repeat("\n", tt.size-len(head))
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := checkoutSrcinfo(filepath.Dir(file)); (err != nil) != tt.wantErr {
			t.Errorf("%d bytes: checkoutSrcinfo() = %v, want an error: %t", tt.size, err, tt.wantErr)
		}
	}
}

func TestTakeSrcinfo(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		version string
		want    bool
	}{{"1:1.0-2", true}, {"1:1.0-3", false}, {"1.0-2", false}} {
		p := &ProtoPackage{Pkgbase: testkit.Pkgbase, Version: tt.version}
		p.takeSrcinfo(&srcinfo.Srcinfo{PackageBase: srcinfo.PackageBase{Pkgver: "1.0", Pkgrel: "2", Epoch: "1"}})
		if got := p.Srcinfo != nil; got != tt.want {
			t.Errorf("building %s: kept a .SRCINFO at 1:1.0-2 = %t, want %t", tt.version, got, tt.want)
		}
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

// not parallel: gpgStub sets PATH
func TestImportKeysRefusesShortKeys(t *testing.T) { //nolint:paralleltest
	const v5 = mozillaPrimary + "14F26682D0916CDD81E37B6D"
	refused := []string{"98F0353", "61B7B526D98F0353", "alice@archlinux.org", "--with-colons", mozillaPrimary + "0"}

	calls := gpgStub(t, true)
	p := &ProtoPackage{Srcinfo: &srcinfo.Srcinfo{
		PackageBase: srcinfo.PackageBase{ValidPGPKeys: append([]string{mozillaPrimary, v5}, refused...)},
	}}
	err := p.importKeys(t.Context())
	recorded, readErr := os.ReadFile(calls)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for line := range strings.Lines(string(recorded)) {
		if !strings.HasSuffix(line, " -- "+mozillaPrimary+" "+v5+"\n") {
			t.Errorf("gpg was asked for more than the full fingerprints: %s", line)
		}
	}
	for _, key := range refused {
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("importKeys() = %v, which does not name %q", err, key)
		}
	}

	if err := os.Remove(calls); err != nil {
		t.Fatal(err)
	}
	p.Srcinfo.ValidPGPKeys = refused
	if err := p.importKeys(t.Context()); err == nil {
		t.Error("importKeys() = nil with nothing but refused keys")
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Errorf("gpg was called for refused keys only: %v", err)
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
