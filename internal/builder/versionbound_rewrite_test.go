package builder

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/internal/versionbound"
)

// needMakepkg skips when makepkg is absent, rather than letting the test pass on
// a genSrcinfo failure that never reaches the invariant being asserted.
func needMakepkg(t *testing.T) {
	t.Helper()

	if _, err := exec.LookPath("makepkg"); err != nil {
		t.Skipf("makepkg not available: %v", err)
	}
}

// A refusal must leave the PKGBUILD exactly as upstream wrote it. This is the
// invariant the whole design rests on: a build that proceeds unrewritten has to
// be building the file it would have built without this feature.
func TestPrepareBoundRewriteRevertsOnRefusal(t *testing.T) {
	t.Parallel()
	needMakepkg(t)

	// a bound assembled from a variable: makepkg resolves it, so it becomes a
	// target, but the literal is not in the text, so assertion A refuses
	pkgbuild := strings.Join([]string{
		"pkgname=probe",
		"pkgver=1.0",
		"pkgrel=2",
		"arch=('x86_64')",
		"_oldrel=1",
		`conflicts=("oldpkg<=1.0-$_oldrel")`,
		"package() { :; }",
		"",
	}, "\n")

	dir := t.TempDir()
	path := filepath.Join(dir, "PKGBUILD")
	if err := os.WriteFile(path, []byte(pkgbuild), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &ProtoPackage{Pkgbase: "probe", FullRepo: "extra-x86-64-v3", Pkgbuild: path}
	err := p.prepareBoundRewrite(t.Context())
	if err == nil {
		t.Fatal("prepareBoundRewrite() accepted a bound that is not present as a literal")
	}
	if errors.Is(err, errPkgbuildDirty) {
		t.Errorf("prepareBoundRewrite() reported the PKGBUILD dirty on a pre-write refusal: %v", err)
	}

	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != pkgbuild {
		t.Errorf("PKGBUILD not restored after refusal:\n%s", string(after))
	}
}

// The accepted path must rewrite the bound and hand back a srcinfo describing the
// file as it now stands, since srcinfoDepends reads it afterwards.
func TestPrepareBoundRewriteAccepts(t *testing.T) {
	t.Parallel()
	needMakepkg(t)

	pkgbuild := strings.Join([]string{
		"pkgname=probe",
		"pkgver=1.0",
		"pkgrel=2",
		"arch=('x86_64')",
		"depends=('glib2')",
		`conflicts=('oldpkg<=1.0-2' 'keepme<5.111')`,
		"package() { :; }",
		"",
	}, "\n")

	dir := t.TempDir()
	path := filepath.Join(dir, "PKGBUILD")
	if err := os.WriteFile(path, []byte(pkgbuild), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &ProtoPackage{Pkgbase: "probe", FullRepo: "extra-x86-64-v3", Pkgbuild: path}
	if err := p.prepareBoundRewrite(t.Context()); err != nil {
		t.Fatalf("prepareBoundRewrite() = %v, want acceptance", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), "'oldpkg<1.0-3'") {
		t.Errorf("bound not rewritten:\n%s", string(after))
	}
	// a bound with no pkgrel is immune and must be left exactly as written
	if !strings.Contains(string(after), "'keepme<5.111'") {
		t.Errorf("untouchable bound was modified:\n%s", string(after))
	}
	// p.Srcinfo must describe the rewritten file, and depends must have survived
	if got := len(versionbound.Targets(p.Srcinfo)); got != 0 {
		t.Errorf("p.Srcinfo still carries %d rewritable bounds", got)
	}
	if len(p.Srcinfo.Depends) != 1 || p.Srcinfo.Depends[0].Value != "glib2" {
		t.Errorf("depends did not survive: %+v", p.Srcinfo.Depends)
	}
}
