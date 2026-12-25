package builder

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// TestSetupBuildDirCopiesCachedTree covers what the per-march copy exists for:
// the build edits its tree in place, and the cached checkout every other march
// copies from must not see it.
// not parallel: withConf mutates the package-level conf
func TestSetupBuildDirCopiesCachedTree(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Basedir.Work = t.TempDir()

	var calls atomic.Int64
	u := clonedBy(t, testkit.FakeClone(&calls))

	setup := func(march string) string {
		t.Helper()
		p := &ProtoPackage{Pkgbase: testkit.Pkgbase, Version: testkit.Tag, March: march, State: &upstream.StateInfo{TagVer: testkit.Tag}}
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

	cache, err := u.Tree(t.Context(), testkit.Pkgbase, testkit.Tag)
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
	p := &ProtoPackage{Pkgbase: testkit.Pkgbase, Version: testkit.Tag, March: testkit.MarchV3, State: &upstream.StateInfo{TagVer: testkit.Tag}}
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

	p := &ProtoPackage{Pkgbase: testkit.Pkgbase, Version: testkit.Tag, March: testkit.MarchV3, State: &upstream.StateInfo{TagVer: testkit.Tag}}
	_, err := p.setupBuildDir(t.Context(), u)
	if got := classifySetupErr(t.Context(), err); got != setupSourceDelayed {
		t.Errorf("classifySetupErr(%v) = %d, want setupSourceDelayed", err, got)
	}
	if _, err := os.Stat(filepath.Join(conf.Basedir.Work, buildDir, testkit.MarchV3)); !os.IsNotExist(err) {
		t.Errorf("a failed fetch left a build dir behind: %v", err)
	}
}
