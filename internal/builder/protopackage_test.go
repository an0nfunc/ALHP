package builder

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Jguer/go-alpm/v2"
	"github.com/Morganamilo/go-srcinfo"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// mozillaPrimary is the shape validpgpkeys takes: a primary fingerprint, with
// the signing subkey it carries named nowhere.
const mozillaPrimary = "14F26682D0916CDD81E37B6D61B7B526D98F0353"

func TestSkipReasonsDistinct(t *testing.T) { //nolint:paralleltest
	if SkipReasonAnyArch == SkipReasonAnyArchMoved {
		t.Fatal("any-arch skip reasons must remain distinguishable: callers and operators inspect skip_reason to tell why a package was dropped")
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

// A pkgname can move to another pkgbase, while the row it left still lists it.
//
// not parallel: conf is shared
func TestRepoVersion(t *testing.T) { //nolint:paralleltest
	const own, moved, version = testkit.Pkgbase, "foo-tools", "1.0-1.1"
	for _, tt := range []struct { //nolint:paralleltest
		name string
		// files maps the versions of the moved package to its pkgbase
		files map[string]string
		// recorded is what the row says
		recorded string
		want     string
	}{
		{name: "own files", files: map[string]string{version: own}, want: version},
		{name: "replaced version still there", files: map[string]string{"0.9-1.1": own}, want: version},
		{name: "moved to another pkgbase", files: map[string]string{"5.0-1.1": testkit.Consumer}, want: version},
		{name: "moved, row up to date", files: map[string]string{"5.0-1.1": testkit.Consumer}, recorded: version, want: version},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, repoDir, _ := withPublishDirs(t)
			testkit.StagedPackage(t, repoDir, own+"-"+version+"-x86_64.pkg.tar.zst", own)
			for other, pkgbase := range tt.files {
				testkit.StagedPackage(t, repoDir, moved+"-"+other+"-x86_64.pkg.tar.zst", pkgbase)
			}
			p := &ProtoPackage{Pkgbase: own, FullRepo: publishRepo,
				DBPackage: &ent.DBPackage{Packages: []string{own, moved}, RepoVersion: tt.recorded}}

			if got, err := p.repoVersion(); err != nil || got != tt.want {
				t.Errorf("repoVersion() = %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}
