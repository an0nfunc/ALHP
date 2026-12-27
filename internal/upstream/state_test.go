package upstream

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Morganamilo/go-srcinfo"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestStateFileMeta(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		dir, repo, subRepo, arch string
		wantErr                  bool
	}{
		{dir: "extra-x86_64", repo: "extra", arch: "x86_64"},
		{dir: "core-any", repo: "core", arch: "any"},
		{dir: "extra-testing-x86_64", repo: "extra", subRepo: "testing", arch: "x86_64"},
		{dir: "core-staging-any", repo: "core", subRepo: "staging", arch: "any"},
		{dir: "gnome-unstable-any", repo: "gnome", subRepo: "unstable", arch: "any"},
		{dir: "extra-debug-x86_64", wantErr: true},
		{dir: "extra--x86_64", wantErr: true},
		{dir: "extra-aarch64", wantErr: true},
		{dir: "extra-testing", wantErr: true},
		{dir: "extra-testing-debug-x86_64", wantErr: true},
		{dir: "state", wantErr: true},
	} {
		t.Run(tt.dir, func(t *testing.T) {
			t.Parallel()

			repo, subRepo, arch, err := StateFileMeta(filepath.Join("state", tt.dir, testkit.Pkgbase))
			if (err != nil) != tt.wantErr {
				t.Fatalf("StateFileMeta() error = %v, want error: %t", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if repo != tt.repo || arch != tt.arch || (subRepo == nil) != (tt.subRepo == "") ||
				subRepo != nil && *subRepo != tt.subRepo {
				t.Errorf("StateFileMeta() = %q, %v, %q", repo, subRepo, arch)
			}
		})
	}
}

func TestCheckMetaName(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"libsigc++", "gtk2+extra", "1:2.0~rc1-1.1", "_foo", "a.b-c"} {
		if err := CheckMetaName("value", value); err != nil {
			t.Errorf("CheckMetaName(%q) = %v", value, err)
		}
	}
	for _, value := range []string{"", ".", "..", ".hidden", "-rf", "--sysroot=x", "a/b", "a b", "a\n"} {
		if err := CheckMetaName("value", value); !errors.Is(err, ErrInvalidMeta) {
			t.Errorf("CheckMetaName(%q) = %v, want ErrInvalidMeta", value, err)
		}
	}
}

func TestCheckSrcinfo(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, pkgbase string
		packages      []string
		wantErr       bool
	}{
		{name: "split package", pkgbase: testkit.Pkgbase, packages: []string{testkit.Pkgbase, "foo-libs"}},
		{name: "other pkgbase", pkgbase: "bar", packages: []string{testkit.Pkgbase}, wantErr: true},
		{name: "no package", pkgbase: testkit.Pkgbase, wantErr: true},
		{name: "path as pkgname", pkgbase: testkit.Pkgbase, packages: []string{testkit.Pkgbase, "../foo"}, wantErr: true},
		{name: "option as pkgname", pkgbase: testkit.Pkgbase, packages: []string{"--root"}, wantErr: true},
	} {
		info := &srcinfo.Srcinfo{PackageBase: srcinfo.PackageBase{Pkgbase: tt.pkgbase}}
		for _, name := range tt.packages {
			info.Packages = append(info.Packages, srcinfo.Package{Pkgname: name})
		}
		if err := CheckSrcinfo(info, testkit.Pkgbase); errors.Is(err, ErrInvalidMeta) != tt.wantErr || (err != nil) != tt.wantErr {
			t.Errorf("%s: CheckSrcinfo() = %v, want ErrInvalidMeta: %t", tt.name, err, tt.wantErr)
		}
	}
}

func TestReadState(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for file, content := range map[string]string{
		testkit.Pkgbase: testkit.StateLine(testkit.Pkgbase, "1.0-1"),
		"other":         testkit.StateLine(testkit.Pkgbase, "1.0-1"),
		"broken":        "broken\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	state, err := ReadState(filepath.Join(dir, testkit.Pkgbase))
	if err != nil || state.Pkgbase != testkit.Pkgbase || state.PkgVer != "1.0-1" {
		t.Errorf("ReadState() = %+v, %v", state, err)
	}
	for _, file := range []string{"other", "broken"} {
		if state, err := ReadState(filepath.Join(dir, file)); err == nil || os.IsNotExist(err) {
			t.Errorf("ReadState(%s) = %+v, %v, want an error that does not say the file is missing", file, state, err)
		}
	}
	// what tells a package that left Arch from one that can't be read
	if _, err := ReadState(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Errorf("ReadState(missing) = %v, want os.IsNotExist", err)
	}
}
