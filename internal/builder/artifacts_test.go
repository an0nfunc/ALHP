package builder

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Morganamilo/go-srcinfo"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestBuiltPackages(t *testing.T) {
	t.Parallel()

	const (
		base    = "pipewire"
		docs    = base + "-docs"
		other   = "wireplumber"
		version = "1:1.0-1.1"
		older   = "1:0.9-1"

		baseFile  = base + "-" + version + "-x86_64.pkg.tar.zst"
		docsFile  = docs + "-" + version + "-any.pkg.tar.zst"
		debugFile = base + "-debug-" + version + "-x86_64.pkg.tar.zst"
		otherFile = other + "-" + version + "-x86_64.pkg.tar.zst"
		olderFile = base + "-" + older + "-x86_64.pkg.tar.zst"
	)
	info := func(name, pkgbase, version string) string {
		return "pkgname = " + name + "\npkgbase = " + pkgbase + "\npkgver = " + version + "\n"
	}
	good := info(base, base, version)

	tests := []struct {
		name string
		// packages maps file names to their .PKGINFO
		packages map[string]string
		// plain are files with no package in them
		plain []string
		// links are symlinks to a good package
		links []string
		// want is empty when the build has to be rejected
		want []string
		// reason has to be part of the error of a rejected build
		reason string
	}{
		{name: "split and debug packages", packages: map[string]string{
			baseFile:  good,
			docsFile:  info(docs, base, version),
			debugFile: info(base+"-debug", base, version),
		}, want: []string{baseFile, debugFile, docsFile}},
		{name: "package of another pkgbase left out",
			packages: map[string]string{baseFile: good, otherFile: info(other, other, version)}, want: []string{baseFile}},
		{name: "other version left out",
			packages: map[string]string{baseFile: good, olderFile: info(base, base, older)}, want: []string{baseFile}},
		{name: "nothing built"},
		{name: "only unexpected packages", packages: map[string]string{otherFile: info(other, other, version)}, reason: otherFile},
		{name: "not a regular file", links: []string{baseFile}},
		{name: "signature already there", packages: map[string]string{baseFile: good}, plain: []string{baseFile + ".sig"}},
		{name: "pkgname differs from the file name", packages: map[string]string{baseFile: info(other, base, version)}},
		{name: "pkgbase differs", packages: map[string]string{baseFile: info(base, other, version)}},
		{name: "version differs from the file name", packages: map[string]string{baseFile: info(base, base, older)}},
		{name: "pkgname given twice", packages: map[string]string{baseFile: good + "pkgname=" + other + "\n"}},
		{name: "not a package", plain: []string{baseFile}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			write := func(path, pkginfo string) {
				testkit.WriteTestPackage(t, path, []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: []byte(pkginfo)}})
			}
			for file, pkginfo := range tt.packages {
				write(filepath.Join(dir, file), pkginfo)
			}
			for _, file := range tt.plain {
				if err := os.WriteFile(filepath.Join(dir, file), []byte("text"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, file := range tt.links {
				target := filepath.Join(t.TempDir(), file)
				write(target, good)
				if err := os.Symlink(target, filepath.Join(dir, file)); err != nil {
					t.Fatal(err)
				}
			}
			p := &ProtoPackage{Pkgbase: base, Version: version, Srcinfo: &srcinfo.Srcinfo{
				Packages: []srcinfo.Package{{Pkgname: base}, {Pkgname: docs}},
			}}

			got, err := p.builtPackages(dir)
			if len(tt.want) == 0 {
				switch {
				case err == nil:
					t.Fatalf("accepted %v", got)
				case ioFault(err):
					t.Errorf("%v would be built again, not refused", err)
				case !strings.Contains(err.Error(), tt.reason):
					t.Errorf("%q does not name %s", err, tt.reason)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			names := make([]string, 0, len(got))
			for _, file := range got {
				names = append(names, filepath.Base(file))
			}
			slices.Sort(names)
			if !slices.Equal(names, tt.want) {
				t.Errorf("got %v, want %v", names, tt.want)
			}
		})
	}
}

// A read error says nothing about the package, so build() has to tell it from a
// refusal, which withdraws the published version.
func TestBuiltPackagesReadError(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	const name, version = "pipewire", "1.0-1.1"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name+"-"+version+"-x86_64.pkg.tar.zst"), nil, 0o000); err != nil {
		t.Fatal(err)
	}
	p := &ProtoPackage{Pkgbase: name, Version: version,
		Srcinfo: &srcinfo.Srcinfo{Packages: []srcinfo.Package{{Pkgname: name}}}}

	if _, err := p.builtPackages(dir); !ioFault(err) {
		t.Errorf("%v would withdraw the published version", err)
	}
}
