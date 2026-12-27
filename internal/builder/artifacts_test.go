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

// not parallel: conf is shared
func TestBuiltPackages(t *testing.T) { //nolint:paralleltest
	withConf(t)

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
		arch := "x86_64"
		if name == docs {
			arch = archAny
		}
		return "pkgname = " + name + "\npkgbase = " + pkgbase + "\npkgver = " + version + "\narch = " + arch + "\n"
	}
	good, goodDocs := info(base, base, version), info(docs, base, version)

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
			docsFile:  goodDocs,
			debugFile: info(base+"-debug", base, version),
		}, want: []string{baseFile, debugFile, docsFile}},
		{name: "package of another pkgbase left out",
			packages: map[string]string{baseFile: good, docsFile: goodDocs, otherFile: info(other, other, version)},
			want:     []string{baseFile, docsFile}},
		{name: "other version left out",
			packages: map[string]string{baseFile: good, docsFile: goodDocs, olderFile: info(base, base, older)},
			want:     []string{baseFile, docsFile}},
		{name: "split package missing", packages: map[string]string{baseFile: good, debugFile: info(base+"-debug", base, version)},
			reason: "no package built for " + docs},
		// repo-add copies the whole file name into the database
		{name: "text after the architecture left out", packages: map[string]string{baseFile: good, docsFile: goodDocs,
			strings.Replace(docsFile, "-any.", "-any.x\n%NAME%\n.", 1): goodDocs}, want: []string{baseFile, docsFile}},
		{name: "nothing built"},
		{name: "only unexpected packages", packages: map[string]string{otherFile: info(other, other, version)}, reason: otherFile},
		{name: "not a regular file", packages: map[string]string{docsFile: goodDocs}, links: []string{baseFile}},
		{name: "signature already there", packages: map[string]string{baseFile: good, docsFile: goodDocs},
			plain: []string{baseFile + ".sig"}},
		{name: "pkgname differs from the file name", packages: map[string]string{baseFile: info(other, base, version), docsFile: goodDocs}},
		{name: "pkgbase differs", packages: map[string]string{baseFile: info(base, other, version), docsFile: goodDocs}},
		{name: "version differs from the file name", packages: map[string]string{baseFile: info(base, base, older), docsFile: goodDocs}},
		{name: "pkgname given twice", packages: map[string]string{baseFile: good + "pkgname=" + other + "\n", docsFile: goodDocs}},
		{name: "not a package", packages: map[string]string{docsFile: goodDocs}, plain: []string{baseFile}},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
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
				case noVerdict(err):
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

// repo-add reads .PKGINFO in its own way, so whatever makepkg does not write is not
// published.
//
// not parallel: conf is shared
func TestCheckPkginfo(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.March = []string{testkit.MarchV2, testkit.MarchV3}

	const name, version = "nettle", "1.0-1"
	good := string(testkit.PkgInfo(name, name))
	info := func(member, body string) testkit.TarMember {
		return testkit.TarMember{Name: member, Content: []byte(body)}
	}
	exact := info(pkgfile.PkginfoName, good)

	for _, tt := range []struct { //nolint:paralleltest
		name    string
		members []testkit.TarMember
		ok      bool
		// open: the package may still be good
		open bool
	}{
		{name: "as makepkg writes it", ok: true, members: []testkit.TarMember{info(".BUILDINFO", "format = 2\n"),
			info(pkgfile.PkginfoName, "# Generated by makepkg 7.0.0\n"+good+"url = \nxdata = pkgtype=pkg\ndepend = glibc>=2.40\n")}},
		{name: "packager of this level", ok: true, members: []testkit.TarMember{
			info(pkgfile.PkginfoName, good+"packager = ALHP "+testkit.MarchV3+" <alhp@example.org>\n")}},
		{name: "packager without a level", ok: true, members: []testkit.TarMember{
			info(pkgfile.PkginfoName, good+"packager = ALHP <alhp@example.org>\n")}},
		{name: "packager with a longer word", ok: true, members: []testkit.TarMember{
			info(pkgfile.PkginfoName, good+"packager = ALHP "+testkit.MarchV2+"0 <alhp@example.org>\n")}},
		{name: "packager of another level", members: []testkit.TarMember{
			info(pkgfile.PkginfoName, good+"packager = ALHP "+testkit.MarchV2+" <alhp@example.org>\n")}},
		{name: "other arch than the file name", members: []testkit.TarMember{
			info(pkgfile.PkginfoName, strings.Replace(good, "arch = x86_64", "arch = any", 1))}},
		{name: "line without =", members: []testkit.TarMember{info(pkgfile.PkginfoName, good+"pkgname other\n")}},
		{name: "second value is empty", members: []testkit.TarMember{info(pkgfile.PkginfoName, good+"pkgname = \n")}},
		{name: "carriage return", members: []testkit.TarMember{info(pkgfile.PkginfoName, strings.Replace(good, name+"\n", name+"\r\n", 1))}},
		{name: "empty line", members: []testkit.TarMember{info(pkgfile.PkginfoName, good+"\n")}},
		{name: "unknown key", open: true, members: []testkit.TarMember{info(pkgfile.PkginfoName, good+"pkgfile = other\n")}},
		{name: "other spelling of the member first", members: []testkit.TarMember{info("./"+pkgfile.PkginfoName, good), exact}},
		{name: "member below .PKGINFO first", members: []testkit.TarMember{info(pkgfile.PkginfoName+"/x", good), exact}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name+"-"+version+"-x86_64.pkg.tar.zst")
			testkit.WriteTestPackage(t, path, tt.members)

			err := checkPkginfo(pkgfile.Package(path), name, testkit.MarchV3)
			if (err == nil) != tt.ok {
				t.Errorf("checkPkginfo() = %v, want accepted: %t", err, tt.ok)
			}
			if got := noVerdict(err); got != tt.open {
				t.Errorf("noVerdict(%v) = %t, want %t", err, got, tt.open)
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

	if _, err := p.builtPackages(dir); !noVerdict(err) {
		t.Errorf("%v would withdraw the published version", err)
	}
}
