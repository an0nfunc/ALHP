package pkgfile

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// block is content padded to whole tar blocks.
func block(content string) string {
	return content + strings.Repeat("\x00", (512-len(content)%512)%512)
}

// member is a tar member of any type with any content, which archive/tar does not
// write.
func member(name string, typeflag byte, content string) string {
	hdr := []byte(block(fmt.Sprintf("%-100s0000644\x000000000\x000000000\x00%011o\x0000000000000\x00        %c%-100sustar\x0000",
		name, len(content), typeflag, "")))
	for i, c := range hdr {
		// the names are padded with NUL
		if c == ' ' && (i < 100 || i > 156) {
			hdr[i] = 0
		}
	}
	sum := 0
	for _, c := range hdr {
		sum += int(c)
	}
	copy(hdr[148:], fmt.Sprintf("%06o\x00 ", sum))
	return string(hdr) + block(content)
}

// record is one record of an extended header.
func record(key, value string) string {
	line := " " + key + "=" + value + "\n"
	size := len(line) + 2
	for len(strconv.Itoa(size))+len(line) != size {
		size++
	}
	return strconv.Itoa(size) + line
}

// writeRaw writes members as a package.
func writeRaw(t *testing.T, path string, members ...string) {
	t.Helper()

	zw, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	content := zw.EncodeAll([]byte(strings.Join(members, "")+strings.Repeat("\x00", 1024)), nil)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

// repoAdd returns the entry repo-add makes of the package at path, empty if it
// refuses it.
func repoAdd(t *testing.T, path string) repodb.Entry {
	t.Helper()

	dbFile := filepath.Join(t.TempDir(), "extra.db.tar")
	if out, err := exec.Command("repo-add", "--", dbFile, path).CombinedOutput(); err != nil {
		t.Logf("repo-add: %v: %s", err, out)
		return repodb.Entry{}
	}
	out, err := exec.Command("bsdtar", "-xOf", dbFile, "*/desc").Output()
	if err != nil {
		t.Fatal(err)
	}
	entries := repodb.Parse(string(out), "extra")
	if len(entries) != 1 {
		t.Fatalf("repo-add made %d entries", len(entries))
	}
	return entries[0]
}

// What repo-add reads is what gets published, so a package is only accepted if it
// reads the same.
func TestStrictPkginfoReadsAsRepoAdd(t *testing.T) {
	t.Parallel()
	testkit.NeedTools(t, "repo-add", "bsdtar")

	const name, another = "foo", "other"
	good := string(testkit.PkgInfo(name, name))
	other := string(testkit.PkgInfo(another, another))
	file := func(name, content string) string { return member(name, tar.TypeReg, content) }
	info := file(PkginfoName, good)

	for _, tt := range []struct {
		name    string
		members []string
		ok      bool
		// want is the name repo-add reads, "" if it refuses the package
		want string
	}{
		{name: "ordinary", members: []string{file(".BUILDINFO", "format = 2\n"), info}, ok: true, want: name},
		{name: "extended header", members: []string{member("x", tar.TypeXHeader, record("mtime", "1.5")), info}, ok: true, want: name},
		{name: "real member second", members: []string{info, file(PkginfoName, other)}, ok: true, want: name},
		{name: "dots after the member", members: []string{file(PkginfoName+"/../x", other), info}, want: another},
		{name: "directory of that name", members: []string{file(PkginfoName+"//x", other), info}, want: another},
		// the content of the link holds a member that only archive/tar sees
		{name: "link with content", members: []string{member("x", tar.TypeXHeader, record("mtime", "1.5")),
			member("link", tar.TypeLink, info), file(PkginfoName, other)}, want: another},
		{name: "NUL in a value", members: []string{file(PkginfoName, good+"depend = \x00%NAME%\ndepend = other\n")}, want: another},
		{name: "database field", members: []string{file(PkginfoName, good+"pkgdesc = %NAME%\ndepend = %NAME%\ndepend = other\n")}, want: another},
		{name: "database field after spaces", members: []string{file(PkginfoName, good+"depend =   %NAME%\ndepend = other\n")}, want: another},
		{name: "percent sign inside", members: []string{file(PkginfoName, good+"pkgdesc = 100%NAME%\n")}, ok: true, want: name},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "foo-1.0-1-x86_64.pkg.tar.zst")
			writeRaw(t, path, tt.members...)
			values, err := Package(path).StrictPkginfo()
			if (err == nil) != tt.ok || errors.Is(err, ErrNoVerdict) {
				t.Errorf("StrictPkginfo() = %v, want accepted: %t", err, tt.ok)
			}
			read := repoAdd(t, path)
			if read.Name != tt.want {
				t.Errorf("repo-add reads %q, want %q", read.Name, tt.want)
			}
			if err == nil && !slices.Equal(values["pkgname"], []string{read.Name}) {
				t.Errorf("accepted %q, repo-add reads %q", values["pkgname"], read.Name)
			}
		})
	}
}

// A check that cannot run says nothing about the package.
//
// not parallel: PATH is shared
func TestStrictPkginfoWithoutBsdtar(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foo-1.0-1-x86_64.pkg.tar.zst")
	testkit.WriteTestPackage(t, path, []testkit.TarMember{{Name: PkginfoName, Content: testkit.PkgInfo("foo", "foo")}})
	for name, script := range map[string]string{
		"fails": "#!/bin/sh\nexit 1\n",
		// the content it printed is right
		"fails late": "#!/bin/sh\nprintf 'pkgname = foo\\npkgbase = foo\\npkgver = 1.0-1\\narch = x86_64\\n'\nexit 1\n",
		"missing":    "",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if script != "" {
				if err := os.WriteFile(filepath.Join(dir, "bsdtar"), []byte(script), 0o700); err != nil { //nolint:gosec
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", dir)
			if _, err := Package(path).StrictPkginfo(); !errors.Is(err, ErrNoVerdict) {
				t.Errorf("StrictPkginfo() = %v, want no verdict", err)
			}
		})
	}
}

func TestMemberTooLarge(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "foo-1.0-1-x86_64.pkg.tar.zst")
	large := bytes.Repeat([]byte("installed = foo-1.0-1-x86_64\n"), maxMemberSize/29+1)
	testkit.WriteTestPackage(t, path, []testkit.TarMember{{Name: buildinfoName, Content: large}})
	if _, err := Package(path).Installed(); err == nil {
		t.Error("read a .BUILDINFO above the limit")
	}
}
