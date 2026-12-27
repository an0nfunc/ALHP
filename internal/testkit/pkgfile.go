package testkit

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// StagedPackage writes a package whose .PKGINFO names pkgbase, or none when
// pkgbase is empty, into dir.
func StagedPackage(t *testing.T, dir, file, pkgbase string) string {
	t.Helper()

	path := filepath.Join(dir, file)
	// name-version-release-arch
	parts := strings.Split(file, "-")
	pkgname := strings.Join(parts[:len(parts)-3], "-")
	members := []TarMember{{Name: "usr/share/doc/README", Content: []byte("doc\n")}}
	if pkgbase != "" {
		members = []TarMember{{Name: ".PKGINFO", Content: PkgInfo(pkgname, pkgbase)}}
	}
	WriteTestPackage(t, path, members)
	return path
}

// DescEntry renders one desc file the way repo-add writes it. An empty base
// leaves %BASE% out.
func DescEntry(filename, name, base, version string) string {
	out := "%FILENAME%\n" + filename + "\n\n%NAME%\n" + name + "\n\n"
	if base != "" {
		out += "%BASE%\n" + base + "\n\n"
	}
	return out + "%VERSION%\n" + version + "\n\n%CSIZE%\n1024\n\n%DEPENDS%\nglibc\n\n"
}

func PkgInfo(pkgname, pkgbase string) []byte {
	body := "pkgname = " + pkgname + "\n"
	if pkgbase != "" {
		body += "pkgbase = " + pkgbase + "\n"
	}
	return []byte(body + "pkgver = 1.0-1\narch = x86_64\n")
}

// TarMember is one archive entry. A slice rather than a map because the pkgbase is
// only looked for in the first few members, so where a member lands is part of the
// fixture.
type TarMember struct {
	Name    string
	Content []byte
	// Linkname turns the member into a symlink to it.
	Linkname string
}

// WriteTestPackage builds a .pkg.tar.zst whose members appear in the given order,
// as makepkg produces them: pacman metadata first, then the payload.
func WriteTestPackage(t *testing.T, path string, members []TarMember) {
	t.Helper()

	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = f.Close()
	}()

	zw, err := zstd.NewWriter(f)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)

	for _, m := range members {
		hdr := &tar.Header{Name: m.Name, Mode: 0o644, Size: int64(len(m.Content)), Typeflag: tar.TypeReg}
		if m.Linkname != "" {
			hdr.Typeflag, hdr.Linkname = tar.TypeSymlink, m.Linkname
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(m.Content); err != nil {
			t.Fatal(err)
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}
