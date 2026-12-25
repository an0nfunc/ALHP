package soname

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// The test binary itself is a dynamically linked ELF, so it is a real object
// with a dynamic section to read DT_NEEDED from.
func testELF(t *testing.T) []byte {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Skipf("cannot locate test binary: %v", err)
	}
	content, err := os.ReadFile(self)
	if err != nil {
		t.Skipf("cannot read test binary: %v", err)
	}
	return content
}

func TestScanPackagesSonames(t *testing.T) {
	t.Parallel()

	elf := testELF(t)
	dir := t.TempDir()
	pkg := filepath.Join(dir, "test-1.0-1-x86_64.pkg.tar.zst")
	testkit.WriteTestPackage(t, pkg, []testkit.TarMember{
		{Name: pkgfile.PkginfoName, Content: []byte("pkgname = test\npkgbase = test\n")},
		{Name: ".MTREE", Content: []byte("not an elf")},
		{Name: "usr/bin/test", Content: elf},
		{Name: "usr/share/doc/notes", Content: []byte("plain text, skipped")},
		{Name: "usr/lib/libtest.so.1", Content: []byte("too short to be an ELF")},
	})

	scan, err := ScanPackages([]string{pkg})
	if err != nil {
		t.Fatalf("ScanPackages: %v", err)
	}

	// the test binary is cgo-linked against libc, so at minimum that shows up
	var found bool
	for need := range scan.Needed {
		if need.Bits != bits64 {
			t.Errorf("unexpected ELF class for %s: %d", need.Name, need.Bits)
		}
		if need.Name == soLibc6 {
			found = true
		}
	}
	if !found {
		if len(scan.Needed) == 0 {
			t.Skip("test binary is statically linked, nothing to read")
		}
		t.Errorf("expected %s among %v", soLibc6, scan.Needed)
	}

	// soname-shaped payload names are recorded, everything else is not
	if _, ok := scan.Shipped["libtest.so.1"]; !ok {
		t.Error("libtest.so.1 should be recorded as shipped")
	}
	for _, skipped := range []string{".PKGINFO", ".MTREE", "notes", "test"} {
		if _, ok := scan.Shipped[skipped]; ok {
			t.Errorf("%s should not be recorded as shipped", skipped)
		}
	}
}

func TestScanPackagesSonamesEmpty(t *testing.T) {
	t.Parallel()

	scan, err := ScanPackages(nil)
	if err != nil {
		t.Fatalf("ScanPackages(nil): %v", err)
	}
	if len(scan.Needed) != 0 || len(scan.Shipped) != 0 {
		t.Errorf("expected empty result, got %+v", scan)
	}
}

func TestScanPackagesSonamesMissingFile(t *testing.T) {
	t.Parallel()

	if _, err := ScanPackages([]string{filepath.Join(t.TempDir(), "absent.pkg.tar.zst")}); err == nil {
		t.Error("expected an error for a missing package file")
	}
}

func TestScanPackagesKernelReleases(t *testing.T) {
	t.Parallel()

	moduleFile := testkit.TarMember{Name: "usr/lib/modules/7.3.6-arch1-2/extramodules/acpi_call.ko.zst", Content: []byte("module")}
	dir := t.TempDir()
	kernelPkg := filepath.Join(dir, "linux-7.3.6.arch1-2.1-x86_64.pkg.tar.zst")
	testkit.WriteTestPackage(t, kernelPkg, []testkit.TarMember{
		{Name: pkgfile.PkginfoName, Content: []byte("pkgname = linux\npkgbase = linux\n")},
		{Name: "usr/lib/modules/7.3.6-arch1-2.1/vmlinuz", Content: []byte("kernel image")},
		{Name: "usr/lib/modules/7.3.6-arch1-2.1/kernel/fs/x.ko.zst", Content: []byte("module")},
		moduleFile,
		{Name: "usr/lib/modules/7.3.6-arch1-9/build/vmlinuz/notes", Content: []byte("not an image")},
		{Name: "usr/lib/modules/7.3.6-arch1-8.1/vmlinuz", Linkname: "../7.3.6-arch1-2.1/vmlinuz"},
	})
	modulePkg := filepath.Join(dir, "acpi_call-1.2.2-1.1-x86_64.pkg.tar.zst")
	testkit.WriteTestPackage(t, modulePkg, []testkit.TarMember{moduleFile})

	scan, err := ScanPackages([]string{kernelPkg})
	if err != nil {
		t.Fatalf("ScanPackages: %v", err)
	}
	if got := slices.Sorted(maps.Keys(scan.KernelReleases)); !slices.Equal(got, []string{"7.3.6-arch1-2.1"}) {
		t.Errorf("KernelReleases = %v, want [7.3.6-arch1-2.1]", got)
	}

	scan, err = ScanPackages([]string{modulePkg})
	if err != nil {
		t.Fatalf("ScanPackages: %v", err)
	}
	if len(scan.KernelReleases) != 0 {
		t.Errorf("KernelReleases = %v, want none for a module package", scan.KernelReleases)
	}
}
