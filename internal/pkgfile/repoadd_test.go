package pkgfile

import (
	"bytes"
	"path/filepath"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestMemberTooLarge(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "foo-1.0-1-x86_64.pkg.tar.zst")
	large := bytes.Repeat([]byte("installed = foo-1.0-1-x86_64\n"), maxMemberSize/29+1)
	testkit.WriteTestPackage(t, path, []testkit.TarMember{{Name: buildinfoName, Content: large}})
	if _, err := Package(path).Installed(); err == nil {
		t.Error("read a .BUILDINFO above the limit")
	}
}
