package builder

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestAddable(t *testing.T) {
	t.Parallel()

	const file = "nettle-3.10-1.1-x86_64.pkg.tar.zst"
	for _, tc := range []struct {
		name    string
		members []testkit.TarMember
		raw     []byte
		ok      bool
		io      bool // the error is the filesystem's, not the file's
	}{
		{name: "pkgname and pkgver", members: []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: testkit.PkgInfo("nettle", "")}}, ok: true},
		{name: "no .PKGINFO", members: []testkit.TarMember{{Name: "usr/share/doc/README", Content: []byte("doc\n")}}},
		{name: "no pkgver", members: []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: []byte("pkgname = nettle\narch = x86_64\n")}}},
		{name: "no pkgname", members: []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: []byte("pkgver = 3.10-1.1\narch = x86_64\n")}}},
		{name: "random bytes", raw: []byte("not a package")},
		{name: "missing file", io: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), file)
			switch {
			case tc.members != nil:
				testkit.WriteTestPackage(t, path, tc.members)
			case tc.raw != nil:
				if err := os.WriteFile(path, tc.raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := addable(pkgfile.Package(path))
			if (err == nil) != tc.ok {
				t.Errorf("addable() = %v, want ok %t", err, tc.ok)
			}
			if ioFault(err) != tc.io {
				t.Errorf("ioFault(%v) = %t, want %t", err, !tc.io, tc.io)
			}
		})
	}
}

func TestMoveDisposition(t *testing.T) {
	t.Parallel()

	// deliberately no os.IsNotExist case: that predicate belongs to
	// stateDisposition, and asserting it here would pin the conflation the two
	// classifiers exist to keep apart
	tests := []struct {
		name string
		err  error
		want disposition
	}{
		{name: "no error", err: nil, want: dispPublish},
		{name: "not found", err: &ent.NotFoundError{}, want: dispDelete},
		{name: "not singular", err: &ent.NotSingularError{}, want: dispResolve},
		{name: "unclassified", err: errors.New("connection refused"), want: dispKeep},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := moveDisposition(tt.err); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStateDisposition(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want disposition
	}{
		{
			name: "not exist",
			err:  &fs.PathError{Op: "open", Path: "state/foo", Err: syscall.ENOENT},
			want: dispDelete,
		},
		{
			name: "permission denied",
			err:  &fs.PathError{Op: "open", Path: "state/foo", Err: syscall.EACCES},
			want: dispKeep,
		},
		{
			name: "io error",
			err:  &fs.PathError{Op: "read", Path: "state/foo", Err: syscall.EIO},
			want: dispKeep,
		},
		{
			name: "unclassified",
			err:  errors.New("boom"),
			want: dispKeep,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := stateDisposition(tt.err); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
