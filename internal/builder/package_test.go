package builder

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// TestRuntimePkgFiles pins which artifacts the soname and version-bound scans
// see: debug packages drop out, a package merely named *-debug stays in, and so
// does an archive that cannot be read, so the scan reports it instead of this
// filter hiding it.
func TestRuntimePkgFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, pkgname, pkgbase, xdata string) string {
		path := filepath.Join(dir, name)
		body := append(testkit.PkgInfo(pkgname, pkgbase), xdata...)
		testkit.WriteTestPackage(t, path, []testkit.TarMember{{Name: pkgfile.PkginfoName, Content: body}})
		return path
	}

	plain := write("ruby-3.4.3-2.1-x86_64.pkg.tar.zst", "ruby", "ruby", "xdata = pkgtype=pkg\n")
	debug := write("ruby-debug-3.4.3-2.1-x86_64.pkg.tar.zst", "ruby-debug", "ruby", "xdata = pkgtype=debug\n")
	gem := write("ruby-debug-1.11.1-1.1-x86_64.pkg.tar.zst", "ruby-debug", "ruby-debug", "xdata = pkgtype=pkg\n")
	corrupt := filepath.Join(dir, "foo-debug-1.0-1-x86_64.pkg.tar.zst")
	if err := os.WriteFile(corrupt, []byte("not a zstd stream"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &ProtoPackage{PkgFiles: []string{plain, debug, gem, corrupt}}
	if got, want := p.runtimePkgFiles(), []string{plain, gem, corrupt}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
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

func TestWaitingMatches(t *testing.T) {
	t.Parallel()

	const artifact = "/w/to_be_moved/extra-x86-64-v3/rabbitmqadmin-1:2.32.0-1-x86_64.pkg.tar.zst"

	tests := []struct {
		name     string
		files    []string
		packages []string
		want     bool
	}{
		{
			name:     "artifact for one of the split packages",
			files:    []string{artifact},
			packages: []string{testkit.RabbitmqAdm},
			want:     true,
		},
		{
			name:     "only unrelated artifacts",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/gitea-1.27.1-1-x86_64.pkg.tar.zst"},
			packages: []string{testkit.RabbitmqAdm},
			want:     false,
		},
		{
			name:     "nothing waiting",
			files:    nil,
			packages: []string{testkit.RabbitmqAdm},
			want:     false,
		},
		{
			// a row that never completed a build has no package list, so nothing
			// can be attributed to it
			name:     "row has no packages",
			files:    []string{artifact},
			packages: nil,
			want:     false,
		},
		{
			name: "matches a later split package",
			files: []string{
				"/w/to_be_moved/extra-x86-64-v3/gitea-1.27.1-1-x86_64.pkg.tar.zst",
				artifact,
			},
			packages: []string{testkit.RabbitmqBase, testkit.RabbitmqAdm},
			want:     true,
		},
		{
			name:     "another pkgname sharing the prefix",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/linux-lts-6.12.1-1.1-x86_64.pkg.tar.zst"},
			packages: []string{testkit.Linux},
			want:     false,
		},
		{
			name:     "a debug package of the pkgname",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/linux-debug-6.12.1-1.1-x86_64.pkg.tar.zst"},
			packages: []string{testkit.Linux},
			want:     false,
		},
		{
			name:     "only the second package of a split row",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/pyqt6-sip-1.0-1.1-x86_64.pkg.tar.zst"},
			packages: []string{"pyqt6", "pyqt6-sip"},
			want:     true,
		},
		{
			name: "a stray file next to a real one",
			files: []string{
				"/w/to_be_moved/extra-x86-64-v3/notes.pkg.tar.zst",
				artifact,
			},
			packages: []string{testkit.RabbitmqAdm},
			want:     true,
		},
		{
			name:     "an any package",
			files:    []string{"/w/to_be_moved/extra-x86-64-v3/rabbitmqadmin-1:2.32.0-1-any.pkg.tar.zst"},
			packages: []string{testkit.RabbitmqAdm},
			want:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := waitingMatches(tt.files, tt.packages); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
