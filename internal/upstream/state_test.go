package upstream

import (
	"os"
	"path/filepath"
	"testing"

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
