package testkit

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// StateRepo is a state.git stand-in whose commits carry chosen authors and
// dates.
type StateRepo struct {
	t   *testing.T
	Dir string
}

// NewStateRepo creates the repository with a root commit thirty days back and
// one at boundary. Callers must call IsolateGit first.
func NewStateRepo(t *testing.T, boundary time.Time) *StateRepo {
	t.Helper()

	r := &StateRepo{t: t, Dir: t.TempDir()}
	r.git(nil, "init", "-q", "-b", "main")
	r.Commit(AuthorAlice, time.Now().Add(-30*24*time.Hour), map[string]string{
		"README.md":              "state\n",
		"core-x86_64/filesystem": StateLine("filesystem", "2025.10-1"),
	})
	r.Commit(AuthorAlice, boundary, map[string]string{"README.md": "state.git\n"})
	return r
}

func (r *StateRepo) git(env []string, args ...string) {
	r.t.Helper()

	cmd := exec.Command("git", args...)
	cmd.Dir = r.Dir
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("git %q: %v: %s", args, err, out)
	}
}

// Commit writes files, removing those mapped to "", and commits them as author
// at when, which is both the author and the committer date.
func (r *StateRepo) Commit(author string, when time.Time, files map[string]string) {
	r.t.Helper()

	for path, content := range files {
		full := filepath.Join(r.Dir, path)
		if content == "" {
			if err := os.Remove(full); err != nil {
				r.t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
	date := when.Format(time.RFC3339)
	r.git(nil, "add", "-A")
	r.git([]string{
		"GIT_AUTHOR_NAME=packager", "GIT_AUTHOR_EMAIL=" + author, "GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=packager", "GIT_COMMITTER_EMAIL=" + author, "GIT_COMMITTER_DATE=" + date,
	}, "commit", "-q", "--allow-empty", "-m", "update")
}

func StateLine(pkgbase, pkgver string) string {
	return pkgbase + " " + pkgver + " " + pkgver + " 0123abcd\n"
}
