package testkit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Rev is a well-formed tag revision that no repository has.
const Rev = "0123456789abcdef0123456789abcdef01234567"

// FakeClone stands in for a clone: it creates a repository with a PKGBUILD and the
// annotated tag ref in dir and counts calls. TagRev is the id of that tag.
func FakeClone(calls *atomic.Int64) func(ctx context.Context, url, ref, dir string) error {
	return func(ctx context.Context, _, ref, dir string) error {
		calls.Add(1)
		_, err := taggedRepo(ctx, dir, ref)
		return err
	}
}

// TagRev is the id of the tag object FakeClone creates for tag.
func TagRev(t *testing.T, tag string) string {
	t.Helper()

	rev, err := taggedRepo(t.Context(), t.TempDir(), tag)
	if err != nil {
		t.Fatal(err)
	}
	return rev
}

// taggedRepo creates a repository in dir with one commit and an annotated tag on
// it, and returns the id of the tag. Author and dates are fixed, so the same tag
// always gets the same id.
func taggedRepo(ctx context.Context, dir, tag string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "PKGBUILD"), []byte("pkgver="+tag+"\n"), 0o600); err != nil {
		return "", err
	}

	var out []byte
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"},
		{"add", "PKGBUILD"},
		{"commit", "-q", "-m", tag},
		{"tag", "-a", "-m", tag, tag},
		{"rev-parse", "refs/tags/" + tag},
	} {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		const date = "2026-01-01T00:00:00Z"
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=packager", "GIT_AUTHOR_EMAIL="+AuthorAlice, "GIT_AUTHOR_DATE="+date,
			"GIT_COMMITTER_NAME=packager", "GIT_COMMITTER_EMAIL="+AuthorAlice, "GIT_COMMITTER_DATE="+date)
		var err error
		if out, err = cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("git %q: %w: %s", args, err, out)
		}
	}
	return strings.TrimSpace(string(out)), nil
}

// FailClone stands in for a git that fails every clone with msg.
func FailClone(calls *atomic.Int64, msg string) func(ctx context.Context, url, ref, dir string) error {
	return func(context.Context, string, string, string) error {
		calls.Add(1)
		return errors.New(msg)
	}
}

// TransientClone fails the way a network outage does.
func TransientClone(calls *atomic.Int64) func(ctx context.Context, url, ref, dir string) error {
	return FailClone(calls, "fatal: unable to access 'https://gitlab.archlinux.org/': Could not resolve host: gitlab.archlinux.org")
}
