package testkit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
)

// FakeClone stands in for git: it writes a PKGBUILD into dir and counts calls.
func FakeClone(calls *atomic.Int64) func(ctx context.Context, url, ref, dir string) error {
	return func(_ context.Context, _, ref, dir string) error {
		calls.Add(1)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}

		return os.WriteFile(filepath.Join(dir, "PKGBUILD"), []byte("pkgver="+ref+"\n"), 0o600)
	}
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
