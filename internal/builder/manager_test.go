package builder

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

func TestWaitAll(t *testing.T) {
	t.Parallel()

	closed := make(chan struct{})
	close(closed)
	if !waitAll(t.Context(), closed, nil, closed) {
		t.Error("closed and nil channels did not count as done")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result := make(chan bool, 1)
	go func() { result <- waitAll(ctx, closed, make(chan struct{})) }()
	select {
	case ok := <-result:
		if ok {
			t.Error("an open channel counted as done")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("waitAll did not return on a canceled context")
	}
}

func TestCycleWait(t *testing.T) {
	t.Parallel()

	const interval = 10 * time.Minute
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		published time.Time
		want      time.Duration
	}{
		{"published just now", now, interval},
		{"half an interval ago", now.Add(-interval / 2), interval / 2},
		{"longer than an interval ago", now.Add(-3 * interval), 0},
	}
	for _, tt := range tests {
		if got := cycleWait(tt.published, now, interval); got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestSliceDeadlines(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name            string
		slice           time.Duration
		generate, build time.Time
	}{
		{"half an hour", 30 * time.Minute, start.Add(15 * time.Minute), start.Add(30 * time.Minute)},
		{"no slice", 0, start, start},
	}
	for _, tt := range tests {
		generate, build := sliceDeadlines(start, tt.slice)
		if !generate.Equal(tt.generate) || !build.Equal(tt.build) {
			t.Errorf("%s: got %s and %s", tt.name, generate, build)
		}
	}
}

// TestResetStateRepoAfterKilledGit starts from a checkout whose reset or pull was
// killed: a half-written file and a leftover lock.
// not parallel: testkit.IsolateGit sets the environment
func TestResetStateRepoAfterKilledGit(t *testing.T) { //nolint:paralleltest
	for _, lock := range []string{"index.lock", "HEAD.lock", "refs/heads/main.lock", "refs/remotes/origin/main.lock"} { //nolint:paralleltest
		t.Run(lock, func(t *testing.T) {
			testkit.IsolateGit(t)

			src := testkit.NewStateRepo(t, shallowBoundary())
			dir := filepath.Join(t.TempDir(), stateDir)
			if res, err := upstream.GitCommand(t.Context(), "", "clone", "--depth=1", "file://"+src.Dir, dir).CombinedOutput(); err != nil {
				t.Fatalf("clone: %v: %s", err, res)
			}

			readme := filepath.Join(dir, "README.md")
			if err := os.WriteFile(readme, []byte("half written"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ".git", lock), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			src.Commit(testkit.AuthorBob, time.Now(), map[string]string{testkit.LibpngFile: testkit.StateLine(testkit.Libpng, testkit.LibpngV1)})

			if err := resetStateRepo(t.Context(), dir); err != nil {
				t.Fatalf("resetStateRepo: %v", err)
			}
			if got, err := os.ReadFile(readme); err != nil || string(got) != "state.git\n" {
				t.Errorf("README.md after the reset = %q, %v", got, err)
			}
			if res, err := upstream.GitCommand(t.Context(), dir, "pull").CombinedOutput(); err != nil {
				t.Errorf("pull after the reset: %v: %s", err, res)
			}
			if _, err := os.Stat(filepath.Join(dir, testkit.LibpngFile)); err != nil {
				t.Errorf("the pull did not bring the new commit: %v", err)
			}
		})
	}
}

// TestResetStateRepoDropsUntracked starts from a checkout whose pull was killed
// after it wrote a new file and before it recorded it.
// not parallel: testkit.IsolateGit sets the environment
func TestResetStateRepoDropsUntracked(t *testing.T) { //nolint:paralleltest
	testkit.IsolateGit(t)

	src := testkit.NewStateRepo(t, shallowBoundary())
	dir := filepath.Join(t.TempDir(), stateDir)
	if res, err := upstream.GitCommand(t.Context(), "", "clone", "--depth=1", "file://"+src.Dir, dir).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v: %s", err, res)
	}

	want := testkit.StateLine(testkit.Libpng, testkit.LibpngV1)
	src.Commit(testkit.AuthorBob, time.Now(), map[string]string{testkit.LibpngFile: want})
	written := filepath.Join(dir, testkit.LibpngFile)
	if err := os.MkdirAll(filepath.Dir(written), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(written, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := resetStateRepo(t.Context(), dir); err != nil {
		t.Fatalf("resetStateRepo: %v", err)
	}
	if res, err := upstream.GitCommand(t.Context(), dir, "pull").CombinedOutput(); err != nil {
		t.Errorf("pull after the reset: %v: %s", err, res)
	}
	if got, err := os.ReadFile(written); err != nil || string(got) != want {
		t.Errorf("%s after the pull = %q, %v, want %q", testkit.LibpngFile, got, err, want)
	}
}

// failingPulls puts a git on PATH whose first n pulls write into the checkout and
// then fail. The returned function counts the pulls so far.
func failingPulls(t *testing.T, n int) (pulls func() int) {
	t.Helper()

	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	stub := fmt.Sprintf(`#!/bin/sh
if [ "$1" = pull ] && echo pull >> '%[1]s' && [ "$(wc -l < '%[1]s')" -le %[2]d ]; then
  echo half > README.md
  echo half > new
  : > .git/index.lock
  exit 1
fi
exec '%[3]s' "$@"
`, calls, n, git)
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(stub), 0o755); err != nil { //nolint:gosec
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	return func() int {
		raw, err := os.ReadFile(calls)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(raw), "\n")
	}
}

// TestUpdateStateRepo covers pulls that die halfway: one is made up for by the next
// attempt, and if all fail the cycle gets the last complete state.
// not parallel: testkit.IsolateGit sets the environment
func TestUpdateStateRepo(t *testing.T) { //nolint:paralleltest
	for _, tt := range []struct { //nolint:paralleltest
		name      string
		failures  int
		wait      time.Duration
		shutdown  bool
		wantPulls int
		wantNew   bool
		wantGauge float64
	}{
		{"works", 0, time.Millisecond, false, 1, true, 0},
		{"fails once", 1, time.Millisecond, false, 2, true, 0},
		{"fails every time", 3, time.Millisecond, false, 3, false, 1},
		{"shutdown while waiting", 3, time.Hour, true, 1, false, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testkit.IsolateGit(t)

			src := testkit.NewStateRepo(t, shallowBoundary())
			dir := filepath.Join(t.TempDir(), stateDir)
			if res, err := upstream.GitCommand(t.Context(), "", "clone", "--depth=1", "file://"+src.Dir, dir).CombinedOutput(); err != nil {
				t.Fatalf("clone: %v: %s", err, res)
			}
			src.Commit(testkit.AuthorBob, time.Now(), map[string]string{testkit.LibpngFile: testkit.StateLine(testkit.Libpng, testkit.LibpngV1)})
			pulls := failingPulls(t, tt.failures)

			b := &BuildManager{}
			b.metrics.statePullFailed = prometheus.NewGauge(prometheus.GaugeOpts{Name: "pull_failed", Help: "test"})
			// the opposite of the result, so a gauge left alone shows
			b.metrics.statePullFailed.Set(1 - tt.wantGauge)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.shutdown {
				// long enough for the first pull to fail
				time.AfterFunc(time.Second, cancel)
			}
			done := make(chan error, 1)
			go func() { done <- b.updateStateRepo(ctx, dir, tt.wait) }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("updateStateRepo: %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("updateStateRepo still waits")
			}

			if n := pulls(); n != tt.wantPulls {
				t.Errorf("pulled %d times, want %d", n, tt.wantPulls)
			}
			if got := testutil.ToFloat64(b.metrics.statePullFailed); got != tt.wantGauge {
				t.Errorf("gauge = %v, want %v", got, tt.wantGauge)
			}
			if _, err := os.Stat(filepath.Join(dir, testkit.LibpngFile)); (err == nil) != tt.wantNew {
				t.Errorf("new state file: %v, want it there: %t", err, tt.wantNew)
			}
			if got, err := os.ReadFile(filepath.Join(dir, "README.md")); err != nil || string(got) != "state.git\n" {
				t.Errorf("README.md = %q, %v", got, err)
			}
			for _, left := range []string{"new", ".git/index.lock"} {
				if _, err := os.Stat(filepath.Join(dir, left)); !os.IsNotExist(err) {
					t.Errorf("a failed pull left %s behind: %v", left, err)
				}
			}
		})
	}
}
