package builder

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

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
