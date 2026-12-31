package proc

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestTreeMemory(t *testing.T) {
	t.Parallel()

	const (
		own   = "/system.slice/alhp.service"
		build = "/devtools.slice/build.scope/payload"
		gone  = "/devtools.slice/gone.scope/payload"
	)
	charged := func(cgroup string) (int64, error) {
		switch cgroup {
		case build:
			return 1000, nil
		case gone:
			return 0, os.ErrNotExist
		}
		// the buildbot's cgroup holds every build's helpers, the root the whole host
		t.Errorf("asked for the memory of %q, which is not the build's alone", cgroup)
		return 0, os.ErrInvalid
	}

	for name, tc := range map[string]struct {
		resident map[string]int64
		own      string
		want     int64
	}{
		"shared pages count once":                 {map[string]int64{build: 8000}, own, 1000},
		"helpers outside the build are added":     {map[string]int64{build: 8000, own: 50}, own, 1050},
		"unreadable cgroup falls back to the sum": {map[string]int64{gone: 700, own: 50}, own, 750},
		"no unified hierarchy":                    {map[string]int64{"": 700}, "", 700},
		"root cgroup":                             {map[string]int64{"/": 700, own: 50}, own, 750},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := treeMemory(tc.resident, tc.own, charged); got != tc.want {
				t.Errorf("treeMemory() = %d kB, want %d", got, tc.want)
			}
		})
	}
}

func TestGetCgroupMemory(t *testing.T) {
	t.Parallel()

	const stat = "anon 4194304\nfile 1073741824\nkernel 8388608\nshmem 2097152\nanon_thp 4194304\nshmem_thp 2097152\n"
	root := t.TempDir()
	for name, files := range map[string]map[string]string{
		"build":  {"memory.stat": stat, "memory.swap.current": "1048576\n"},
		"noswap": {"memory.stat": stat},
		"empty":  {},
	} {
		if err := os.Mkdir(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
		for file, content := range files {
			if err := os.WriteFile(filepath.Join(root, name, file), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	// 4 MiB anonymous, 2 MiB tmpfs and 1 MiB swap, without the 1 GiB of page cache
	if got, err := getCgroupMemory(root, "/build"); err != nil || got != 7*1024 {
		t.Errorf("getCgroupMemory(build) = %d kB, %v, want %d", got, err, 7*1024)
	}
	for _, cgroup := range []string{"/noswap", "/empty", "/missing"} {
		if got, err := getCgroupMemory(root, cgroup); err == nil {
			t.Errorf("getCgroupMemory(%s) = %d kB, want an error", cgroup, got)
		}
	}
}

func TestBuildSlice(t *testing.T) {
	t.Parallel()

	const (
		own   = "/system.slice/alhp.service"
		slice = "/devtools.slice/devtools-alhp.slice"
	)
	for name, tc := range map[string]struct {
		resident map[string]int64
		want     string
	}{
		"build and its helpers":       {map[string]int64{own: 1, slice + "/makechrootpkg-foo.build.1.scope/payload": 1}, slice},
		"no container yet":            {map[string]int64{own: 1}, ""},
		"no unified hierarchy":        {map[string]int64{"": 1}, ""},
		"container outside our slice": {map[string]int64{own: 1, "/machine.slice/foo.scope/payload": 1}, ""},
		"a slice named by the build":  {map[string]int64{slice + "/foo.scope/payload/evil.slice/x": 1}, slice},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := buildSlice(tc.resident); got != tc.want {
				t.Errorf("buildSlice() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOOMKills(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	for name, events := range map[string]string{
		"builds": "low 0\nhigh 0\nmax 0\noom 7\noom_kill 2\noom_group_kill 0\n",
		"old":    "low 0\nhigh 0\n",
	} {
		if err := os.Mkdir(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "memory.events"), []byte(events), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if got, err := oomKills(root, "/builds"); err != nil || got != 2 {
		t.Errorf("oomKills(builds) = %d, %v, want 2", got, err)
	}
	for _, cgroup := range []string{"/old", "/missing"} {
		if got, err := oomKills(root, cgroup); err == nil {
			t.Errorf("oomKills(%s) = %d, want an error", cgroup, got)
		}
	}
}

// TestKillProcessGroup guards the property the whole feature rests on: killing a
// build must take its grandchildren with it. Signaling only the direct child (the
// os/exec default) leaves systemd-nspawn running and Wait blocked on the pipe.
func TestKillProcessGroup(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// print the grandchild's pid, then block so the shell stays alive
	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 300 & echo $!; wait")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = KillGroup(cmd)
	cmd.WaitDelay = 5 * time.Second

	grandchild := testkit.StartGrandchildTree(t, cmd)
	cancel()

	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()

	select {
	case err := <-waited:
		if err == nil {
			t.Fatal("Wait returned no error for a killed process")
		}
		if errors.Is(err, exec.ErrWaitDelay) {
			t.Fatal("Wait hit WaitDelay, output pipe was still held open")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Wait did not return after cancel")
	}

	testkit.RequireGone(t, grandchild)
}
