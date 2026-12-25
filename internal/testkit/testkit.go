// Package testkit holds what the tests of several packages share.
package testkit

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// IsolateGit keeps the host's git config and proxy settings out of tests that
// run the real git.
func IsolateGit(t *testing.T) {
	t.Helper()

	for key, value := range map[string]string{
		"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_NOSYSTEM": "1",
		"http_proxy": "", "https_proxy": "", "all_proxy": "", "ALL_PROXY": "",
	} {
		t.Setenv(key, value)
	}
}

// StartGrandchildTree starts cmd and returns the pid of the grandchild it prints
// on its first line. Both ways to cancel a build are tested with it: killing the
// process group and closing the cancel pipe.
func StartGrandchildTree(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("reading grandchild pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatalf("parsing grandchild pid %q: %v", line, err)
	}

	return pid
}

// RequireGone polls rather than asserting immediately: the grandchild is orphaned
// onto init once its parent dies, so it is not reaped the instant the group is
// signaled.
func RequireGone(t *testing.T, pid int) {
	t.Helper()

	const poll = 50 * time.Millisecond
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); os.IsNotExist(err) {
			return
		}
		time.Sleep(poll)
	}

	t.Fatalf("grandchild %d survived", pid)
}

// RepoFile returns the path of a file in the repository root, wherever below it
// the test runs.
func RepoFile(t *testing.T, name string) string {
	t.Helper()

	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, name)
		}
		if dir == filepath.Dir(dir) {
			t.Fatal("not inside the repository")
		}
		dir = filepath.Dir(dir)
	}
}
