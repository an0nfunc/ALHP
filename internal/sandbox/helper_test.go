package sandbox

import (
	"os/exec"
	"testing"
)

// TestNetnsHelper runs the tests of deploy/alhp-netns, which is Python.
func TestNetnsHelper(t *testing.T) {
	t.Parallel()

	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	if out, err := exec.CommandContext(t.Context(), python, "../../deploy/alhp_netns_test.py").CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}
