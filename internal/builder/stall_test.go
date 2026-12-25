package builder

import (
	"errors"
	"slices"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
)

// TestKillReasonCoversEveryCause guards the pairing housekeeping depends on: a
// cause we kill for must map to a skip reason, and that skip reason must be in the
// set the requeue path refuses, or the build is rebuilt straight back into the hang.
func TestKillReasonCoversEveryCause(t *testing.T) {
	t.Parallel()

	for _, cause := range []error{sandbox.ErrBuildStalled, sandbox.ErrBuildSilent, sandbox.ErrBuildTimeout} {
		metric, skipReason, ok := killReason(cause)
		if !ok {
			t.Errorf("killReason(%v) reported the build was not killed by us", cause)
			continue
		}
		if metric == "" || skipReason == "" {
			t.Errorf("killReason(%v) = %q, %q, want both non-empty", cause, metric, skipReason)
		}
		if !slices.Contains(killSkipReasons, skipReason) {
			t.Errorf("skip reason %q for %v is missing from killSkipReasons, "+
				"housekeeping would requeue the build into the same hang", skipReason, cause)
		}
	}

	if _, _, ok := killReason(errors.New("some build error")); ok {
		t.Error("killReason reported an unrelated error as one of our kills")
	}
}
