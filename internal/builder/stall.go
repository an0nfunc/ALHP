package builder

import (
	"errors"
	"time"

	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
)

// buildTimeout returns the absolute wall-clock cap per build. Zero (the default) disables it.
func buildTimeout() time.Duration {
	return config.Duration(conf.Build.Timeout, 0, "build.timeout")
}

// killReason classifies a build's cancel cause, reporting the Prometheus label and
// the skip reason to persist, with ok false when the build was not killed by one of
// our own deadlines. Both values are kept out of the error text so that rewording an
// error cannot silently rename a metric label or a stored skip reason.
//
// Every skip reason returned here must also appear in killSkipReasons.
func killReason(cause error) (metric, skipReason string, ok bool) {
	switch {
	case errors.Is(cause, sandbox.ErrBuildStalled):
		return "stalled", SkipReasonStalled, true
	case errors.Is(cause, sandbox.ErrBuildSilent):
		return "silent", SkipReasonSilent, true
	case errors.Is(cause, sandbox.ErrBuildTimeout):
		return "timeout", SkipReasonTimeout, true
	default:
		return "", "", false
	}
}
