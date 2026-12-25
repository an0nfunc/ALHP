package builder

import (
	"testing"

	"somegit.dev/ALHP/ALHP.GO/internal/config"
)

// withConf installs a throwaway config for tests. conf is a package-level *Conf
// that only main() populates, so it is nil under go test; callers must not run in
// parallel with each other.
func withConf(t *testing.T) {
	t.Helper()

	prev := conf
	conf = &config.Conf{}
	t.Cleanup(func() { conf = prev })
}

// not parallel: withConf mutates the package-level conf
func TestNetworkIsolationDefaultsOn(t *testing.T) { //nolint:paralleltest
	withConf(t)
	if !networkIsolationEnabled() {
		t.Error("absent config must mean enabled")
	}
	off := false
	conf.Build.NetworkIsolation = &off
	if networkIsolationEnabled() {
		t.Error("explicit false must disable")
	}
}
