package builder

import (
	"os"
	"path/filepath"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestStaleLevelRow(t *testing.T) {
	t.Parallel()

	const rowVer, nextVer = "1-1", "1-2"
	tests := []struct {
		name     string
		status   dbpackage.Status
		stateVer string
		stateOK  bool
		want     bool
	}{
		{"failed, no state", dbpackage.StatusFailed, "", false, true},
		{"skipped, no state", dbpackage.StatusSkipped, "", false, true},
		{"delayed, no state", dbpackage.StatusDelayed, "", false, true},
		{"failed, newer version", dbpackage.StatusFailed, nextVer, true, true},
		{"skipped, newer version", dbpackage.StatusSkipped, nextVer, true, true},
		{"delayed, newer version", dbpackage.StatusDelayed, nextVer, true, true},
		{"failed, same version", dbpackage.StatusFailed, rowVer, true, false},
		{"delayed, old tag, same version", dbpackage.StatusDelayed, rowVer, true, false},
		{"skipped (dependency) untagged, same version", dbpackage.StatusSkipped, rowVer, true, false},
		{"failed by soname, old tag, same version", dbpackage.StatusFailed, rowVer, true, false},
	}
	for _, tt := range tests {
		if got := staleLevelRow(tt.status, rowVer, tt.stateVer, tt.stateOK); got != tt.want {
			t.Errorf("%s: staleLevelRow() = %t, want %t", tt.name, got, tt.want)
		}
	}

	for _, status := range []dbpackage.Status{
		dbpackage.StatusBuilt, dbpackage.StatusBuilding, dbpackage.StatusQueued, dbpackage.StatusLatest,
	} {
		for _, state := range []struct {
			version string
			ok      bool
		}{{"", false}, {nextVer, true}, {rowVer, true}} {
			if staleLevelRow(status, rowVer, state.version, state.ok) {
				t.Errorf("%s with state %q (%t): staleLevelRow() = true, want false", status, state.version, state.ok)
			}
		}
	}
}

// not parallel: withConf mutates the package-level conf
func TestStateVersion(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Basedir.Work = t.TempDir()
	dir := filepath.Join(conf.Basedir.Work, "state", "core-testing-x86_64")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, testkit.Pkgbase), []byte("foo 1:2.0-3 2.0-3 abc123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken"), []byte("broken 1-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		pkgbase string
		want    string
		wantOK  bool
	}{
		{testkit.Pkgbase, "1:2.0-3", true},
		{"missing", "", false},
		{"broken", "", false},
	} {
		got, ok := stateVersion("core-testing-x86_64", tt.pkgbase)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("%s: stateVersion() = %q, %t, want %q, %t", tt.pkgbase, got, ok, tt.want, tt.wantOK)
		}
	}
}
