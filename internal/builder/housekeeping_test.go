package builder

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// not parallel: withConf mutates the package-level conf
func TestLogFilesSeparateLevels(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Basedir.Repo = t.TempDir()
	conf.March = []string{testkit.MarchV3}
	logs := filepath.Join(conf.Basedir.Repo, "logs")

	stableLog := filepath.Join(logs, testkit.MarchV3, "foo.log")
	dottedLog := filepath.Join(logs, testkit.MarchV3, "python-foo.bar.log")
	testingLog := filepath.Join(logs, levelTesting, testkit.MarchV3, "foo.log")
	for _, path := range []string{stableLog, dottedLog, testingLog, filepath.Join(logs, testkit.MarchV3, "sub", "bar.log")} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name  string
		level *level
		want  []logFile
	}{
		{"stable", nil, []logFile{
			{path: stableLog, pkgbase: testkit.Pkgbase, march: testkit.MarchV3},
			{path: dottedLog, pkgbase: "python-foo.bar", march: testkit.MarchV3},
		}},
		{levelTesting, &level{name: levelTesting}, []logFile{{path: testingLog, pkgbase: testkit.Pkgbase, march: testkit.MarchV3}}},
		{levelStaging, &level{name: levelStaging}, nil},
	}
	for _, tt := range tests {
		got, err := logFiles(tt.level)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: logFiles() = %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

func TestKeepLevelLog(t *testing.T) {
	t.Parallel()

	row := func(status dbpackage.Status) *ent.DBPackage { return &ent.DBPackage{Status: status} }
	tests := []struct {
		name string
		rows []*ent.DBPackage
		want bool
	}{
		{"no row", nil, false},
		{"queued", []*ent.DBPackage{row(dbpackage.StatusQueued)}, false},
		{"built", []*ent.DBPackage{row(dbpackage.StatusBuilt)}, false},
		{"skipped", []*ent.DBPackage{row(dbpackage.StatusSkipped)}, false},
		{"failed", []*ent.DBPackage{row(dbpackage.StatusFailed)}, true},
		{"queued and failed", []*ent.DBPackage{row(dbpackage.StatusQueued), row(dbpackage.StatusFailed)}, true},
	}
	for _, tt := range tests {
		if got := keepLevelLog(tt.rows); got != tt.want {
			t.Errorf("%s: keepLevelLog() = %t, want %t", tt.name, got, tt.want)
		}
	}
}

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

func TestRemoveLevelLogStaysInDir(t *testing.T) {
	t.Parallel()

	levelDir := filepath.Join(t.TempDir(), "logs", levelTesting)
	dir := filepath.Join(levelDir, testkit.MarchV3)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	own, victim := filepath.Join(dir, testkit.Pkgbase+".log"), filepath.Join(levelDir, "victim.log")
	for _, path := range []string{own, victim} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := removeLevelLog(dir, testkit.Pkgbase); err != nil {
		t.Errorf("removeLevelLog(%s): %v", testkit.Pkgbase, err)
	}
	if _, err := os.Stat(own); !os.IsNotExist(err) {
		t.Errorf("%s still there after its removal: %v", own, err)
	}
	if err := removeLevelLog(dir, testkit.Pkgbase); err != nil {
		t.Errorf("removeLevelLog of a missing log: %v", err)
	}
	if err := removeLevelLog(filepath.Join(levelDir, "x86-64-v4"), testkit.Pkgbase); err != nil {
		t.Errorf("removeLevelLog in a missing directory: %v", err)
	}

	if err := removeLevelLog(dir, "../victim"); err == nil {
		t.Error("removeLevelLog(../victim) succeeded, want an error")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Errorf("a pkgbase of ../victim deleted %s: %v", victim, err)
	}
}
