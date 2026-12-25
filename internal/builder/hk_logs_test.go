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
