package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// not parallel: withConf mutates the package-level conf
func TestLogFilesSeparateLevels(t *testing.T) { //nolint:paralleltest
	withConf(t, nil)
	conf.Basedir.Repo = t.TempDir()
	conf.March = []string{testMarchV3}
	logs := filepath.Join(conf.Basedir.Repo, "logs")

	stableLog := filepath.Join(logs, testMarchV3, "foo.log")
	dottedLog := filepath.Join(logs, testMarchV3, "python-foo.bar.log")
	testingLog := filepath.Join(logs, levelTesting, testMarchV3, "foo.log")
	for _, path := range []string{stableLog, dottedLog, testingLog, filepath.Join(logs, testMarchV3, "sub", "bar.log")} {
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
			{path: stableLog, pkgbase: testPkgbase, march: testMarchV3},
			{path: dottedLog, pkgbase: "python-foo.bar", march: testMarchV3},
		}},
		{levelTesting, &level{name: levelTesting}, []logFile{{path: testingLog, pkgbase: testPkgbase, march: testMarchV3}}},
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
