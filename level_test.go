package main

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// not parallel: withConf mutates the package-level conf
func TestLevelNames(t *testing.T) { //nolint:paralleltest
	withConf(t, nil)
	conf.Arch = "x86_64"
	conf.Basedir.Repo, conf.Basedir.Work = t.TempDir(), t.TempDir()
	repo, work := conf.Basedir.Repo, conf.Basedir.Work
	const fullRepo = testRepoCore + "-" + testMarchV3

	type want struct {
		stable     bool
		stateDir   string
		chroot     string
		pacmanConf string
		syncDB     string
		targetDir  string
		filesDir   string
		logDir     string
		schema     string
		order      []string
	}
	stableWant := want{
		stable: true, stateDir: "core-x86_64", chroot: "chroot",
		pacmanConf: "/usr/share/devtools/pacman.conf.d/multilib.conf", syncDB: testRepoCore,
		targetDir: filepath.Join(work, "to_be_moved", fullRepo),
		filesDir:  filepath.Join(repo, fullRepo, "os", "x86_64"),
		logDir:    filepath.Join(repo, "logs", testMarchV3),
		order:     []string{""},
	}
	tests := []struct {
		want

		name  string
		level *level
	}{
		{name: "nil", want: stableWant},
		{name: "stable", level: &level{}, want: stableWant},
		{name: levelTesting, level: &level{name: levelTesting}, want: want{
			stateDir: "core-testing-x86_64", chroot: "chroot-testing",
			pacmanConf: "/usr/share/devtools/pacman.conf.d/multilib-testing.conf", syncDB: "core-testing",
			targetDir: filepath.Join(work, "held", levelTesting, fullRepo),
			filesDir:  filepath.Join(work, "held", levelTesting, fullRepo),
			logDir:    filepath.Join(work, "prebuild-logs", levelTesting, testMarchV3),
			schema:    "prebuild_testing",
			order:     []string{levelTesting, ""},
		}},
		{name: levelStaging, level: &level{name: levelStaging}, want: want{
			stateDir: "core-staging-x86_64", chroot: "chroot-staging",
			pacmanConf: "/usr/share/devtools/pacman.conf.d/multilib-staging.conf", syncDB: "core-staging",
			targetDir: filepath.Join(work, "held", levelStaging, fullRepo),
			filesDir:  filepath.Join(work, "held", levelStaging, fullRepo),
			logDir:    filepath.Join(work, "prebuild-logs", levelStaging, testMarchV3),
			schema:    "prebuild_staging",
			order:     []string{levelStaging, levelTesting, ""},
		}},
	}

	for _, tt := range tests {
		l := tt.level
		if got := l.stable(); got != tt.stable {
			t.Errorf("%s: stable() = %t", tt.name, got)
		}
		for _, c := range []struct{ what, got, want string }{
			{"stateDir", l.stateDir(testRepoCore), tt.stateDir},
			{"chrootBase", l.chrootBase(), tt.chroot},
			{"pacmanConf", l.pacmanConf(), tt.pacmanConf},
			{"syncDBName", l.syncDBName(testRepoCore), tt.syncDB},
			{"targetDir", l.targetDir(fullRepo), tt.targetDir},
			{"filesDir", l.filesDir(fullRepo), tt.filesDir},
			{"logDir", l.logDir(testMarchV3), tt.logDir},
			{"schema", l.schema(), tt.schema},
		} {
			if c.got != c.want {
				t.Errorf("%s: %s() = %q, want %q", tt.name, c.what, c.got, c.want)
			}
		}
		if got := l.order(); !slices.Equal(got, tt.order) {
			t.Errorf("%s: order() = %q, want %q", tt.name, got, tt.order)
		}
	}
}

// not parallel: withConf mutates the package-level conf
func TestPrebuildConfig(t *testing.T) { //nolint:paralleltest
	const pgx = "pgx"

	levelTests := []struct {
		name    string
		names   []string
		driver  string
		want    []string
		wantErr bool
	}{
		{name: "none", driver: pgx},
		{name: "single", names: []string{levelStaging}, driver: pgx, want: []string{levelStaging}},
		{name: "both", names: []string{levelTesting, levelStaging}, driver: pgx, want: []string{levelTesting, levelStaging}},
		{name: "both reversed", names: []string{levelStaging, levelTesting}, driver: pgx, want: []string{levelTesting, levelStaging}},
		{name: "unknown", names: []string{"kde-unstable"}, driver: pgx, wantErr: true},
		{name: "stable by name", names: []string{""}, driver: pgx, wantErr: true},
		{name: "duplicate", names: []string{levelTesting, levelTesting}, driver: pgx, wantErr: true},
		{name: "other driver with levels", names: []string{levelTesting}, driver: "sqlite3", wantErr: true},
		{name: "other driver without levels", driver: "sqlite3"},
	}
	for _, tt := range levelTests {
		got, err := prebuildLevels(tt.names, tt.driver)
		if (err != nil) != tt.wantErr {
			t.Errorf("%s: err = %v, wantErr %t", tt.name, err, tt.wantErr)
			continue
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}

	withConf(t, nil)
	durations := []struct {
		name string
		set  func(string)
		get  func() time.Duration
		def  time.Duration
	}{
		{"slice", func(s string) { conf.Prebuild.Slice = s }, prebuildSlice, 30 * time.Minute},
		{"max_build_time", func(s string) { conf.Prebuild.MaxBuildTime = s }, prebuildMaxBuildTime, time.Hour},
		{"keep", func(s string) { conf.Prebuild.Keep = s }, prebuildKeep, 24 * time.Hour},
	}
	for _, d := range durations {
		for _, c := range []struct {
			raw  string
			want time.Duration
		}{
			{"", d.def},
			{"not a duration", d.def},
			{"90m", 90 * time.Minute},
			{"0", 0},
		} {
			d.set(c.raw)
			if got := d.get(); got != c.want {
				t.Errorf("%s %q: got %s, want %s", d.name, c.raw, got, c.want)
			}
		}
	}
}
