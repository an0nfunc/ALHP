package builder

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestBuildCap(t *testing.T) {
	t.Parallel()

	testingLevel := &level{name: levelTesting}
	tests := []struct {
		name           string
		level          *level
		timeout, limit time.Duration
		want           time.Duration
		wantCause      error
	}{
		{"stable without timeout", nil, 0, time.Hour, 0, sandbox.ErrBuildTimeout},
		{"stable with timeout", &level{}, 3 * time.Hour, time.Hour, 3 * time.Hour, sandbox.ErrBuildTimeout},
		{"pre-build without timeout", testingLevel, 0, time.Hour, time.Hour, errPrebuildLimit},
		{"pre-build, timeout above the limit", testingLevel, 3 * time.Hour, time.Hour, time.Hour, errPrebuildLimit},
		{"pre-build, timeout below the limit", testingLevel, 30 * time.Minute, time.Hour, 30 * time.Minute, sandbox.ErrBuildTimeout},
		{"pre-build without a limit", testingLevel, 3 * time.Hour, 0, 3 * time.Hour, sandbox.ErrBuildTimeout},
	}
	for _, tt := range tests {
		got, cause := buildCap(tt.level, tt.timeout, tt.limit)
		if got != tt.want || !errors.Is(cause, tt.wantCause) {
			t.Errorf("%s: got %s %v, want %s %v", tt.name, got, cause, tt.want, tt.wantCause)
		}
	}
}

// not parallel: withConf mutates the package-level conf
func TestLevelNames(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Arch = "x86_64"
	conf.Basedir.Repo, conf.Basedir.Work = t.TempDir(), t.TempDir()
	repo, work := conf.Basedir.Repo, conf.Basedir.Work
	const fullRepo = testkit.RepoCore + "-" + testkit.MarchV3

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
		pacmanConf: "/usr/share/devtools/pacman.conf.d/multilib.conf", syncDB: testkit.RepoCore,
		targetDir: filepath.Join(work, "to_be_moved", fullRepo),
		filesDir:  filepath.Join(repo, fullRepo, "os", "x86_64"),
		logDir:    filepath.Join(repo, "logs", testkit.MarchV3),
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
			logDir:    filepath.Join(repo, "logs", levelTesting, testkit.MarchV3),
			schema:    "prebuild_testing",
			order:     []string{levelTesting, ""},
		}},
		{name: levelStaging, level: &level{name: levelStaging}, want: want{
			stateDir: "core-staging-x86_64", chroot: "chroot-staging",
			pacmanConf: "/usr/share/devtools/pacman.conf.d/multilib-staging.conf", syncDB: "core-staging",
			targetDir: filepath.Join(work, "held", levelStaging, fullRepo),
			filesDir:  filepath.Join(work, "held", levelStaging, fullRepo),
			logDir:    filepath.Join(repo, "logs", levelStaging, testkit.MarchV3),
			schema:    "prebuild_staging",
			order:     []string{levelStaging, levelTesting, ""},
		}},
	}

	for _, tt := range tests {
		l := tt.level
		if got := l.stable(); got != tt.stable {
			t.Errorf("%s: stable() = %t", tt.name, got)
		}
		// a pre-release level has no sync handle until it is set up
		if got := l.available(); got != tt.stable {
			t.Errorf("%s: available() = %t", tt.name, got)
		}
		for _, c := range []struct{ what, got, want string }{
			{"stateDir", l.stateDir(testkit.RepoCore), tt.stateDir},
			{"chrootBase", l.chrootBase(), tt.chroot},
			{"pacmanConf", l.pacmanConf(), tt.pacmanConf},
			{"syncDBName", l.syncDBName(testkit.RepoCore), tt.syncDB},
			{"targetDir", l.targetDir(fullRepo), tt.targetDir},
			{"filesDir", l.filesDir(fullRepo), tt.filesDir},
			{"logDir", l.logDir(testkit.MarchV3), tt.logDir},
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

	withConf(t)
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

func TestDepStateFiles(t *testing.T) {
	t.Parallel()

	const (
		stableCore = "/state/core-x86_64/foo"
		stableExt  = "/state/extra-x86_64/foo"
		inTesting  = "/state/core-testing-x86_64/foo"
		inStaging  = "/state/core-staging-x86_64/foo"
		inKDE      = "/state/kde-unstable-x86_64/foo"
	)
	stagingLevel, testingLevel := &level{name: levelStaging}, &level{name: levelTesting}

	tests := []struct {
		name  string
		files []string
		view  *level
		want  []string
	}{
		{"only staging, from staging", []string{inStaging}, stagingLevel, []string{inStaging}},
		{"only staging, from testing", []string{inStaging}, testingLevel, nil},
		{"only staging, from stable", []string{inStaging}, nil, nil},
		{"staging and testing, from staging", []string{inTesting, inStaging}, stagingLevel, []string{inStaging}},
		{"staging and testing, from testing", []string{inTesting, inStaging}, testingLevel, []string{inTesting}},
		{"staging and testing, from stable", []string{inTesting, inStaging}, nil, nil},
		{"all three, from staging", []string{stableCore, inTesting, inStaging}, stagingLevel, []string{inStaging}},
		{"all three, from testing", []string{stableCore, inTesting, inStaging}, testingLevel, []string{inTesting}},
		{"all three, from stable", []string{stableCore, inTesting, inStaging}, &level{}, []string{stableCore}},
		{"only stable, from staging", []string{stableCore}, stagingLevel, []string{stableCore}},
		{"only stable, from testing", []string{stableCore}, testingLevel, []string{stableCore}},
		{"only stable, from stable", []string{stableCore}, nil, []string{stableCore}},
		{"none, from staging", nil, stagingLevel, nil},
		{"none, from stable", nil, nil, nil},
		{"kde-unstable only, from staging", []string{inKDE}, stagingLevel, nil},
		{"kde-unstable only, from stable", []string{inKDE}, nil, nil},
		{"two stable repos, from staging", []string{stableCore, stableExt}, stagingLevel, []string{stableCore, stableExt}},
		{"two stable repos, from stable", []string{stableCore, stableExt, stableCore}, nil, []string{stableCore, stableExt}},
	}
	for _, tt := range tests {
		if got := depStateFiles(tt.files, tt.view); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestQueueIdentity(t *testing.T) {
	t.Parallel()

	at := func(l *level) *ProtoPackage {
		return &ProtoPackage{Pkgbase: testkit.Pkgbase, FullRepo: testkit.RepoCore + "-" + testkit.MarchV3, level: l}
	}
	tests := []struct {
		name      string
		a, b      *ProtoPackage
		sensitive bool
		want      bool
	}{
		{"testing and staging", at(&level{name: levelTesting}), at(&level{name: levelStaging}), true, false},
		{"same level", at(&level{name: levelTesting}), at(&level{name: levelTesting}), true, true},
		{"nil level is stable", at(nil), at(&level{}), true, true},
		{"stable and testing", at(nil), at(&level{name: levelTesting}), true, false},
		{"insensitive ignores the level", at(&level{name: levelTesting}), at(&level{name: levelStaging}), false, true},
	}
	for _, tt := range tests {
		if got := tt.a.PkgbaseEquals(tt.b, tt.sensitive); got != tt.want {
			t.Errorf("%s: got %t, want %t", tt.name, got, tt.want)
		}
		if got := ContainsPkg([]*ProtoPackage{tt.a}, tt.b, tt.sensitive); got != tt.want {
			t.Errorf("%s: ContainsPkg got %t, want %t", tt.name, got, tt.want)
		}
	}
}

func TestMetricRepo(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		level *level
		want  string
	}{
		{nil, "core-x86-64-v3"},
		{&level{}, "core-x86-64-v3"},
		{&level{name: levelTesting}, "core-testing-x86-64-v3"},
		{&level{name: levelStaging}, "core-staging-x86-64-v3"},
	} {
		p := &ProtoPackage{Repo: testkit.RepoCore, March: testkit.MarchV3, FullRepo: testkit.RepoCore + "-" + testkit.MarchV3, level: tt.level}
		if got := p.metricRepo(); got != tt.want {
			t.Errorf("level %q: got %q, want %q", tt.level.String(), got, tt.want)
		}
	}
}

func TestLevelConnConfig(t *testing.T) {
	t.Parallel()

	const schema = "prebuild_testing"
	for _, tt := range []struct {
		name, connectTo string
		wantErr         bool
	}{
		{name: "url", connectTo: "postgres://alhp@localhost:5432/alhp"},
		{name: "keyword/value", connectTo: "host=localhost port=5432 user=alhp dbname=alhp"},
		{name: "url with search_path", connectTo: "postgres://alhp@localhost/alhp?search_path=public"},
		{name: "keyword/value with search_path", connectTo: "host=localhost dbname=alhp search_path=public"},
		{name: "unparsable", connectTo: "host", wantErr: true},
	} {
		cfg, err := levelConnConfig(tt.connectTo, schema)
		if tt.wantErr {
			if err == nil {
				t.Errorf("%s: no error", tt.name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if got := cfg.RuntimeParams["search_path"]; got != schema {
			t.Errorf("%s: search_path = %q, want %q", tt.name, got, schema)
		}
		if cfg.Database != "alhp" {
			t.Errorf("%s: database = %q, the rest of the string was lost", tt.name, cfg.Database)
		}
	}
}
