package main

import (
	"fmt"
	"github.com/Jguer/go-alpm/v2"
	"path/filepath"
	"slices"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"time"
)

// Pre-release levels ALHP can build ahead from. Stable has no name.
const (
	levelTesting = "testing"
	levelStaging = "staging"
)

const (
	heldDir         = "held"
	prebuildLogDir  = "prebuild-logs"
	pacmanConfDir   = "/usr/share/devtools/pacman.conf.d"
	prebuildPrefix  = "prebuild_"
	defaultSlice    = 30 * time.Minute
	defaultMaxBuild = time.Hour
	defaultKeep     = 24 * time.Hour
)

// level is where a build runs and where its results go. A nil *level is stable,
// so a ProtoPackage that sets none builds for the published repos.
type level struct {
	name string
	// the level's package table, sync handle and soname index; nil until the
	// level is set up, and never read for stable, which uses the globals
	entClient   *ent.Client
	syncHandle  *alpm.Handle
	sonameIndex providedSonames
}

func (l *level) stable() bool {
	return l == nil || l.name == ""
}

func (l *level) String() string {
	if l.stable() {
		return ""
	}
	return l.name
}

func (l *level) client() *ent.Client {
	if l.stable() {
		return db
	}
	return l.entClient
}

func (l *level) handle() *alpm.Handle {
	if l.stable() {
		return alpmHandle
	}
	return l.syncHandle
}

// provided is the soname index of the level's sync DBs. Callers hold
// alpmMutex, as for buildManager.sonameIndex.
func (l *level) provided() providedSonames {
	if l.stable() {
		return buildManager.sonameIndex
	}
	return l.sonameIndex
}

// depStateFiles narrows the state files found for one pkgbase to those of the
// first level in l.order() that has any, deduplicated. A file's level is its
// sub-repo; sub-repos outside the order (unstable, i686) never count.
func depStateFiles(files []string, l *level) []string {
	byLevel := make(map[string][]string)
	for _, file := range files {
		_, subRepo, _, err := stateFileMeta(file)
		if err != nil {
			continue
		}
		name := ""
		if subRepo != nil {
			name = *subRepo
		}
		if !slices.Contains(byLevel[name], file) {
			byLevel[name] = append(byLevel[name], file)
		}
	}
	for _, name := range l.order() {
		if len(byLevel[name]) > 0 {
			return byLevel[name]
		}
	}
	return nil
}

// stateDir is the state.git directory of repo at this level.
func (l *level) stateDir(repo string) string {
	if l.stable() {
		return repo + "-" + conf.Arch
	}
	return repo + "-" + l.name + "-" + conf.Arch
}

// chrootBase is the directory under the work dir holding the level's pristine
// chroot and its build copies.
func (l *level) chrootBase() string {
	if l.stable() {
		return chrootDir
	}
	return chrootDir + "-" + l.name
}

func (l *level) pacmanConf() string {
	if l.stable() {
		return pacmanConf
	}
	return filepath.Join(pacmanConfDir, "multilib-"+l.name+".conf")
}

// syncDBName is the sync DB a package of repo is expected in at this level.
func (l *level) syncDBName(repo string) string {
	if l.stable() {
		return repo
	}
	return repo + "-" + l.name
}

// targetDir is where a finished build is staged. A pre-release level holds its
// builds outside the published tree until Arch releases them.
func (l *level) targetDir(fullRepo string) string {
	if l.stable() {
		return filepath.Join(conf.Basedir.Work, waitingDir, fullRepo)
	}
	return filepath.Join(conf.Basedir.Work, heldDir, l.name, fullRepo)
}

// filesDir is where the level's finished package files are read from: the
// published repo for stable, which repoVersion, isEligible and housekeeping
// rely on, the held builds otherwise.
func (l *level) filesDir(fullRepo string) string {
	if l.stable() {
		return filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch)
	}
	return l.targetDir(fullRepo)
}

// logDir is where failure logs go. Pre-build logs stay private.
func (l *level) logDir(march string) string {
	if l.stable() {
		return filepath.Join(conf.Basedir.Repo, logDir, march)
	}
	return filepath.Join(conf.Basedir.Work, prebuildLogDir, l.name, march)
}

// schema is the PostgreSQL schema of the level's package table.
func (l *level) schema() string {
	if l.stable() {
		return ""
	}
	return prebuildPrefix + l.name
}

// order is the levels a dependency's expected version is looked up in, first
// match wins: a build sees what its own pacman config would install.
func (l *level) order() []string {
	switch {
	case l.stable():
		return []string{""}
	case l.name == levelStaging:
		return []string{levelStaging, levelTesting, ""}
	default:
		return []string{l.name, ""}
	}
}

// prebuildLevels validates the configured level names and returns them in
// queue order, testing before staging. The schema name is built from these, so
// nothing but the two constants may pass.
func prebuildLevels(names []string, driver string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if driver != "pgx" {
		return nil, fmt.Errorf("prebuild.levels needs the pgx driver, configured is %q", driver)
	}

	known := []string{levelTesting, levelStaging}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if !slices.Contains(known, name) {
			return nil, fmt.Errorf("unknown prebuild level %q", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("prebuild.levels lists %q twice", name)
		}
		seen[name] = true
	}
	return slices.DeleteFunc(known, func(name string) bool { return !seen[name] }), nil
}

// prebuildSlice is how long a cycle keeps starting pre-builds after its publish.
func prebuildSlice() time.Duration {
	return confDuration(conf.Prebuild.Slice, defaultSlice, "prebuild.slice")
}

// prebuildMaxBuildTime caps a pre-build; zero means no limit.
func prebuildMaxBuildTime() time.Duration {
	return confDuration(conf.Prebuild.MaxBuildTime, defaultMaxBuild, "prebuild.max_build_time")
}

// prebuildKeep is how long a held build is kept after its tag left every repo.
func prebuildKeep() time.Duration {
	return confDuration(conf.Prebuild.Keep, defaultKeep, "prebuild.keep")
}
