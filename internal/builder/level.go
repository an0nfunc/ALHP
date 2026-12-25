package builder

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/Jguer/go-alpm/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib" // registers the pgx driver
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/ent/migrate"
	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// Pre-release levels ALHP can build ahead from. Stable has no name.
const (
	levelTesting = "testing"
	levelStaging = "staging"
)

const (
	heldDir         = "held"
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
	// the level's package table, sync handle and soname index; unset until the
	// level is set up, and never read for stable, which uses the globals
	entClient   *ent.Client
	syncHandle  *alpm.Handle
	sonameIndex soname.Index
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
func (l *level) provided() soname.Index {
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
		_, subRepo, _, err := upstream.StateFileMeta(file)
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

// logDir is where failure logs go, published for every level. A level's logs
// get a directory of their own: a pre-build and the stable build of a package
// can fail at once, and neither log may replace the other.
func (l *level) logDir(march string) string {
	if l.stable() {
		return filepath.Join(conf.Basedir.Repo, logDir, march)
	}
	return filepath.Join(conf.Basedir.Repo, logDir, l.name, march)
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
	return config.Duration(conf.Prebuild.Slice, defaultSlice, "prebuild.slice")
}

// prebuildMaxBuildTime caps a pre-build; zero means no limit.
func prebuildMaxBuildTime() time.Duration {
	return config.Duration(conf.Prebuild.MaxBuildTime, defaultMaxBuild, "prebuild.max_build_time")
}

// prebuildKeep is how long a held build is kept after its tag left every repo.
func prebuildKeep() time.Duration {
	return config.Duration(conf.Prebuild.Keep, defaultKeep, "prebuild.keep")
}

// levels are the configured pre-release levels that could be set up, testing
// before staging. Empty when pre-building is off.
var levels []*level

// available reports whether the level has a sync handle for this cycle.
func (l *level) available() bool {
	return l.stable() || l.syncHandle != nil
}

// levelConnConfig is the configured connection with search_path set to schema.
// pgconn passes it as a session default, so the level's client and ent's
// migration, which works in CURRENT_SCHEMA(), only ever see the level's table.
func levelConnConfig(connectTo, schema string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(connectTo)
	if err != nil {
		return nil, err
	}
	cfg.RuntimeParams["search_path"] = schema
	return cfg, nil
}

// openLevel creates the level's schema and package table and its client.
func openLevel(ctx context.Context, l *level) error {
	cfg, err := levelConnConfig(conf.DB.ConnectTo, l.schema())
	if err != nil {
		return err
	}
	sqlDB := stdlib.OpenDB(*cfg)
	// the name is one of two constants, see prebuildLevels
	if _, err := sqlDB.ExecContext(ctx, "CREATE SCHEMA IF NOT EXISTS "+l.schema()); err != nil {
		_ = sqlDB.Close()
		return fmt.Errorf("error creating schema %s: %w", l.schema(), err)
	}

	client := ent.NewClient(ent.Driver(entsql.OpenDB(dialect.Postgres, sqlDB)))
	if err := client.Schema.Create(ctx, migrate.WithDropIndex(true), migrate.WithDropColumn(true)); err != nil {
		_ = client.Close()
		return fmt.Errorf("automigrate of %s failed: %w", l.schema(), err)
	}
	l.entClient = client
	return nil
}

// setupLevels prepares each configured level after its stable equivalent. A
// level that cannot be set up is left out; stable work never waits on one.
func (b *BuildManager) setupLevels(ctx context.Context) {
	var ready []*level
	for _, l := range levels {
		err := openLevel(ctx, l)
		if err == nil {
			err = seedBuildNo(ctx, l.entClient)
		}
		if err == nil {
			err = requeueTransient(ctx, l.entClient)
		}
		if err == nil {
			b.alpmMutex.Lock()
			err = b.refreshLevel(ctx, l)
			b.alpmMutex.Unlock()
		}
		if err != nil {
			log.Errorf("[PB] leaving out level %s: %v", l, err)
			if l.entClient != nil {
				_ = l.entClient.Close()
				l.entClient = nil
			}
			continue
		}
		ready = append(ready, l)
	}
	levels = ready
}

// errPrebuildLimit cancels a pre-build that ran past prebuild.max_build_time.
var errPrebuildLimit = errors.New("pre-build time limit")

// buildCap is a build's wall-clock cap and the cause it is canceled with: the
// build timeout for stable, for a pre-build the smaller of that and the
// pre-build limit, so a kill at the limit can be told apart from a timeout.
func buildCap(l *level, timeout, limit time.Duration) (time.Duration, error) {
	if l.stable() || limit == 0 || (timeout > 0 && timeout <= limit) {
		return timeout, sandbox.ErrBuildTimeout
	}
	return limit, errPrebuildLimit
}

// prebuildCandidate is what decides whether a package is pre-built at a level.
type prebuildCandidate struct {
	// another level holds a build of this tag
	heldElsewhere bool
	// empty when stable has no row
	stableStatus dbpackage.Status
	// seconds of stable's last build, nil when unknown
	stableDuration *int64
	// zero means no limit
	limit time.Duration
}

func (c prebuildCandidate) skip() (reason string, skip bool) {
	switch {
	case c.heldElsewhere:
		return "held in another level", true
	case c.stableStatus == dbpackage.StatusSkipped:
		return "skipped in stable", true
	case c.limit > 0 && c.stableDuration != nil && time.Duration(*c.stableDuration)*time.Second > c.limit:
		return fmt.Sprintf("stable build took %ds", *c.stableDuration), true
	}
	return "", false
}
