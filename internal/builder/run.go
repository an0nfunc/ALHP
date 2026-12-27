// Package builder is the core of ALHP: it queues packages, builds them, publishes
// the results and keeps the repositories clean.
package builder

import (
	"context"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"entgo.io/ent/dialect"
	"entgo.io/ent/dialect/sql"
	"github.com/Jguer/go-alpm/v2"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the pgx driver
	log "github.com/sirupsen/logrus"
	"github.com/wercker/journalhook"
	"gopkg.in/yaml.v2"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/ent/migrate"
	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgver"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
)

var (
	conf          *config.Conf
	repos         []string
	alpmHandle    *alpm.Handle
	buildManager  *BuildManager
	db            *ent.Client
	checkInterval int
)

// Options are the settings ALHP takes on its command line.
type Options struct {
	ConfigFile string
	// Interval is the time between two cycles, in minutes
	Interval int
	// Journal logs to the systemd journal instead of stdout
	Journal bool
}

// Run builds and publishes packages until it is told to stop by a signal.
func Run(o Options) {
	checkInterval = o.Interval

	killSignals := make(chan os.Signal, 1)
	signal.Notify(killSignals, syscall.SIGINT, syscall.SIGTERM)

	reloadSignals := make(chan os.Signal, 1)
	signal.Notify(reloadSignals, syscall.SIGUSR1)

	confStr, err := os.ReadFile(o.ConfigFile)
	if err != nil {
		log.Fatalf("error reading config file: %v", err)
	}

	err = yaml.Unmarshal(confStr, &conf)
	if err != nil {
		log.Fatalf("error parsing config file: %v", err)
	}

	lvl, err := log.ParseLevel(conf.Logging.Level)
	if err != nil {
		log.Fatalf("error parsing log level from config: %v", err)
	}
	log.SetLevel(lvl)
	if o.Journal {
		journalhook.Enable()
	}

	levelNames, err := prebuildLevels(conf.Prebuild.Levels, conf.DB.Driver)
	if err != nil {
		log.Fatalf("error in config: %v", err)
	}
	for _, name := range levelNames {
		levels = append(levels, &level{name: name})
	}

	if err := pkgfile.LoadSigningKeys(conf.SigningKeys); err != nil {
		log.Fatalf("unable to choose the signing key: %v", err)
	}

	err = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 5)
	if err != nil {
		log.Infof("failed to drop priority: %v", err)
	}

	err = os.MkdirAll(conf.Basedir.Repo, 0o755)
	if err != nil {
		log.Fatalf("error creating repo dir: %v", err)
	}

	if conf.DB.Driver == "pgx" {
		pdb, err := sql.Open("pgx", conf.DB.ConnectTo)
		if err != nil {
			log.Fatalf("failed to open the %s database: %v", conf.DB.Driver, err)
		}

		drv := sql.OpenDB(dialect.Postgres, pdb.DB())
		db = ent.NewClient(ent.Driver(drv))
	} else {
		db, err = ent.Open(conf.DB.Driver, conf.DB.ConnectTo)
		if err != nil {
			log.Panicf("failed to open the %s database: %v", conf.DB.Driver, err)
		}
		defer func(Client *ent.Client) {
			_ = Client.Close()
		}(db)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if err := db.Schema.Create(ctx, migrate.WithDropIndex(true), migrate.WithDropColumn(true)); err != nil {
		log.Panicf("automigrate failed: %v", err)
	}

	if err := seedBuildNo(ctx, db); err != nil {
		log.Panicf("seeding build numbers failed: %v", err)
	}

	if err := requeueTransient(ctx, db); err != nil {
		log.Panicf("requeueing transient packages failed: %v", err)
	}
	if err := requeueUnstaged(ctx); err != nil {
		log.Panicf("requeueing packages without a staged build failed: %v", err)
	}

	buildManager = &BuildManager{
		repoPurge:    make(map[string]chan []*ProtoPackage),
		repoAdd:      make(map[string]chan repoAddRequest),
		repoFix:      make(map[string]chan repoDBFix),
		repoWithdraw: make(map[string]chan withdrawRequest),
		queueSignal:  make(chan struct{}),
		alpmMutex:    new(sync.RWMutex),
		building:     []*ProtoPackage{},
		buildingLock: new(sync.RWMutex),
		repoWG:       new(sync.WaitGroup),
		buildWG:      new(sync.WaitGroup),
	}

	buildManager.setupMetrics(conf.Metrics.Port)
	buildManager.addresses.Watch(ctx, func() []string { return conf.Build.ServerNames })

	if networkIsolationEnabled() {
		// refuse to start rather than silently build without isolation
		if err := sandbox.Preflight(ctx); err != nil {
			log.Panicf("network isolation unavailable: %v", err)
		}
	} else {
		log.Warning("build.network_isolation is disabled: builds share the host network namespace, " +
			"and stall_timeout/silence_timeout/timeout cannot kill a build unless ALHP runs as root")
	}

	// before setupChroot: orphans from the last run are dead weight the pacman
	// -Syuu below would otherwise compete with for disk
	sweepBuildDirs()

	err = setupChroot(ctx, nil)
	if err != nil {
		log.Panicf("unable to setup chroot: %v", err)
	}
	// before syncMarchs starts the repo workers, so no lock found is one of ours
	clearStaleDBLocks()
	checkAllRepoDBs(ctx)
	err = syncMarchs(ctx)
	if err != nil {
		log.Panicf("error syncing marchs: %v", err)
	}

	alpmHandle, err = initALPM(filepath.Join(conf.Basedir.Work, chrootDir, pristineChroot),
		filepath.Join(conf.Basedir.Work, chrootDir, pristineChroot, "/var/lib/pacman"), pacmanConf)
	if err != nil {
		log.Panicf("error while ALPM-init: %v", err)
	}
	// so the first housekeeping pass after a restart has both sync DB indexes
	buildManager.alpmMutex.Lock()
	buildManager.refreshSyncIndexes()
	buildManager.alpmMutex.Unlock()
	buildManager.setupLevels(ctx)
	buildManager.countHeld(ctx)

	// before syncWorker, so its first housekeeping has a pass result to ask. start
	// returns before run begins: the watcher's clone has one git user at a time
	buildManager.releases = newReleaseWatcher(filepath.Join(conf.Basedir.Work, watchDir))
	buildManager.releases.start(ctx)
	go buildManager.releases.run(ctx)

	go func() {
		_ = buildManager.syncWorker(ctx)
	}()

killLoop:
	for {
		select {
		case <-killSignals:
			break killLoop
		case <-reloadSignals:
			confStr, err := os.ReadFile(o.ConfigFile)
			if err != nil {
				log.Panicf("unable to open config: %v", err)
			}

			err = yaml.Unmarshal(confStr, &conf)
			if err != nil {
				log.Panicf("unable to parse config: %v", err)
			}

			lvl, err := log.ParseLevel(conf.Logging.Level)
			if err != nil {
				log.Panicf("failure setting logging level: %v", err)
			}
			log.SetLevel(lvl)
			// the startup preflight does not re-run on reload, so state the
			// effective value rather than leaving a flipped flag silent
			log.Infof("config reloaded (network isolation: %t)", networkIsolationEnabled())
		}
	}

	cancel()
	// let in-flight builds return so their deferred cleanup runs; nothing else
	// removes their chroot copies
	buildManager.waitForBuilds()
	buildManager.repoWG.Wait()
	_ = alpmHandle.Release()
}

// seedBuildNo backfills the build-number bookkeeping onto rows written before
// it existed. Left unseeded such a row looks like it never built anything, so
// nextBuildNo restarts it at 1 and republishes a filename that is already on
// mirrors and in user caches.
//
// A purge clears RepoVersion and leaves LastVersionBuild, so a row whose files
// are gone still records what it published, and those rows are exactly the ones
// queued to build next. Reading both is the whole point here and must not be
// narrowed back to RepoVersion alone, in the query or in the raiseBuildNo call.
//
// A row carrying neither restarts at 1. That set is not empty: a build that
// failed after a purge historically had both cleared and cannot be recovered.
// recordFailedBuild no longer clears LastVersionBuild, so it does not grow.
func seedBuildNo(ctx context.Context, client *ent.Client) error {
	pkgs, err := client.DBPackage.Query().Where(
		dbpackage.Or(dbpackage.MaxVersionBaseIsNil(), dbpackage.MaxVersionBaseEQ("")),
		dbpackage.Or(
			dbpackage.And(dbpackage.RepoVersionNotNil(), dbpackage.RepoVersionNEQ("")),
			dbpackage.And(dbpackage.LastVersionBuildNotNil(), dbpackage.LastVersionBuildNEQ("")),
		),
	).All(ctx)
	if err != nil {
		return err
	}

	seeded := 0
	for _, dbPkg := range pkgs {
		maxVersionBase, buildNo := raiseBuildNo("", 0, dbPkg.RepoVersion, dbPkg.LastVersionBuild)
		if maxVersionBase == "" {
			// only reachable through a version increasePkgRel cannot have written
			log.Warningf("[SEED] %s->%s unreadable versions (repo %q, last build %q), leaving unseeded",
				dbPkg.March, dbPkg.Pkgbase, dbPkg.RepoVersion, dbPkg.LastVersionBuild)
			continue
		}

		if err := dbPkg.Update().SetMaxVersionBase(maxVersionBase).SetBuildNo(buildNo).Exec(ctx); err != nil {
			return err
		}
		seeded++
	}

	if seeded > 0 {
		log.Infof("[SEED] seeded build numbers for %d packages", seeded)
	}
	return nil
}

// requeueTransient returns rows left mid-flight by the previous run to the queue.
//
// Startup only, and it has to stay that way: it rests on the same one-instance-per-
// workspace assumption sweepBuildDirs documents, which is what makes "status says
// building" unambiguous here and racy anywhere else.
//
// Most interrupted builds recover without this, because genQueue keys its
// short-circuit on tag_rev rather than status. Two cases do not: a drift build
// bypasses that check and can sit at building with tag_rev already equal to
// state.git, and the shutdown path in buildQueue is the one build error that neither
// purges nor rewrites status, so nothing clears tag_rev for it. A plain SIGTERM
// restart is enough to hit that.
//
// Clearing tag_rev is the half that matters; repo_version is deliberately left
// alone, because a row interrupted mid-rebuild still has its previous version live
// in the repo and isEligible needs to see it to decide whether to rebuild at all.
// Signing is included only so the state cannot strand; nothing assigns it today.
func requeueTransient(ctx context.Context, client *ent.Client) error {
	requeued, err := client.DBPackage.Update().Where(
		dbpackage.StatusIn(dbpackage.StatusBuilding, dbpackage.StatusSigning),
	).SetStatus(dbpackage.StatusQueued).ClearTagRev().Save(ctx)
	if err != nil {
		return err
	}

	if requeued > 0 {
		log.Infof("[SEED] requeued %d packages left mid-build by the last run", requeued)
	}
	return nil
}

// requeueUnstaged queues the stable rows that say built while nothing is staged for
// them, which a process killed between the two leaves behind. Startup only, like
// requeueTransient: nothing builds yet, so no build can be about to stage its files.
// One that was published but not marked latest is settled by isEligible, which finds
// the published files.
func requeueUnstaged(ctx context.Context) error {
	rows, err := db.DBPackage.Query().Where(dbpackage.StatusEQ(dbpackage.StatusBuilt)).All(ctx)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if hasWaitingArtifacts(row.Repository.String()+"-"+row.March, row) {
			continue
		}
		if err := row.Update().SetStatus(dbpackage.StatusQueued).ClearTagRev().Exec(ctx); err != nil {
			return err
		}
		log.Infof("[SEED] requeued %s-%s->%s, nothing of its build is staged", row.Repository, row.March, row.Pkgbase)
	}
	return nil
}

// raiseBuildNo folds versions a row is known to have published into the
// bookkeeping it already carries. Neither dimension is ever lowered, so the
// result is safe to write back unconditionally; an empty base back means nothing
// was readable and there is nothing to record.
//
// The two are raised independently rather than both taken off whichever version
// ranks highest, because they can disagree: a row that published 1.0-2.1 and then
// built 1.0-1.3 has the higher base in one and the higher counter in the other,
// and picking either version wholesale walks the other back onto a number that
// version already used.
func raiseBuildNo(base string, buildNo int, versions ...string) (maxVersionBase string, maxBuildNo int) {
	maxVersionBase, maxBuildNo = base, buildNo
	for _, version := range versions {
		if version == "" {
			continue
		}

		_, versionBuildNo, err := pkgver.SplitPkgRel(pkgver.PkgRel(version))
		if err != nil {
			continue
		}

		if versionBase := pkgver.Upstream(version); maxVersionBase == "" ||
			alpm.VerCmp(versionBase, maxVersionBase) > 0 {
			maxVersionBase = versionBase
		}
		maxBuildNo = max(maxBuildNo, versionBuildNo)
	}

	return maxVersionBase, maxBuildNo
}

// networkIsolationEnabled reports whether builds run in their own network
// namespace. Absent config means enabled; see Conf.Build.NetworkIsolation for why
// the field is a pointer.
func networkIsolationEnabled() bool {
	return conf.Build.NetworkIsolation == nil || *conf.Build.NetworkIsolation
}

// buildTimeout returns the absolute wall-clock cap per build. Zero (the default) disables it.
func buildTimeout() time.Duration {
	return config.Duration(conf.Build.Timeout, 0, "build.timeout")
}
