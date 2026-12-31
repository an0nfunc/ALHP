package builder

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sethvargo/go-retry"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v2"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/buildlog"
	"somegit.dev/ALHP/ALHP.GO/internal/makepkgconf"
	"somegit.dev/ALHP/ALHP.GO/internal/ownaddr"
	"somegit.dev/ALHP/ALHP.GO/internal/releaseset"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
	"somegit.dev/ALHP/ALHP.GO/internal/versionbound"
)

// buildShutdownTimeout bounds how long shutdown waits for in-flight builds to
// run their own cleanup. It has to stay comfortably under the unit's
// TimeoutStopSec, since overrunning that trades a few orphaned directories for a
// SIGKILL that orphans all of them. Removing a handful of chroot copies is
// seconds of work, so this is a backstop against a wedged rm, not a budget.
const buildShutdownTimeout = 60 * time.Second

// stateRepoPullTimeout bounds the per-cycle state repo update, which only warns
// on failure, so a hung pull would stall the cycle for nothing. The startup clone
// stays unbounded, since a deadline there would turn a hang into a Fatalf.
const stateRepoPullTimeout = 5 * time.Minute

// A cycle can take more than a day, so a pull that fails is tried again before the
// cycle goes on with the last state.
const (
	stateRepoPullRetries = 2
	stateRepoPullWait    = 30 * time.Second
)

type BuildManager struct {
	repoPurge    map[string]chan []*ProtoPackage
	repoAdd      map[string]chan repoAddRequest
	repoFix      map[string]chan repoDBFix
	repoWithdraw map[string]chan withdrawRequest
	releases     *releaseWatcher
	repoWG       *sync.WaitGroup
	// buildWG tracks in-flight build goroutines so shutdown can let their
	// deferred cleanup run. Without it main returns as soon as repoWG drains,
	// the process exits, and every build's chroot copy and build tree is left
	// behind with nothing logged, because a goroutine that dies with the
	// process cannot report it.
	buildWG   *sync.WaitGroup
	alpmMutex *sync.RWMutex
	// sonameIndex holds the sonames the sync DBs currently carry. Rebuilt
	// together with alpmHandle, since it describes exactly that snapshot, and
	// read by every builder and housekeeping goroutine. Guarded by alpmMutex.
	sonameIndex soname.Index
	// versionBounds holds the upper-bounded conflicts/replaces entries the sync
	// DBs declare. Rebuilt with sonameIndex and for the same reason: it
	// describes one snapshot. Guarded by alpmMutex.
	versionBounds versionbound.Index
	// depIndex resolves the dependencies release sets are linked by. Not
	// guarded by alpmMutex, which syncWorker holds for the whole chroot
	// refresh, because the release watcher must never wait on it. A failed
	// rebuild keeps the previous index: a stale one still links what it knows,
	// where none would stop the watcher deriving sets at all.
	depIndex     atomic.Pointer[releaseset.DepIndex]
	building     []*ProtoPackage
	buildingLock *sync.RWMutex
	// stopped closes admission once shutdown starts. Guarded by buildingLock,
	// which is what orders it against buildWG.Add; see waitForBuilds.
	stopped     bool
	queueSignal chan struct{}
	// isolationFailures counts helper setup failures (exit 121) since the last
	// build in this pass that ran to completion. Not "consecutive": an ordinary
	// build failure does not reset it, because "some build got all the way through"
	// is far better evidence that the helper works than "some build exited
	// non-zero", so this errs toward tripping. One success zeroes what several
	// concurrent failures raised, which is intended.
	//
	// It exists because the 121 path deliberately requeues without pinning TagRev,
	// so without a breaker a host-wide fault (pasta missing, a bad resolv.conf, a
	// sudoers edit) puts every eligible package back every cycle, each doing a
	// fresh checkout from gitlab.archlinux.org before failing at the same place.
	isolationFailures atomic.Int64
	announcer         announcer
	sourceRetries     retryCounter
	diskRetries       retryCounter
	memoryRetries     retryCounter
	cycle             *cycleTracker
	logs              buildlog.Logs
	addresses         ownaddr.List
	metrics           struct {
		queueSize             *prometheus.GaugeVec
		buildsKilled          *prometheus.CounterVec
		waitingUnmovable      *prometheus.GaugeVec
		staleStateFiles       *prometheus.GaugeVec
		defeatedBoundPackages *prometheus.GaugeVec
		boundRewritesRefused  *prometheus.CounterVec
		defeatedBoundEntries  *prometheus.CounterVec
		releaseSets           *prometheus.GaugeVec
		releaseWithdrawals    *prometheus.CounterVec
		releaseStuck          *prometheus.CounterVec
		publishFailed         *prometheus.CounterVec
		prebuildHeld          *prometheus.GaugeVec
		prebuildPromoted      *prometheus.CounterVec
		prebuildDropped       *prometheus.CounterVec
		sonameFileIndex       *prometheus.GaugeVec
		statePullFailed       prometheus.Gauge
	}
}

// waitForBuilds blocks until every in-flight build has returned and run its
// deferred cleanup, or until buildShutdownTimeout expires.
//
// Bounded rather than an open Wait: builds run root-owned helpers ALHP cannot
// signal, so one wedged build would otherwise hold the process past
// TimeoutStopSec and get the whole cgroup SIGKILLed, which is the outcome this
// is meant to avoid.
func (b *BuildManager) waitForBuilds() {
	// Ordering, not politeness: every buildWG.Add happens under this lock too, so
	// once stopped is published no further Add can be in flight and Wait cannot
	// hit sync.WaitGroup's Add-concurrent-with-Wait panic.
	b.buildingLock.Lock()
	b.stopped = true
	b.buildingLock.Unlock()

	done := make(chan struct{})
	go func() {
		b.buildWG.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(buildShutdownTimeout):
		log.Warningf("builds still running after %s, leaving their chroots for the next startup sweep",
			buildShutdownTimeout)
	}
}

// cycleWait is what is left of interval counted from published, so a pre-build
// slice longer than the interval is followed by the next cycle at once.
func cycleWait(published, now time.Time, interval time.Duration) time.Duration {
	return max(0, interval-now.Sub(published))
}

// sliceDeadlines splits a pre-build slice that starts at start. Generating the
// queue costs a paced .SRCINFO fetch per waiting tag, so it may take the first
// half only: a rebuild with more tags than a slice can fetch still gets built.
func sliceDeadlines(start time.Time, slice time.Duration) (generate, build time.Time) {
	return start.Add(slice / 2), start.Add(slice)
}

// refreshSyncIndexes rebuilds every index derived from the sync DBs for the
// current alpmHandle. Callers must hold alpmMutex for writing.
//
// One function rather than one per index so a newly added index cannot be left
// describing the previous snapshot by missing a call site.
func (b *BuildManager) refreshSyncIndexes() {
	index, err := soname.CollectIndex(alpmHandle,
		filepath.Join(conf.Basedir.Work, chrootDir, pristineChroot, "/var/lib/pacman/sync"), "stable")
	if err != nil {
		log.Warningf("error collecting the soname index: %v", err)
	}
	b.sonameIndex = index
	b.setSonameFileIndex("stable", index)

	bounds, err := versionbound.Collect(alpmHandle)
	if err != nil {
		log.Warningf("error collecting version bounds: %v", err)
		bounds = nil
	}
	b.versionBounds = bounds

	deps, err := releaseset.CollectDepIndex(alpmHandle)
	if err != nil {
		log.Warningf("error collecting dependency index, keeping the previous one: %v", err)
		return
	}
	b.depIndex.Store(deps)
}

// refreshLevel updates the level's chroot, then re-opens its sync handle and
// rebuilds its soname index. Until both succeed the level has no handle.
// Callers must hold alpmMutex for writing.
func (b *BuildManager) refreshLevel(ctx context.Context, l *level) error {
	defer func() {
		b.setSonameFileIndex(l.name, l.sonameIndex)
	}()
	if l.syncHandle != nil {
		if err := l.syncHandle.Release(); err != nil {
			log.Warningf("[PB] error releasing the %s handle: %v", l, err)
		}
		l.syncHandle, l.sonameIndex = nil, soname.Index{}
	}

	if err := setupChroot(ctx, l); err != nil {
		return err
	}
	root := filepath.Join(conf.Basedir.Work, l.chrootBase(), pristineChroot)
	h, err := initALPM(root, filepath.Join(root, "/var/lib/pacman"), l.pacmanConf())
	if err != nil {
		return err
	}
	index, err := soname.CollectIndex(h, filepath.Join(root, "/var/lib/pacman/sync"), l.name)
	if err != nil {
		_ = h.Release()
		return err
	}
	l.syncHandle, l.sonameIndex = h, index
	return nil
}

// setSonameFileIndex exports whether handle's soname index has its file lists,
// so a lasting fetch or consistency failure shows beyond a log line.
func (b *BuildManager) setSonameFileIndex(handle string, index soname.Index) {
	complete := 0.0
	if index.Complete {
		complete = 1
	}
	b.metrics.sonameFileIndex.WithLabelValues(handle).Set(complete)
}

// provided returns the soname index for the sync DB snapshot in use.
func (b *BuildManager) provided() soname.Index {
	b.alpmMutex.RLock()
	defer b.alpmMutex.RUnlock()
	return b.sonameIndex
}

// bounds returns the version-bound index for the sync DB snapshot in use.
func (b *BuildManager) bounds() versionbound.Index {
	b.alpmMutex.RLock()
	defer b.alpmMutex.RUnlock()
	return b.versionBounds
}

// waitAll waits for every non-nil channel to close. It reports false when ctx
// ends first.
func waitAll(ctx context.Context, chans ...<-chan struct{}) bool {
	for _, c := range chans {
		if c == nil {
			continue
		}
		select {
		case <-c:
		case <-ctx.Done():
			return false
		}
	}
	return true
}

// resetStateRepo restores the tracked files of the state repo checkout and
// removes the locks and new files an interrupted update left. Pull refuses to
// overwrite such a file, so one left there would block every update after it.
func resetStateRepo(ctx context.Context, dir string) error {
	upstream.RemoveGitLocks(filepath.Join(dir, ".git"))

	res, err := upstream.GitCommand(ctx, dir, "reset", "--hard").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(res)))
	}
	log.Debug(string(res))

	if res, err := upstream.GitCommand(ctx, dir, "clean", "-fdxq").CombinedOutput(); err != nil {
		log.Warningf("error cleaning state repo: %v: %s", err, strings.TrimSpace(string(res)))
	}
	return nil
}

// updateStateRepo updates the state repo checkout in dir, trying a failed pull
// again after wait. If no pull works, that is no error: the cycle goes on with the
// last state. An error means that state could not be restored.
func (b *BuildManager) updateStateRepo(ctx context.Context, dir string, wait time.Duration) error {
	// a shutdown can end a pull, and the checkout has to be restored after that too
	resetCtx := context.WithoutCancel(ctx)
	err := retry.Do(ctx, retry.WithMaxRetries(stateRepoPullRetries, retry.NewConstant(wait)), func(ctx context.Context) error {
		if err := resetStateRepo(resetCtx, dir); err != nil {
			return err
		}

		pullCtx, cancel := context.WithTimeout(ctx, stateRepoPullTimeout)
		defer cancel()
		res, err := upstream.GitCommand(pullCtx, dir, "pull").CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			log.Warningf("failed to update state repo: %v", err)
			return retry.RetryableError(err)
		}
		return nil
	})
	if err == nil {
		b.metrics.statePullFailed.Set(0)
		return nil
	}

	log.Warningf("state repo not updated, going on with the last state: %v", err)
	b.metrics.statePullFailed.Set(1)
	// housekeeping and the queue read the checkout next, and a killed pull leaves it
	// half updated
	return resetStateRepo(resetCtx, dir)
}

func (b *BuildManager) syncWorker(ctx context.Context) error {
	err := os.MkdirAll(conf.Basedir.Work, 0o755)
	if err != nil {
		log.Fatalf("error creating work dir %s: %v", conf.Basedir.Work, err)
	}

	gitPath := filepath.Join(conf.Basedir.Work, stateDir)
	for {
		b.cycle.enter(phaseHousekeeping)
		if _, err := os.Stat(gitPath); os.IsNotExist(err) {
			cmd := upstream.GitCommand(ctx, "", "clone", "--depth=1", conf.StateRepo, gitPath)
			res, err := cmd.CombinedOutput()
			log.Debug(string(res))
			if err != nil {
				log.Fatalf("error cloning state repo: %v", err)
			}
			b.metrics.statePullFailed.Set(0)
		} else if err == nil {
			if err := b.updateStateRepo(ctx, gitPath, stateRepoPullWait); err != nil {
				log.Fatalf("error reseting state repo: %v", err)
			}
		}

		// housekeeping
		wg := new(sync.WaitGroup)
		for _, repo := range repos {
			wg.Add(1)
			splitRepo := strings.Split(repo, "-")
			go func() {
				err := housekeeping(ctx, splitRepo[0], strings.Join(splitRepo[1:], "-"), b.provided(), wg)
				if err != nil {
					log.Warningf("[%s] housekeeping failed: %v", repo, err)
				}
			}()
		}
		wg.Wait()

		err := logHK(ctx)
		if err != nil {
			log.Warningf("log-housekeeping failed: %v", err)
		}
		for _, l := range levels {
			if err := staleLevelRows(ctx, l); err != nil {
				log.Warningf("[PB] %s stale-row housekeeping failed: %v", l, err)
			}
			if err := levelLogHK(ctx, l); err != nil {
				log.Warningf("[PB] %s log-housekeeping failed: %v", l, err)
			}
		}
		if err := boundHK(ctx); err != nil {
			log.Warningf("version-bound housekeeping failed: %v", err)
		}
		debugHK()
		if networkIsolationEnabled() {
			sandbox.Sweep(ctx)
		}
		// before the queue, so promotion in this cycle sees its result
		if err := heldHK(ctx); err != nil {
			log.Warningf("[PB] held-build housekeeping failed: %v", err)
		}

		// fetch updates between sync runs
		b.cycle.enter(phaseUpdatingChroot)
		b.alpmMutex.Lock()
		err = alpmHandle.Release()
		if err != nil {
			log.Fatalf("error releasing ALPM handle: %v", err)
		}

		if err := retry.Fibonacci(ctx, 1*time.Second, func(_ context.Context) error {
			if err := setupChroot(ctx, nil); err != nil {
				log.Warningf("unable to upgrade chroot, trying again later")
				return retry.RetryableError(err)
			}
			return nil
		}); err != nil {
			log.Fatal(err)
		}

		alpmHandle, err = initALPM(filepath.Join(conf.Basedir.Work, chrootDir, pristineChroot),
			filepath.Join(conf.Basedir.Work, chrootDir, pristineChroot, "/var/lib/pacman"), pacmanConf)
		if err != nil {
			log.Warningf("error while alpm-init: %v", err)
		}
		b.refreshSyncIndexes()
		// a level that cannot be refreshed sits this cycle out instead of
		// holding up stable work
		for _, l := range levels {
			if err := b.refreshLevel(ctx, l); err != nil {
				log.Warningf("[PB] level %s left out of this cycle: %v", l, err)
			}
		}
		b.alpmMutex.Unlock()

		if err := b.runQueue(ctx); err != nil {
			return err
		}

		if ctx.Err() == nil {
			b.cycle.enter(phasePublishing)
			b.publish(ctx)
		} else {
			return ctx.Err()
		}

		b.metrics.queueSize.Reset()
		log.Debugf("build-cycle finished")
		interval := time.Duration(checkInterval) * time.Minute
		if len(levels) > 0 {
			published := time.Now()
			b.runSlice(ctx)
			b.metrics.queueSize.Reset()
			b.cycle.waitUntil(published.Add(interval))
			time.Sleep(cycleWait(published, time.Now(), interval))
			continue
		}
		b.cycle.waitUntil(time.Now().Add(interval))
		time.Sleep(interval)
	}
}

// runQueue builds one cycle's queue against a fresh upstream, so nothing fetched
// from gitlab outlives the cycle it was fetched for.
func (b *BuildManager) runQueue(ctx context.Context) error {
	b.cycle.enter(phaseGeneratingQueue)
	up := cycleUpstream()
	defer up.Close()

	queue, err := b.genQueue(ctx, up)
	if err != nil {
		log.Errorf("error building queue: %v", err)
		return err
	}

	log.Debugf("build-queue with %d items", len(queue))
	// promotion ran in genQueue and held-build housekeeping before it
	b.countHeld(ctx)

	b.cycle.enter(phaseBuilding)
	return b.buildQueue(ctx, queue, up, time.Time{})
}

func cycleUpstream() *upstream.Client {
	up, err := upstream.New(filepath.Join(conf.Basedir.Work, sourceCacheDir), conf.MaxCloneRetries)
	if err != nil {
		// fatal like the work dir in syncWorker: Run discards syncWorker's error, so
		// returning it would stop building without a trace
		log.Fatalf("error setting up source cache: %v", err)
	}
	return up
}

// runSlice is the pre-build slice: it pre-builds for prebuild.slice after the
// publish, against its own upstream. The slice counts from its start, so
// generating the queue is part of it; builds running at its end finish.
func (b *BuildManager) runSlice(ctx context.Context) {
	b.cycle.enter(phasePrebuilding)
	generateUntil, deadline := sliceDeadlines(time.Now(), prebuildSlice())
	up := cycleUpstream()
	defer up.Close()

	queue, err := b.genLevelQueue(ctx, up, generateUntil)
	if err != nil {
		log.Errorf("[PB] error building pre-build queue: %v", err)
		return
	}
	log.Debugf("[PB] pre-build queue with %d items", len(queue))
	_ = b.buildQueue(ctx, queue, up, deadline)
	b.countHeld(ctx)
}

// countHeld sets prebuild_held from each level's built rows.
func (b *BuildManager) countHeld(ctx context.Context) {
	for _, l := range levels {
		rows, err := l.entClient.DBPackage.Query().Where(dbpackage.StatusEQ(dbpackage.StatusBuilt)).All(ctx)
		if err != nil {
			log.Warningf("[PB] unable to count held builds of %s: %v", l, err)
			continue
		}
		counts := make(map[string]int, len(conf.March))
		for _, march := range conf.March {
			counts[march] = 0
		}
		for _, row := range rows {
			counts[row.March]++
		}
		for march, n := range counts {
			b.metrics.prebuildHeld.WithLabelValues(l.name, march).Set(float64(n))
		}
	}
}

func syncMarchs(ctx context.Context) error {
	files, err := os.ReadDir(conf.Basedir.Repo)
	if err != nil {
		return err
	}

	var eRepos []string
	for _, file := range files {
		if file.Name() != "." && file.Name() != logDir && file.Name() != makepkgconf.Dir && file.IsDir() {
			eRepos = append(eRepos, file.Name())
		}
	}

	flagConfigRaw, err := os.ReadFile(makepkgconf.FlagsFile)
	if err != nil {
		return err
	}
	var flagCfg map[string]any
	err = yaml.Unmarshal(flagConfigRaw, &flagCfg)
	if err != nil {
		return err
	}

	var startWorkers []string
	for _, march := range conf.March {
		err := makepkgconf.Write(conf.Basedir.Work, march, conf.Build.Makej, flagCfg)
		if err != nil {
			log.Fatalf("error generating makepkg for %s: %v", march, err)
		}

		for _, repo := range conf.Repos {
			fRepo := fmt.Sprintf("%s-%s", repo, march)
			repos = append(repos, fRepo)
			buildManager.repoAdd[fRepo] = make(chan repoAddRequest, repoChanBuffer)
			buildManager.repoPurge[fRepo] = make(chan []*ProtoPackage, repoChanBuffer)
			buildManager.repoFix[fRepo] = make(chan repoDBFix, repoChanBuffer)
			buildManager.repoWithdraw[fRepo] = make(chan withdrawRequest, repoChanBuffer)
			// workers are started once every channel exists: repoWorker selects
			// on all four maps, and writing them while one runs races it
			startWorkers = append(startWorkers, fRepo)

			if _, err := os.Stat(filepath.Join(conf.Basedir.Repo, fRepo, "os", conf.Arch)); os.IsNotExist(err) {
				log.Debugf("creating path %s", filepath.Join(conf.Basedir.Repo, fRepo, "os", conf.Arch))
				err = os.MkdirAll(filepath.Join(conf.Basedir.Repo, fRepo, "os", conf.Arch), 0o755)
				if err != nil {
					return err
				}
			}

			if i := slices.Index(eRepos, fRepo); i != -1 {
				eRepos = append(eRepos[:i], eRepos[i+1:]...)
			}
		}
	}

	for _, fRepo := range startWorkers {
		go buildManager.repoWorker(ctx, fRepo)
	}

	log.Infof("repos: %s", repos)

	for _, repo := range eRepos {
		log.Infof("removing old repo %s", repo)
		err = os.RemoveAll(filepath.Join(conf.Basedir.Repo, repo))
		if err != nil {
			return err
		}
	}
	return nil
}
