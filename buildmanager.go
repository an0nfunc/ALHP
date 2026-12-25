package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Jguer/go-alpm/v2"
	"github.com/c2h5oh/datasize"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sethvargo/go-retry"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/ent/predicate"
	"somegit.dev/ALHP/ALHP.GO/internal/glob"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgver"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
)

const MaxUnknownBuilder = 2

// repoChanBuffer sizes the per-repo worker channels.
const repoChanBuffer = 1000

// maxIsolationFailures aborts a queue pass once the netns helper is persistently
// broken, so a host-wide fault stops the cycle instead of re-cloning every package
// from upstream forever.
const maxIsolationFailures = 5

// maxSourceRetries is how often one version is built again after makepkg could
// not fetch a source, before the failure is recorded like any other.
const maxSourceRetries = 3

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

// retryCounter counts failures per key. In memory only: a restart grants every
// key its retries again, which costs less than a database column for a rare
// event.
type retryCounter struct {
	mu    sync.Mutex
	tries map[string]int
}

// again counts one more failure of key and reports whether it may be retried.
// A key past limit starts over, so a version requeued later gets its retries.
func (c *retryCounter) again(key string, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tries == nil {
		c.tries = make(map[string]int)
	}
	c.tries[key]++
	if c.tries[key] > limit {
		delete(c.tries, key)
		return false
	}
	return true
}

func (c *retryCounter) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.tries, key)
}

// repoDBPath is the pacman db of a repo-march.
func repoDBPath(fullRepo string) string {
	return filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch, fullRepo) + ".db.tar.xz"
}

// staleDBLock reports whether the repo-add lock at path is left over: no
// process with the pid it records runs repo-add or repo-remove. procRoot is
// "/proc" outside tests. The command line is checked, not only the pid, since
// a pid recorded before a reboot can belong to anything now.
func staleDBLock(path, procRoot string) (bool, error) {
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(content)))
	if err != nil || pid <= 0 {
		return true, nil
	}
	cmdline, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	if os.IsNotExist(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	for arg := range strings.SplitSeq(string(cmdline), "\x00") {
		if base := filepath.Base(arg); base == "repo-add" || base == "repo-remove" {
			return false, nil
		}
	}
	return true, nil
}

// clearStaleDBLocks removes the stale lock of every <repo>-<march> database.
// A repo-add killed with SIGKILL, by the unit's TimeoutStopSec or any other
// hard stop, leaves its lock behind, and every later repo-add then fails on it.
func clearStaleDBLocks() {
	for _, march := range conf.March {
		for _, repo := range conf.Repos {
			lock := repoDBPath(repo+"-"+march) + ".lck"
			stale, err := staleDBLock(lock, "/proc")
			if err != nil {
				log.Errorf("unable to judge repo-add lock %s, leaving it: %v", lock, err)
				continue
			}
			if !stale {
				continue
			}
			if err := os.Remove(lock); err != nil && !os.IsNotExist(err) {
				log.Errorf("unable to remove stale repo-add lock %s: %v", lock, err)
				continue
			}
			log.Warningf("removed stale repo-add lock %s", lock)
		}
	}
}

// repoDBFix repairs a repo db that disagrees with the packages on disk.
// Routed through repoWorker so every repo-add/repo-remove for a repo stays
// serialized on one goroutine and cannot lose the db lock to a concurrent call.
type repoDBFix struct {
	// readd are package files present on disk that the db does not list.
	readd []string
	// remove are pkgnames the db lists with no package file behind them.
	remove []string
}

// repoAddRequest asks a repo worker to publish staged builds.
type repoAddRequest struct {
	pkgs []*ProtoPackage
	// done is closed once repo-add ran and the rows are written.
	done chan struct{}
}

// withdrawRequest asks a repo worker to withdraw old packages of release sets.
type withdrawRequest struct {
	entries []withdrawal
	// done is closed once the worker is through with the request, whatever the
	// outcome, so a pass can read the database afterwards.
	done chan struct{}
}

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
	versionBounds boundIndex
	// depIndex resolves the dependencies release sets are linked by. Not
	// guarded by alpmMutex, which syncWorker holds for the whole chroot
	// refresh, because the release watcher must never wait on it. A failed
	// rebuild keeps the previous index: a stale one still links what it knows,
	// where none would stop the watcher deriving sets at all.
	depIndex     atomic.Pointer[depIndex]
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
	sourceRetries     retryCounter
	cycle             *cycleTracker
	logs              buildLogs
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

// buildingBlocks reports whether pkg must wait for an in-flight build. Two builds
// of the same pkgbase on the same march are never concurrent: they share a build
// directory, the PKGBUILD increasePkgRel rewrites, and a log path, none of which
// are repo-keyed. Across different marchs they may run in parallel once both sides
// have a recorded memory peak, because the memory budget sums those peaks; without one
// there is nothing to sum and MaxUnknownBuilder is the only bound, so those stay
// serialized per pkgbase.
//
// Callers must hold buildingLock.
func buildingBlocks(building []*ProtoPackage, pkg *ProtoPackage) bool {
	// First pass touches no DBPackage. It also catches pkg itself when pkg is
	// already building, which is what makes the candidate's DBPackage read in the
	// second pass safe. Do not fold these two loops together: with a single loop the
	// DBPackage read happens on the first same-pkgbase entry, and slice order does
	// not guarantee that is the same-march one.
	for _, b := range building {
		if b.Pkgbase == pkg.Pkgbase && b.March == pkg.March {
			return true
		}
	}
	for _, b := range building {
		if b.Pkgbase == pkg.Pkgbase && (b.maxRSS == nil || pkg.DBPackage.MaxRss == nil) {
			return true
		}
	}

	return false
}

// admit reports whether a queue with this deadline may still start builds. A
// zero deadline never ends admission.
func admit(now, deadline time.Time) bool {
	return deadline.IsZero() || now.Before(deadline)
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

// buildQueue builds queue. Past a non-zero deadline it starts nothing more and
// returns once the builds it started have finished.
func (b *BuildManager) buildQueue(ctx context.Context, queue []*ProtoPackage, upstr *upstream, deadline time.Time) error {
	var (
		doneQ         []*ProtoPackage
		doneQLock     = new(sync.RWMutex)
		unknownBuilds bool
		queueNoMatch  bool
		isolationWait bool
	)

	b.isolationFailures.Store(0)

	estimate := newQueueEstimate(queue, deadline)
	b.cycle.follow(estimate)

	for len(doneQ) != len(queue) {
		if !admit(time.Now(), deadline) {
			b.buildingLock.RLock()
			inFlight := len(b.building)
			b.buildingLock.RUnlock()
			if inFlight == 0 {
				return nil
			}
			// polled: a build finishing between the check above and a bare park on
			// queueSignal drops its signal, and none would follow
			select {
			case <-b.queueSignal:
			case <-time.After(time.Second):
			}
			continue
		}
		if n := b.isolationFailures.Load(); n >= maxIsolationFailures {
			b.buildingLock.RLock()
			inFlight := len(b.building)
			b.buildingLock.RUnlock()
			if inFlight == 0 {
				log.Errorf("[Q] aborting queue: %d network isolation setup failures, "+
					"check that the alhp-netns helper and pasta are installed", n)

				return nil
			}
			// Returning with builds still running would be the only early exit this
			// function has ever had, and everything syncWorker does next assumes it
			// drained: it releases alpmHandle under a lock isMirrorLatest does not
			// take, moves packages live out of a directory a build may be mid-copy
			// into, and sweeps namespaces assuming none are starting.
			//
			// This waits rather than aborts, and the wait is not guaranteed to end: a
			// helper that wedges before it can observe EOF leaves build() parked in
			// Process.Wait forever, since WaitDelay bounds the pipe drain and not a
			// process that never exits. That is pre-existing, such a build already made
			// the loop condition permanently true, and build.timeout is the cover for
			// it.
			if !isolationWait {
				isolationWait = true
				log.Warningf("[Q] network isolation broken; admitting no further builds, "+
					"waiting for %d in-flight builds to finish", inFlight)
			}
			// signals sent during this sleep are dropped, so go over the queue again
			// rather than wait for the next poll
			queueNoMatch = false
			time.Sleep(time.Second)

			continue
		}
		isolationWait = false
		up := 0
		b.buildingLock.RLock()
		if !queueNoMatch && canAdmit(pkgList2MaxMem(b.building), len(b.building), unknownBuilds) {
			queueNoMatch = true
			b.buildingLock.RUnlock()
			for _, pkg := range queue {
				// check if package is already build
				doneQLock.RLock()
				if ContainsPkg(doneQ, pkg, true) {
					doneQLock.RUnlock()
					continue
				}
				doneQLock.RUnlock()

				b.buildingLock.RLock()
				if buildingBlocks(b.building, pkg) {
					log.Debugf("[Q] skipped already building package %s->%s", pkg.FullRepo, pkg.Pkgbase)
					b.buildingLock.RUnlock()
					continue
				}
				b.buildingLock.RUnlock()

				// only check for memory on known-memory-builds
				// otherwise build them one-at-a-time
				// TODO: add initial compile mode for new repos
				if !unknownBuilds {
					// check if package has unknown memory usage
					if pkg.DBPackage.MaxRss == nil {
						log.Debugf("[Q] skipped unknown package %s->%s", pkg.FullRepo, pkg.Pkgbase)
						up++
						continue
					}

					// check if package can be built with current memory limit
					peak := datasize.ByteSize(*pkg.DBPackage.MaxRss) * datasize.KB //nolint:gosec
					if peak > maxBuildMemory() {
						log.Warningf("[Q] %s->%s exceeds memory limit: %s->%s", pkg.FullRepo, pkg.Pkgbase,
							peak, maxBuildMemory())
						doneQLock.Lock()
						doneQ = append(doneQ, pkg)
						doneQLock.Unlock()
						estimate.drop(pkg, 0)
						b.metrics.queueSize.WithLabelValues(pkg.metricRepo(), "queued").Dec()
						continue
					}

					b.buildingLock.RLock()
					currentMemLoad := pkgList2MaxMem(b.building)
					fits := fitsMemory(currentMemLoad, len(b.building), peak)
					b.buildingLock.RUnlock()

					// check if package can be build right now
					if !fits {
						log.Debugf("[Q] skipped package with max_rss %s while load %s: %s->%s",
							peak, currentMemLoad, pkg.Pkgbase, pkg.March)
						continue
					}
				} else {
					b.buildingLock.RLock()
					if len(b.building) >= MaxUnknownBuilder {
						b.buildingLock.RUnlock()
						continue
					}
					b.buildingLock.RUnlock()
				}

				if !admit(time.Now(), deadline) {
					break
				}
				b.buildingLock.Lock()
				// buildWG.Add under the same lock waitForBuilds takes to set stopped,
				// so an Add can never land concurrently with its Wait. Without that
				// ordering the admission loop, which has no ctx check of its own and
				// keeps admitting after cancel(), races Wait's counter-reaches-zero
				// window and panics the process, which loses every in-flight build's
				// deferred cleanup and orphans their chroots.
				if b.stopped {
					b.buildingLock.Unlock()
					break
				}
				// snapshot under the same lock that publishes the package, so the
				// scheduler never reads DBPackage while build() reassigns it
				pkg.maxRSS = pkg.DBPackage.MaxRss
				b.building = append(b.building, pkg)
				estimate.start(pkg, time.Now())
				b.buildWG.Add(1)
				b.buildingLock.Unlock()
				queueNoMatch = false
				b.metrics.queueSize.WithLabelValues(pkg.metricRepo(), "queued").Dec()
				b.metrics.queueSize.WithLabelValues(pkg.metricRepo(), "building").Inc()

				go func(pkg *ProtoPackage) {
					defer b.buildWG.Done()
					dur, err := pkg.build(ctx, upstr)
					if err == nil {
						estimate.drop(pkg, dur)
					} else {
						estimate.drop(pkg, 0)
					}
					b.metrics.queueSize.WithLabelValues(pkg.metricRepo(), "building").Dec()
					switch {
					case err == nil:
						log.Infof("[Q] build successful: %s->%s (%s)", pkg.metricRepo(), pkg.Pkgbase, dur)
						b.metrics.queueSize.WithLabelValues(pkg.metricRepo(), "built").Inc()
					case ctx.Err() != nil:
						// A SIGTERM says nothing about the package, so it must not delete
						// the published build, for the same reason build()'s isolation-setup
						// path returns ErrorNotEligible. Load-bearing because waitForBuilds keeps
						// the process alive long enough for the purge below to be picked up
						// and to run to completion. Checked on ctx rather than the error,
						// which arrives wrapped from setupBuildDir.
						log.Infof("[Q] build of %s->%s interrupted by shutdown, leaving the published version in place",
							pkg.metricRepo(), pkg.Pkgbase)
					case !errors.Is(err, ErrorNotEligible):
						log.Warningf("[Q] error building package %s->%s in %s: %s", pkg.metricRepo(), pkg.Pkgbase, dur, err)
						// a failed pre-build says nothing about the published package
						if pkg.level.stable() {
							b.repoPurge[pkg.FullRepo] <- []*ProtoPackage{pkg}
						}
					}
					doneQLock.Lock()
					b.buildingLock.Lock()
					doneQ = append(doneQ, pkg)

					// pointer identity, not a key comparison: admission keys the build
					// slot on (Pkgbase, March) and this is the same object that was
					// appended, so matching on identity keeps the two from drifting
					for i := range b.building {
						if b.building[i] == pkg {
							b.building = append(b.building[:i], b.building[i+1:]...)
							break
						}
					}
					doneQLock.Unlock()
					b.buildingLock.Unlock()
					select {
					case b.queueSignal <- struct{}{}:
					default:
					}
				}(pkg)
			}
		} else {
			log.Debugf("[Q] memory/build limit reached, waiting for package to finish...")
			b.buildingLock.RUnlock()
			// polled: the signal of a build finishing before this parks is dropped, and
			// after the last running one none would follow
			select {
			case <-b.queueSignal:
			case <-time.After(time.Second):
			}
			queueNoMatch = false
		}

		// if only unknown packages are left, enable unknown buildmode
		doneQLock.RLock()
		b.buildingLock.RLock()
		if up == len(queue)-(len(doneQ)+len(b.building)) {
			// clear queueNoMatch on the transition so the next iteration
			// gets a fair pass in unknown-mode instead of parking on a
			// signal that may never come (e.g. b.building is empty)
			if !unknownBuilds {
				queueNoMatch = false
			}
			unknownBuilds = true
		}
		b.buildingLock.RUnlock()
		doneQLock.RUnlock()
	}
	return nil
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

	bounds, err := collectVersionBounds(alpmHandle)
	if err != nil {
		log.Warningf("error collecting version bounds: %v", err)
		bounds = nil
	}
	b.versionBounds = bounds

	deps, err := collectDepIndex(alpmHandle)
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
func (b *BuildManager) bounds() boundIndex {
	b.alpmMutex.RLock()
	defer b.alpmMutex.RUnlock()
	return b.versionBounds
}

func (b *BuildManager) repoWorker(ctx context.Context, repo string) {
	// exec.CommandContext answers a cancellation with SIGKILL, which repo-add
	// cannot trap to remove its lock. Detached from ctx, a command finishes or
	// gets systemd's SIGTERM (KillMode=control-group), on which repo-add removes
	// its lock and leaves the database unmodified, which the worker handles like
	// any other failure. Requests left in the channels are dropped: housekeeping
	// and the startup pass find purges, fixes and withdrawals again, and repoDBHK
	// lists the copies of a dropped add at the next cycle, so the next publish
	// marks their rows.
	opCtx := context.WithoutCancel(ctx)
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case req := <-b.repoAdd[repo]:
			b.repoWG.Add(1)
			repoLockFile := lockRepoShared()
			b.addStaged(opCtx, repo, req)
			unlockRepo(repoLockFile)
			b.repoWG.Done()
		case fix := <-b.repoFix[repo]:
			b.repoWG.Add(1)
			repoLockFile := lockRepoShared()
			dbFile := repoDBPath(repo)

			if len(fix.remove) > 0 {
				args := append([]string{"-s", "-v", dbFile}, fix.remove...)
				cmd := exec.CommandContext(opCtx, "repo-remove", args...)
				res, err := cmd.CombinedOutput()
				log.Debug(string(res))
				if err != nil {
					log.Warningf("[%s] error dropping stale db entries %v: %v: %s", repo, fix.remove, err, res)
				}
			}

			if len(fix.readd) > 0 {
				args := append([]string{"-s", "-v", "-p", "-n", dbFile}, fix.readd...)
				cmd := exec.CommandContext(opCtx, "repo-add", args...)
				res, err := cmd.CombinedOutput()
				log.Debug(string(res))
				if err != nil {
					log.Warningf("[%s] error re-adding %d package(s) to db: %v: %s", repo, len(fix.readd), err, res)
				}
			}

			if err := updateLastUpdated(); err != nil {
				log.Warningf("error updating lastupdate: %v", err)
			}
			unlockRepo(repoLockFile)
			b.repoWG.Done()
		case req := <-b.repoWithdraw[repo]:
			b.repoWG.Add(1)
			repoLockFile := lockRepoShared()
			withdrawListed(opCtx, repo, req.entries)
			unlockRepo(repoLockFile)
			b.repoWG.Done()
			close(req.done)
		case pkgL := <-b.repoPurge[repo]:
			for _, pkg := range pkgL {
				if _, err := os.Stat(repoDBPath(pkg.FullRepo)); err != nil {
					continue
				}
				b.repoWG.Add(1)
				repoLockFile := lockRepoShared()
				purgePackage(opCtx, pkg)
				unlockRepo(repoLockFile)
				b.repoWG.Done()
			}
		}
	}
}

// purgePackage removes pkg from its repo. repo-remove removes all names or
// none, so the files and the row are only let go of once the database no longer
// lists any of them; until then the package stays published and whoever sent
// the purge acts again. Only what belongs to the pkgbase is touched: a stale row
// can still list a pkgname another pkgbase has since taken over. A file whose
// pkgbase cannot be read goes too unless an entry the purge does not own lists
// it, since repoDBHK would re-add it and fail its batch on it every cycle.
func purgePackage(ctx context.Context, pkg *ProtoPackage) {
	listing, err := readRepoListing(ctx, pkg.FullRepo)
	if err != nil {
		log.Warningf("[%s] not purging, database unreadable: %v", pkg.FullRepo, err)
		return
	}
	owned := purgeEntries(pkg, listing)

	files := slices.Clone(pkg.PkgFiles)
	var unreadable []string
	if base := purgeBase(pkg); base != "" {
		// read before repo-remove: files left behind once the database lets go of
		// them would be re-added by repoDBHK
		repoDir := filepath.Join(conf.Basedir.Repo, pkg.FullRepo, "os", conf.Arch)
		dirEntries, err := os.ReadDir(repoDir)
		if err != nil {
			log.Warningf("[%s] not purging, %s unreadable: %v", pkg.FullRepo, repoDir, err)
			return
		}
		entries := make([]string, 0, len(dirEntries))
		for _, e := range dirEntries {
			if !e.IsDir() {
				entries = append(entries, e.Name())
			}
		}
		// the carried files are checked too: housekeeping fills them by pkgname
		candidates := slices.DeleteFunc(files, func(file string) bool {
			_, err := os.Stat(file)
			return os.IsNotExist(err)
		})
		for _, name := range filesOf(entries, purgeNames(pkg, owned)) {
			candidates = append(candidates, filepath.Join(repoDir, name))
		}
		slices.Sort(candidates)
		files, unreadable = ownFiles(slices.Compact(candidates), base)
	}

	names := make([]string, 0, len(owned))
	for _, p := range owned {
		names = append(names, p.Name)
	}
	if len(names) > 0 {
		args := append([]string{"-s", "-v", repoDBPath(pkg.FullRepo)}, names...)
		cmd := exec.CommandContext(ctx, "repo-remove", args...)
		res, err := cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			log.Warningf("[%s] repo-remove of %v failed, nothing purged: %v: %s", pkg.FullRepo, names, err, res)
			return
		}
	}

	foreign := foreignFiles(listing, owned)
	for _, file := range unreadable {
		if _, listed := foreign[filepath.Base(file)]; listed {
			log.Warningf("[%s] leaving %s, its pkgbase cannot be read and another pkgbase's entry lists it",
				pkg.FullRepo, file)
			continue
		}
		log.Warningf("[%s] deleting %s, its pkgbase cannot be read and no other entry lists it", pkg.FullRepo, file)
		files = append(files, file)
	}
	for _, file := range files {
		for _, path := range []string{file, file + ".sig"} {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				log.Warningf("[%s] unable to delete purged %s: %v", pkg.FullRepo, path, err)
			}
		}
	}

	if pkg.DBPackage != nil {
		if err := pkg.DBPackage.Update().ClearRepoVersion().ClearTagRev().Exec(ctx); err != nil {
			log.Error(err)
		}
	}
	if len(names) > 0 {
		if err := updateLastUpdated(); err != nil {
			log.Warningf("error updating lastupdate: %v", err)
		}
	}
}

// purgeBase returns the pkgbase a purge is about, the row's or else the
// request's own, and "" when the request only carries files.
func purgeBase(pkg *ProtoPackage) string {
	if pkg.DBPackage != nil {
		return pkg.DBPackage.Pkgbase
	}
	return pkg.Pkgbase
}

// purgeEntries returns the database entries the request owns: with a pkgbase
// every entry recorded under it, without one the entries of exactly the files
// it carries, so another version of the same pkgname is not touched.
func purgeEntries(pkg *ProtoPackage, listing []repodb.Entry) []repodb.Entry {
	base := purgeBase(pkg)
	var owned []repodb.Entry
	for _, p := range listing {
		if base != "" && p.Base == base ||
			base == "" && slices.ContainsFunc(pkg.PkgFiles, func(f string) bool { return filepath.Base(f) == p.Filename }) {
			owned = append(owned, p)
		}
	}
	return owned
}

// purgeNames returns the pkgnames whose files in the repo directory are
// candidates for deletion: those of the row, the srcinfo, the carried files and
// the owned entries, deduplicated and sorted.
func purgeNames(pkg *ProtoPackage, owned []repodb.Entry) []string {
	var names []string
	if pkg.DBPackage != nil {
		names = append(names, pkg.DBPackage.Packages...)
	}
	if pkg.Srcinfo != nil {
		for i := range pkg.Srcinfo.Packages {
			names = append(names, pkg.Srcinfo.Packages[i].Pkgname)
		}
	}
	for _, file := range pkg.PkgFiles {
		names = append(names, pkgfile.Package(file).Name())
	}
	for _, p := range owned {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// foreignFiles returns the file names listed by the entries of listing that the
// purge does not own.
func foreignFiles(listing, owned []repodb.Entry) map[string]struct{} {
	files := make(map[string]struct{})
	for _, p := range listing {
		if !slices.Contains(owned, p) {
			files[p.Filename] = struct{}{}
		}
	}
	return files
}

// ownFiles splits files by the pkgbase their own .PKGINFO records: those of
// pkgbase, and those that could not be read. A file of another pkgbase is in
// neither.
func ownFiles(files []string, pkgbase string) (own, unreadable []string) {
	for _, file := range files {
		base, err := pkgfile.Package(file).Pkgbase()
		switch {
		case err != nil:
			unreadable = append(unreadable, file)
		case base == pkgbase:
			own = append(own, file)
		}
	}
	return own, unreadable
}

// filesOf returns the package files in entries, file names of one repo
// directory, whose pkgname is one of names. Signatures are left out.
func filesOf(entries, names []string) []string {
	var files []string
	for _, entry := range entries {
		if strings.HasSuffix(entry, ".sig") {
			continue
		}
		if m := pkgfile.FileName.FindStringSubmatch(entry); len(m) > 1 && slices.Contains(names, m[1]) {
			files = append(files, entry)
		}
	}
	return files
}

// addStaged runs repo-add on the files of req and settles each by whether the
// database lists it afterwards, since repo-add skips some files with exit
// status 0 and adds nothing when one file fails. A superseded file is dropped;
// any other file not listed is taken back out of the repo and stays staged, so
// the next publish retries it.
func (b *BuildManager) addStaged(ctx context.Context, fullRepo string, req repoAddRequest) {
	var toAdd []string
	for _, pkg := range req.pkgs {
		toAdd = append(toAdd, pkg.PkgFiles...)
	}

	args := append([]string{"-s", "-v", "-p", "-n", repoDBPath(fullRepo)}, toAdd...)
	cmd := exec.CommandContext(ctx, "repo-add", args...)
	res, err := cmd.CombinedOutput()
	log.Debug(string(res))
	if err != nil {
		log.Errorf("[%s] repo-add of %d package(s) failed: %v: %s", fullRepo, len(toAdd), err, res)
	}

	listing, err := readRepoListing(ctx, fullRepo)
	if err != nil {
		log.Errorf("[%s] database unreadable after repo-add, leaving %d package(s) staged: %v", fullRepo, len(toAdd), err)
		b.metrics.publishFailed.WithLabelValues(fullRepo).Add(float64(len(toAdd)))
		close(req.done)
		return
	}

	allListed, anyListed := true, false
	for _, pkg := range req.pkgs {
		for _, file := range pkg.PkgFiles {
			switch settleAdded(listing, file) {
			case addListed:
				anyListed = true
				discardStaged(pkg)
			case addSuperseded:
				allListed = false
				log.Warningf("[%s] dropping %s, the database lists %s at the same or a newer version",
					fullRepo, filepath.Base(file), pkgfile.Package(file).Name())
				discardStaged(pkg)
				discardPackage(file)
			case addMissing:
				allListed = false
				log.Errorf("[%s] %s not added to the database, left staged for the next publish", fullRepo, filepath.Base(file))
				b.metrics.publishFailed.WithLabelValues(fullRepo).Inc()
				discardPackage(file)
			}
		}
	}

	rows := rowsListed(listing, req.pkgs)
	for _, pkg := range req.pkgs {
		if pkg.DBPackage == nil {
			continue
		}
		if _, ok := rows[pkg.DBPackage.ID]; !ok {
			continue
		}

		pkgUpd := pkg.DBPackage.Update().
			SetStatus(dbpackage.StatusLatest).
			ClearSkipReason().
			SetRepoVersion(pkg.Version).
			SetTagRev(pkg.State.TagRev)

		// makepkg names the debug package after the pkgbase, not a pkgname
		if _, err := os.Stat(filepath.Join(conf.Basedir.Debug, pkg.March,
			pkg.DBPackage.Pkgbase+"-debug-"+pkg.Version+"-"+conf.Arch+".pkg.tar.zst")); err == nil {
			pkgUpd = pkgUpd.SetDebugSymbols(dbpackage.DebugSymbolsAvailable)
		} else {
			pkgUpd = pkgUpd.SetDebugSymbols(dbpackage.DebugSymbolsNotAvailable)
		}
		if pkg.DBPackage, err = pkgUpd.Save(ctx); err != nil {
			log.Error(err)
		}
	}
	close(req.done)

	// paccache keeps the newest file of each pkgname, and while a file of this
	// batch is not listed that need not be the listed one
	if allListed {
		cmd = exec.CommandContext(ctx, "paccache", "-rc", filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch), "-k", "1") //nolint:gosec
		res, err = cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			log.Warningf("error running paccache: %v", err)
		}
	}
	if anyListed {
		if err := updateLastUpdated(); err != nil {
			log.Warningf("error updating lastupdate: %v", err)
		}
	}
}

// discardStaged removes the staged file a published package was copied from.
func discardStaged(pkg *ProtoPackage) {
	if pkg.stagedFile != "" {
		discardPackage(pkg.stagedFile)
	}
}

type addOutcome int

const (
	// addListed: the database lists this file
	addListed addOutcome = iota
	// addSuperseded: not listed, and its pkgname is listed at the same or a
	// newer version. repo-add skips such a file with exit status 0, -p below a newer
	// version and -n at the same one, so it can never be added.
	addSuperseded
	// addMissing: not listed for any other reason
	addMissing
)

// settleAdded settles one published file against the listing read after
// repo-add.
func settleAdded(listing []repodb.Entry, repoFile string) addOutcome {
	name, version := pkgfile.Package(repoFile).Name(), pkgfile.Package(repoFile).Version()
	outcome := addMissing
	for _, p := range listing {
		if p.Filename == filepath.Base(repoFile) {
			return addListed
		}
		if p.Name == name && alpm.VerCmp(p.Version, version) >= 0 {
			outcome = addSuperseded
		}
	}
	return outcome
}

// rowsListed returns the rows, by DBPackage.ID, whose files of this batch are
// all listed. A split package can leave one file out of the database, and its
// row must then not claim the version.
func rowsListed(listing []repodb.Entry, pkgs []*ProtoPackage) map[int]struct{} {
	complete := make(map[int]bool)
	for _, pkg := range pkgs {
		if pkg.DBPackage == nil {
			continue
		}
		id := pkg.DBPackage.ID
		if _, seen := complete[id]; !seen {
			complete[id] = true
		}
		for _, file := range pkg.PkgFiles {
			if settleAdded(listing, file) != addListed {
				complete[id] = false
			}
		}
	}

	rows := make(map[int]struct{})
	for id, ok := range complete {
		if ok {
			rows[id] = struct{}{}
		}
	}
	return rows
}

// stillListed returns the packages of e that listing still carries at the
// version they were classified old at. A newer build of the same pkgname is not
// what was classified, so it stays.
func stillListed(listing []repodb.Entry, e withdrawal) []repodb.Entry {
	var out []repodb.Entry
	for _, p := range listing {
		if p.Base != e.Pkgbase || p.FullRepo != e.FullRepo {
			continue
		}
		if slices.ContainsFunc(e.Pkgs, func(o repodb.Entry) bool { return o.Name == p.Name && o.Version == p.Version }) {
			out = append(out, p)
		}
	}
	return out
}

// withdrawnFiles names the package files and signatures of pkgs in repoDir by the
// %FILENAME% the database lists, which a name rebuilt from the version would
// miss for an epoch or an any-arch split package.
func withdrawnFiles(repoDir string, pkgs []repodb.Entry) []string {
	files := make([]string, 0, 2*len(pkgs))
	for _, p := range pkgs {
		file := filepath.Join(repoDir, filepath.Base(p.Filename))
		files = append(files, file, file+".sig")
	}
	return files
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

// withdrawListed removes from fullRepo the packages of entries that its database
// still lists at the classified version, and steps the rows of every pkgbase
// that is then no longer listed aside. It reads the database itself because a
// publish or another withdrawal may have changed it since the pass read it.
func withdrawListed(ctx context.Context, fullRepo string, entries []withdrawal) {
	listing, err := readRepoListing(ctx, fullRepo)
	if err != nil {
		log.Warningf("[RS/%s] not withdrawing, database unreadable: %v", fullRepo, err)
		return
	}

	var remove []repodb.Entry
	for _, e := range entries {
		remove = append(remove, stillListed(listing, e)...)
	}
	if len(remove) > 0 {
		names := make([]string, 0, len(remove))
		for _, p := range remove {
			if !slices.Contains(names, p.Name) {
				names = append(names, p.Name)
			}
		}
		args := append([]string{"-s", "-v", repoDBPath(fullRepo)}, names...)
		cmd := exec.CommandContext(ctx, "repo-remove", args...)
		res, err := cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			log.Warningf("[RS/%s] repo-remove of %v failed, nothing withdrawn: %v: %s", fullRepo, names, err, res)
			return
		}

		repoDir := filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch)
		for _, file := range withdrawnFiles(repoDir, remove) {
			if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
				log.Warningf("[RS/%s] unable to delete withdrawn %s: %v", fullRepo, file, err)
			}
		}
		if err := updateLastUpdated(); err != nil {
			log.Warningf("error updating lastupdate: %v", err)
		}

		if listing, err = readRepoListing(ctx, fullRepo); err != nil {
			log.Warningf("[RS/%s] database unreadable after withdrawing, rows left as they are: %v", fullRepo, err)
			return
		}
	}

	repo, march := repodb.SplitRepo(fullRepo)
	for _, e := range entries {
		if slices.ContainsFunc(listing, func(p repodb.Entry) bool { return p.Base == e.Pkgbase }) {
			continue
		}
		stepAside(ctx, repo, march, e.Pkgbase)
	}
}

// stepAside records on the rows of pkgbase that nothing of it is published any
// more. Only a latest row is requeued: a failed build stays failed, so it is not
// retried for the same version. A failed update leaves a latest row untouched,
// which housekeeping requeues once it finds its files missing.
func stepAside(ctx context.Context, repo dbpackage.Repository, march, pkgbase string) {
	rows := []predicate.DBPackage{dbpackage.Pkgbase(pkgbase), dbpackage.RepositoryEQ(repo), dbpackage.March(march)}
	err := db.DBPackage.Update().Where(append(slices.Clone(rows), dbpackage.StatusEQ(dbpackage.StatusLatest))...).
		SetStatus(dbpackage.StatusQueued).
		SetSkipReason(SkipReasonSteppedAside).
		ClearSonames().
		SetSonamesFiles(false).
		ClearRepoVersion().
		ClearTagRev().
		Exec(ctx)
	if err == nil {
		err = db.DBPackage.Update().Where(rows...).ClearRepoVersion().ClearTagRev().Exec(ctx)
	}
	if err != nil {
		log.Errorf("[RS] %s-%s->%s error updating rows after withdrawing: %v", repo, march, pkgbase, err)
	}
}

// resetStateRepo restores the tracked files of the state repo checkout and
// removes the locks and new files an interrupted update left. Pull refuses to
// overwrite such a file, so one left there would block every update after it.
func resetStateRepo(ctx context.Context, dir string) error {
	removeGitLocks(filepath.Join(dir, ".git"))

	res, err := gitCommand(ctx, dir, "reset", "--hard").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(res)))
	}
	log.Debug(string(res))

	if res, err := gitCommand(ctx, dir, "clean", "-fdxq").CombinedOutput(); err != nil {
		log.Warningf("error cleaning state repo: %v: %s", err, strings.TrimSpace(string(res)))
	}
	return nil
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
			cmd := gitCommand(ctx, "", "clone", "--depth=1", conf.StateRepo, gitPath)
			res, err := cmd.CombinedOutput()
			log.Debug(string(res))
			if err != nil {
				log.Fatalf("error cloning state repo: %v", err)
			}
		} else if err == nil {
			if err := resetStateRepo(ctx, gitPath); err != nil {
				log.Fatalf("error reseting state repo: %v", err)
			}

			pullCtx, cancel := context.WithTimeout(ctx, stateRepoPullTimeout)
			cmd := gitCommand(pullCtx, gitPath, "pull")
			res, err := cmd.CombinedOutput()
			cancel()
			log.Debug(string(res))
			if err != nil {
				log.Warningf("failed to update state repo: %v", err)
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
			sweepNetns(ctx)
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

// publish moves the staged builds of every repo live and then applies the
// release rules to what the repos list, so a member that was not ready is
// withdrawn before the mirror push can ship it next to the rest of its set. The
// mode is read once, so a reload in between cannot run a pass without the lock.
func (b *BuildManager) publish(ctx context.Context) {
	mode := releaseSetsMode()
	if mode != releaseModeOff {
		release := b.releases.hold()
		defer release()
	}

	if mode != releaseModeOff {
		sets := b.releases.currentSets()
		for _, repo := range repos {
			dropSuperseded(ctx, repo, sets, mode == releaseModeEnforce)
		}
	}

	applied := make([]<-chan struct{}, 0, len(repos))
	for _, repo := range repos {
		done, err := movePackagesLive(ctx, repo)
		if err != nil {
			log.Errorf("[%s] error moving packages live: %v", repo, err)
		}
		applied = append(applied, done)
	}
	if !waitAll(ctx, applied...) {
		return
	}

	if mode != releaseModeOff {
		b.releases.passLocked(ctx, mode)
	}
}

// dropSuperseded deletes the staged builds of fullRepo that were built for a
// release Arch has since replaced, and requeues their rows. Without enforce it
// only logs them.
func dropSuperseded(ctx context.Context, fullRepo string, sets []releaseSet, enforce bool) {
	files, err := filepath.Glob(filepath.Join(conf.Basedir.Work, waitingDir, fullRepo, "*.pkg.tar.zst"))
	if err != nil {
		log.Warningf("[RS/%s] unable to read %s: %v", fullRepo, waitingDir, err)
		return
	}
	drop, pkgbases := supersededStaged(files, sets)
	if !enforce {
		for _, base := range pkgbases {
			log.Infof("[RS] %s->%s staged build would be dropped, Arch released past it: %s", fullRepo, base, setsOf(base, sets))
		}
		return
	}
	for _, file := range drop {
		discardPackage(file)
	}

	repo, march := repodb.SplitRepo(fullRepo)
	for _, base := range pkgbases {
		log.Infof("[RS] %s->%s dropping staged build, Arch released past it: %s", fullRepo, base, setsOf(base, sets))
		err := db.DBPackage.Update().Where(
			dbpackage.Pkgbase(base), dbpackage.RepositoryEQ(repo), dbpackage.March(march),
			dbpackage.StatusEQ(dbpackage.StatusBuilt),
		).SetStatus(dbpackage.StatusQueued).ClearTagRev().Exec(ctx)
		if err != nil {
			log.Errorf("[RS] %s->%s error requeueing a dropped build: %v", fullRepo, base, err)
		}
	}
}

// runQueue builds one cycle's queue against a fresh upstream, so nothing fetched
// from gitlab outlives the cycle it was fetched for.
func (b *BuildManager) runQueue(ctx context.Context) error {
	b.cycle.enter(phaseGeneratingQueue)
	up := cycleUpstream()
	defer up.close()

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

func cycleUpstream() *upstream {
	up, err := newUpstream(filepath.Join(conf.Basedir.Work, sourceCacheDir), conf.MaxCloneRetries)
	if err != nil {
		// fatal like the work dir in syncWorker: main discards syncWorker's error, so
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
	defer up.close()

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

// stateFilesIn lists the state files under dir, without directories and the
// repo's own files, so queue progress counts only what genQueue works through.
func stateFilesIn(dir string) ([]string, error) {
	paths, err := glob.Glob(filepath.Join(dir, "**/*"))
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(paths, func(path string) bool {
		stat, err := os.Stat(path)
		return err != nil || stat.IsDir() || strings.Contains(path, ".git") || strings.Contains(path, "README.md")
	}), nil
}

func (b *BuildManager) genQueue(ctx context.Context, up *upstream) ([]*ProtoPackage, error) {
	stateFiles, err := stateFilesIn(filepath.Join(conf.Basedir.Work, stateDir))
	if err != nil {
		return nil, fmt.Errorf("error scanning for state-files: %w", err)
	}

	// a member below its target would be dropped at the publish or withdrawn
	// right after it, and without this rebuilt every cycle while the checkout lags
	var sets []releaseSet
	if releaseSetsMode() == releaseModeEnforce {
		sets = b.releases.currentSets()
	}

	var pkgbuilds []*ProtoPackage
	// state files whose pkgbase no longer resolves upstream. Reported once per repo
	// at the end rather than per package per cycle: the condition is real and worth
	// tracking, but it is permanent until state.git drops the file
	unresolved := make(map[string]int)
	for i, stateFile := range stateFiles {
		b.cycle.progress(i+1, len(stateFiles))

		repo, subRepo, arch, err := stateFileMeta(stateFile)
		if err != nil {
			log.Warningf("[QG] error generating statefile metadata %s: %v", stateFile, err)
			continue
		}

		if !Contains(conf.Repos, repo) || (subRepo != nil && Contains(conf.Blacklist.Repo, *subRepo)) {
			continue
		}

		rawState, err := os.ReadFile(stateFile)
		if err != nil {
			log.Warningf("[QG] cannot read statefile %s: %v", stateFile, err)
			continue
		}

		state, err := parseState(string(rawState))
		if err != nil {
			log.Warningf("[QG] cannot parse statefile %s: %v", stateFile, err)
			continue
		}
		if belowTarget(state.Pkgbase, state.PkgVer, sets) {
			log.Debugf("[QG] %s at %s is below a release target, skipping", state.Pkgbase, state.PkgVer)
			continue
		}

		for _, march := range conf.March {
			if pkg := b.queueEntry(ctx, up, nil, repo, arch, state, march, unresolved); pkg != nil {
				pkgbuilds = append(pkgbuilds, pkg)
			}
		}
	}

	for fullRepo, n := range unresolved {
		b.metrics.staleStateFiles.WithLabelValues(fullRepo).Set(float64(n))
		if n > 0 {
			log.Infof("[QG] %s: %d pkgbases in state.git not resolvable upstream", fullRepo, n)
		}
	}

	return pkgbuilds, nil
}

// queueEntry runs the queue checks for one state file and march at level l, nil
// for stable, and returns the package to queue or nil. The any-arch purge and
// the drift build are stable's alone.
func (b *BuildManager) queueEntry(ctx context.Context, up *upstream, l *level, repo, arch string, state *StateInfo,
	march string, unresolved map[string]int,
) *ProtoPackage {
	pkg := &ProtoPackage{
		Pkgbase:  state.Pkgbase,
		Repo:     dbpackage.Repository(repo),
		March:    march,
		FullRepo: repo + "-" + march,
		State:    state,
		Version:  state.PkgVer,
		Arch:     arch,
		level:    l,
	}

	// seed the key so a repo that has no stale state files still reports a
	// zero below. A gauge child persists once set, so leaving it absent
	// would pin the last non-zero reading forever once upstream prunes them
	if _, seen := unresolved[pkg.FullRepo]; !seen {
		unresolved[pkg.FullRepo] = 0
	}

	if !l.stable() {
		if reason, skip := b.prebuildFilter(ctx, pkg); skip {
			log.Debugf("[PB] %s->%s not pre-built: %s", pkg.metricRepo(), pkg.Pkgbase, reason)
			return nil
		}
	}

	err := pkg.toDBPackage(ctx, false)
	if err != nil {
		log.Warningf("[QG] error getting/creating dbpackage %s: %v", state.Pkgbase, err)
		return nil
	}

	if !pkg.isAvailable(ctx, l.handle()) {
		// mirrors the condition isAvailable takes its pacsift branch on
		// (Srcinfo is nil until further down), so this counts stale state
		// files only. Rows with a known package list also fail here whenever
		// the mirror lags, and folding those in would ruin the trend
		if pkg.DBPackage == nil || len(pkg.DBPackage.Packages) == 0 {
			unresolved[pkg.FullRepo]++
		}
		log.Debugf("[QG] %s->%s not available on mirror, skipping build", pkg.FullRepo, pkg.Pkgbase)
		return nil
	}

	aBuild, err := pkg.IsBuilt()
	if err != nil {
		log.Warningf("[QG] %s->%s error determining built packages: %v", pkg.FullRepo, pkg.Pkgbase, err)
	}
	if aBuild {
		log.Infof("[QG] %s->%s already built, skipping build", pkg.FullRepo, pkg.Pkgbase)
		return nil
	}

	if pkg.DBPackage == nil {
		err = pkg.toDBPackage(ctx, true)
		if err != nil {
			log.Warningf("[QG] error getting/creating dbpackage %s: %v", state.Pkgbase, err)
			return nil
		}
	}

	// an x86_64 state file can outlive a move to any-arch; a pre-build of it
	// could never be published
	if !l.stable() && pkg.SyncPkg != nil && pkg.SyncPkg.Architecture() == archAny {
		return nil
	}

	// Cross-check against the live pacman DB: state.git lags
	// reality for pkgrel-only rebuilds and arch-any moves leave
	// stale x86_64 state files behind. SyncPkg was resolved by
	// isAvailable above; reuse it.
	if l.stable() && pkg.SyncPkg != nil {
		// Stale extra-any state file (upstream moved from any-arch to
		// a concrete arch and state.git left the old any file behind).
		// Skip this iteration without writing to the DB so the sibling
		// concrete-arch state file is authoritative.
		if pkg.SyncPkg.Architecture() != archAny && pkg.Arch == archAny {
			log.Debugf("[QG] %s->%s ignoring stale extra-any state file (upstream arch: %s)",
				pkg.FullRepo, pkg.Pkgbase, pkg.SyncPkg.Architecture())
			return nil
		}
		if pkg.SyncPkg.Architecture() == archAny && pkg.Arch == "x86_64" {
			// Already marked from a prior cycle: nothing to redo.
			// Accept SkipReasonAnyArch too: when both extra-any and
			// extra-x86_64 state files exist, isEligible's any-path
			// overwrites our SkipReason on alternate iterations, and
			// without this we'd re-push the no-op purge every cycle.
			if pkg.DBPackage.Status == dbpackage.StatusSkipped &&
				(pkg.DBPackage.SkipReason == SkipReasonAnyArchMoved ||
					pkg.DBPackage.SkipReason == SkipReasonAnyArch) {
				return nil
			}
			log.Infof("[QG] %s->%s upstream moved to any-arch, dropping", pkg.FullRepo, pkg.Pkgbase)
			pkg.DBPackage, err = pkg.DBPackage.Update().
				SetStatus(dbpackage.StatusSkipped).
				SetSkipReason(SkipReasonAnyArchMoved).
				SetTagRev(state.TagRev).
				SetVersion(state.PkgVer).
				Save(ctx)
			if err != nil {
				log.Warningf("[QG] error updating dbpackage %s: %v", state.Pkgbase, err)
				return nil
			}
			buildManager.repoPurge[pkg.FullRepo] <- []*ProtoPackage{pkg}
			return nil
		}
		if pkgver.DriftToMain(pkg.SyncPkg.Version(), state.PkgVer, pkg.DBPackage.RepoVersion) {
			log.Infof("[QG] %s->%s upstream version drift detected (state: %s < upstream: %s, repo: %q), building from %s",
				pkg.FullRepo, pkg.Pkgbase, state.PkgVer, pkg.SyncPkg.Version(), pkg.DBPackage.RepoVersion, upstreamDefaultGitBranch)
			pkg.UseLatest = true
		}
	}

	if !pkg.UseLatest && pkg.DBPackage.TagRev != nil && *pkg.DBPackage.TagRev == state.TagRev {
		return nil
	}

	// A GHC rebuild retags over a thousand packages, none of which is built here,
	// and their paced .SRCINFO fetches would hold up the queue. The sync package
	// speaks for its own version only, so a newer tag waits for the mirror.
	if pkg.isHaskell() {
		if alpm.VerCmp(pkg.SyncPkg.Version(), state.PkgVer) < 0 {
			return nil
		}
		pkg.Version = pkg.SyncPkg.Version()
	} else {
		srcRef := state.TagRev
		if pkg.UseLatest {
			srcRef = upstreamDefaultGitBranch
		}
		srcInfo, err := up.fetchSrcinfo(ctx, pkg.DBPackage.Pkgbase, srcRef)
		if err == nil {
			pkg.Srcinfo = srcInfo
			if pkg.UseLatest {
				pkg.Version = pkgver.Construct(srcInfo.Pkgver, srcInfo.Pkgrel, srcInfo.Epoch)
			}
		}
	}

	if !pkg.isEligible(ctx) {
		return nil
	}

	// after isEligible, which stops a package whose published version is ahead
	if l.stable() && len(levels) > 0 && !pkg.UseLatest && pkg.DBPackage.Status != dbpackage.StatusSkipped &&
		b.takeHeld(ctx, pkg) {
		return nil
	}

	pkg.DBPackage, err = pkg.DBPackage.Update().SetStatus(dbpackage.StatusQueued).Save(ctx)
	if err != nil {
		log.Warningf("[QG] error updating dbpackage %s: %v", state.Pkgbase, err)
	}
	b.metrics.queueSize.WithLabelValues(pkg.metricRepo(), "queued").Inc()
	return pkg
}

// prebuildFilter leaves out what is not worth pre-building, and keeps the
// stable row, which the pre-build's build number and memory budget start from.
func (b *BuildManager) prebuildFilter(ctx context.Context, pkg *ProtoPackage) (reason string, skip bool) {
	keys := []predicate.DBPackage{dbpackage.Pkgbase(pkg.Pkgbase), dbpackage.March(pkg.March), dbpackage.RepositoryEQ(pkg.Repo)}
	stableRow, err := db.DBPackage.Query().Where(keys...).Only(ctx)
	if err != nil && !ent.IsNotFound(err) {
		return fmt.Sprintf("error reading stable row: %v", err), true
	}

	c := prebuildCandidate{limit: prebuildMaxBuildTime()}
	if stableRow != nil {
		pkg.stableRow = stableRow
		c.stableStatus, c.stableDuration = stableRow.Status, stableRow.BuildDuration
	}
	for _, other := range levels {
		if other == pkg.level {
			continue
		}
		held, err := other.entClient.DBPackage.Query().Where(append(slices.Clone(keys),
			dbpackage.StatusEQ(dbpackage.StatusBuilt), dbpackage.TagRevEQ(pkg.State.TagRev))...).Exist(ctx)
		if err != nil {
			return fmt.Sprintf("error reading %s rows: %v", other, err), true
		}
		c.heldElsewhere = c.heldElsewhere || held
	}
	return c.skip()
}

// genLevelQueue is one pre-build queue over all levels, testing first. It reads
// the state files of each level's own repos and nothing else, and stops at
// until: what it did not reach waits for the next slice.
func (b *BuildManager) genLevelQueue(ctx context.Context, up *upstream, until time.Time) ([]*ProtoPackage, error) {
	var queue []*ProtoPackage
	// stale state files are reported for stable only
	unresolved := make(map[string]int)
	for _, l := range levels {
		if !l.available() {
			log.Infof("[PB] %s has no sync databases this cycle, not pre-building it", l)
			continue
		}
		for _, repo := range conf.Repos {
			stateFiles, err := stateFilesIn(filepath.Join(conf.Basedir.Work, stateDir, l.stateDir(repo)))
			if err != nil {
				return nil, fmt.Errorf("error scanning for %s state-files: %w", l, err)
			}
			for _, stateFile := range stateFiles {
				if !admit(time.Now(), until) {
					log.Infof("[PB] pre-build queue cut off at %d items, the rest waits for the next slice", len(queue))
					return queue, nil
				}
				rawState, err := os.ReadFile(stateFile)
				if err != nil {
					log.Warningf("[PB] cannot read statefile %s: %v", stateFile, err)
					continue
				}
				state, err := parseState(string(rawState))
				if err != nil {
					log.Warningf("[PB] cannot parse statefile %s: %v", stateFile, err)
					continue
				}
				for _, march := range conf.March {
					if pkg := b.queueEntry(ctx, up, l, repo, conf.Arch, state, march, unresolved); pkg != nil {
						queue = append(queue, pkg)
					}
				}
			}
		}
	}
	return queue, nil
}
