package builder

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/c2h5oh/datasize"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/diskspace"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

const MaxUnknownBuilder = 2

// maxIsolationFailures aborts a queue pass once the netns helper is persistently
// broken, so a host-wide fault stops the cycle instead of re-cloning every package
// from upstream forever.
const maxIsolationFailures = 5

// maxSourceRetries is how often one version is built again after makepkg could
// not fetch a source, before the failure is recorded like any other.
const maxSourceRetries = 3

// maxDiskRetries is how often one version is built again after the disk was full.
// Limited, since a large package can fill it on its own.
const maxDiskRetries = 3

// maxMemoryRetries is how often one version is built again after the kernel killed a
// build for lack of memory. Limited, since a single large package can use up the memory.
const maxMemoryRetries = 3

// diskFull is the free space below which a failing build is blamed on the disk.
// Above zero, since the last writes fail before a sample sees nothing left.
const diskFull = datasize.GB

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

// buildQueue builds queue. Past a non-zero deadline it starts nothing more and
// returns once the builds it started have finished.
func (b *BuildManager) buildQueue(ctx context.Context, queue []*ProtoPackage, upstr *upstream.Client, deadline time.Time) error {
	var (
		doneQ         []*ProtoPackage
		doneQLock     = new(sync.RWMutex)
		unknownBuilds bool
		queueNoMatch  bool
		isolationWait bool
		diskWait      bool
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
			free, heldBack := freeSpace(), false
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

				b.buildingLock.RLock()
				fits := fitsDisk(free, b.building, pkg.recordedDisk())
				b.buildingLock.RUnlock()
				if !fits {
					if !diskWait && !heldBack {
						log.Infof("[Q] %s free, not enough to start %s->%s next to the running builds",
							free.HumanReadable(), pkg.metricRepo(), pkg.Pkgbase)
					}
					heldBack = true
					continue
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
				pkg.maxRSS, pkg.maxDisk = pkg.DBPackage.MaxRss, pkg.recordedDisk()
				pkg.disk = new(diskspace.Meter)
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
			diskWait = heldBack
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

// pkgList2MaxMem sums the recorded peak memory of the given builds. Callers must hold
// buildingLock: it reads the maxRSS snapshot taken at admission, not DBPackage,
// which the build goroutines reassign as they run.
func pkgList2MaxMem(pkgList []*ProtoPackage) datasize.ByteSize {
	var sum uint64
	for _, pkg := range pkgList {
		if pkg.maxRSS != nil {
			sum += uint64(*pkg.maxRSS) //nolint:gosec
		}
	}

	// the build monitor records peaks in kB
	return datasize.ByteSize(sum) * datasize.KB
}

// maxBuildMemory is the recorded peak above which a package is skipped.
func maxBuildMemory() datasize.ByteSize {
	return max(conf.Build.MemoryLimit, conf.Build.SoloMemoryLimit)
}

// canAdmit reports whether any other build may start next to this many running
// ones, whose recorded peaks add up to load. Unknown builds have no recorded peak
// to sum, so their number is bounded, and memory holds them back only while a
// build over the limit runs alone.
func canAdmit(load datasize.ByteSize, building int, unknownBuilds bool) bool {
	if unknownBuilds {
		return building < MaxUnknownBuilder && load <= conf.Build.MemoryLimit
	}
	return load < conf.Build.MemoryLimit
}

// fitsMemory reports whether a build with this peak may start next to the running
// ones. With nothing running every peak fits, which is how one over the limit
// builds.
func fitsMemory(load datasize.ByteSize, building int, peak datasize.ByteSize) bool {
	return building == 0 || load+peak <= conf.Build.MemoryLimit
}

// freeSpace returns what is left for builds. An error reads as unlimited, so that it
// does not stop the queue.
func freeSpace() datasize.ByteSize {
	if conf.Build.MinFreeSpace == 0 {
		return math.MaxUint64
	}
	free, err := diskspace.Free(conf.Basedir.Work)
	if err != nil {
		log.Warningf("[Q] %v", err)
		return math.MaxUint64
	}
	return free
}

// fitsDisk reports whether a build that needs maxDisk kB may start next to the running
// ones and leave min_free_space free. free still includes what the running ones are going
// to write. A build nobody has measured counts as nothing. With nothing running every
// build fits, since waiting would not free anything.
//
// Callers must hold buildingLock.
func fitsDisk(free datasize.ByteSize, building []*ProtoPackage, maxDisk *int64) bool {
	if conf.Build.MinFreeSpace == 0 || len(building) == 0 {
		return true
	}
	need := conf.Build.MinFreeSpace + diskSize(maxDisk)
	for _, pkg := range building {
		if peak, used := diskSize(pkg.maxDisk), pkg.disk.Used(); peak > used {
			need += peak - used
		}
	}
	return free >= need
}

// recordedDisk returns the max_disk to plan a build with. A pre-build that was never
// measured falls back to the stable row.
func (p *ProtoPackage) recordedDisk() *int64 {
	if p.DBPackage.MaxDisk == nil && p.stableRow != nil {
		return p.stableRow.MaxDisk
	}
	return p.DBPackage.MaxDisk
}

// diskSize converts the kB of a max_disk column.
func diskSize(maxDisk *int64) datasize.ByteSize {
	if maxDisk == nil {
		return 0
	}
	return datasize.ByteSize(*maxDisk) * datasize.KB //nolint:gosec
}

// diskKB converts to the kB of a max_disk column.
func diskKB(size datasize.ByteSize) int64 {
	return int64(size / datasize.KB) //nolint:gosec
}
