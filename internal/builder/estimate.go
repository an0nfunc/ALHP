package builder

import (
	"math"
	"slices"
	"sync"
	"time"

	"github.com/c2h5oh/datasize"
	"somegit.dev/ALHP/ALHP.GO/ent"
)

// unseenBuildTime is assumed for a package without any record of a build.
const unseenBuildTime = 5 * time.Minute

// cycleBuild is a running build in the /cycle response. Level is left out for
// stable. Expected is in seconds, left out without any record of a build.
type cycleBuild struct {
	Pkgbase  string `json:"pkgbase"`
	Repo     string `json:"repo"`
	Level    string `json:"level,omitempty"`
	Started  int64  `json:"started"`
	Expected int64  `json:"expected,omitempty"`
}

// queuedBuild is what the estimate needs of a queued package. The row's values
// are copied, since build() reassigns DBPackage as it goes.
type queuedBuild struct {
	pkg *ProtoPackage
	// peak is only set if measured, as the scheduler treats builds without one
	// differently
	peak     datasize.ByteSize
	measured bool
	// recorded is how long the package took before, 0 if there is no record
	recorded time.Duration
	started  time.Time
}

// siblingKey is shared by the builds of one package for different marchs.
type siblingKey struct {
	level, repo, pkgbase string
}

func (q *queuedBuild) siblings() siblingKey {
	return siblingKey{q.pkg.level.String(), q.pkg.Repo.String(), q.pkg.Pkgbase}
}

// queueEstimate follows one buildQueue run and estimates when it ends.
type queueEstimate struct {
	mu       sync.Mutex
	deadline time.Time
	waiting  []*queuedBuild
	running  []*queuedBuild
	// took is how long a package's last successful build in this run took
	took map[siblingKey]time.Duration
}

func newQueueEstimate(queue []*ProtoPackage, deadline time.Time) *queueEstimate {
	e := &queueEstimate{deadline: deadline, took: make(map[siblingKey]time.Duration)}
	for _, pkg := range queue {
		q := &queuedBuild{pkg: pkg, recorded: recordedBuildTime(pkg)}
		if rss := pkg.DBPackage.MaxRss; rss != nil {
			q.peak, q.measured = datasize.ByteSize(*rss)*datasize.KB, true //nolint:gosec
		}
		e.waiting = append(e.waiting, q)
	}
	return e
}

// recordedBuildTime is how long pkg took to build before, 0 if there is no
// record. A pre-build falls back to the stable row and is killed at its limit.
func recordedBuildTime(pkg *ProtoPackage) time.Duration {
	took := rowBuildTime(pkg)
	if limit := prebuildMaxBuildTime(); !pkg.level.stable() && limit > 0 {
		return min(took, limit)
	}
	return took
}

func rowBuildTime(pkg *ProtoPackage) time.Duration {
	for _, row := range []*ent.DBPackage{pkg.DBPackage, pkg.stableRow} {
		switch {
		case row == nil:
		case row.BuildDuration != nil:
			return time.Duration(*row.BuildDuration) * time.Second
		case row.UTime != nil && row.STime != nil:
			return buildTimeFromCPU(*row.UTime + *row.STime)
		}
	}
	return 0
}

// buildTimeFromCPU estimates how long a build took from its CPU seconds, for
// rows without a recorded duration. Longer builds keep more cores busy, so
// it grows slower than the CPU time. The factors are fitted to rows with both.
func buildTimeFromCPU(seconds int64) time.Duration {
	return time.Duration(5.8 * math.Pow(float64(seconds), 0.62) * float64(time.Second)) //nolint:mnd
}

// start moves pkg from the queue to the running builds.
func (e *queueEstimate) start(pkg *ProtoPackage, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if q := remove(&e.waiting, pkg); q != nil {
		q.started = now
		e.running = append(e.running, q)
	}
}

// drop takes pkg out of the estimate. A successful build passes how long it
// took, any other end 0.
func (e *queueEstimate) drop(pkg *ProtoPackage, took time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	remove(&e.waiting, pkg)
	if q := remove(&e.running, pkg); q != nil && took > 0 {
		e.took[q.siblings()] = took
	}
}

// remove takes pkg out of builds and returns its entry, nil if it has none.
func remove(builds *[]*queuedBuild, pkg *ProtoPackage) *queuedBuild {
	i := slices.IndexFunc(*builds, func(q *queuedBuild) bool { return q.pkg == pkg })
	if i < 0 {
		return nil
	}
	q := (*builds)[i]
	*builds = slices.Delete(*builds, i, i+1)
	return q
}

// expected is how long q should take, 0 if there is nothing to go by. The same
// package built for another march in this run says more than an older record,
// which can be of another version.
func (e *queueEstimate) expected(q *queuedBuild) time.Duration {
	if took, ok := e.took[q.siblings()]; ok {
		return took
	}
	return q.recorded
}

// snapshot returns the running builds and when the queue should be done, zero
// for an empty one.
func (e *queueEstimate) snapshot(now time.Time) (end time.Time, builds []cycleBuild) {
	// only copied under the lock: buildQueue takes it to admit a build
	e.mu.Lock()
	waiting, running := e.simulated(e.waiting), e.simulated(e.running)
	e.mu.Unlock()

	for _, r := range running {
		builds = append(builds, cycleBuild{
			Pkgbase:  r.pkg.Pkgbase,
			Repo:     r.pkg.FullRepo,
			Level:    r.pkg.level.String(),
			Started:  r.started.Unix(),
			Expected: int64(r.expected.Seconds()),
		})
	}
	if len(waiting)+len(running) > 0 {
		end = simulateQueue(waiting, running, e.deadline, now)
	}
	return end, builds
}

// simulatedBuild is a queued or running build in simulateQueue, which sets until
// to when the build ends.
type simulatedBuild struct {
	queuedBuild

	expected time.Duration
	until    time.Time
}

func (e *queueEstimate) simulated(builds []*queuedBuild) []simulatedBuild {
	copies := make([]simulatedBuild, len(builds))
	for i, q := range builds {
		copies[i] = simulatedBuild{queuedBuild: *q, expected: e.expected(q)}
	}
	return copies
}

// takes is how long the simulation gives the build.
func (s *simulatedBuild) takes() time.Duration {
	if s.expected > 0 {
		return s.expected
	}
	return unseenBuildTime
}

// simulateQueue plays the rest of a queue through buildQueue's admission rules
// and returns when it ends.
func simulateQueue(waiting, running []simulatedBuild, deadline, now time.Time) time.Time {
	var load datasize.ByteSize
	for i := range running {
		// a build close to or past its expected end gets a tenth of its time so far
		// on top
		soFar := now.Sub(running[i].started)
		running[i].until = running[i].started.Add(max(running[i].takes(), soFar+soFar/10))
		load += running[i].peak
	}

	for {
		unknownBuilds := onlyUnknown(waiting)
		held := waiting[:0]
		for i := range waiting {
			q := &waiting[i]
			if admit(now, deadline) && canAdmit(load, len(running), unknownBuilds) &&
				mayStart(q, running, load, unknownBuilds) {
				q.until = now.Add(q.takes())
				running = append(running, *q)
				load += q.peak
			} else {
				held = append(held, *q)
			}
		}
		waiting = held
		if !unknownBuilds && onlyUnknown(waiting) {
			// buildQueue goes over the queue again at once when only these are left
			continue
		}

		if len(running) == 0 {
			return now
		}
		next := 0
		for i := range running {
			if running[i].until.Before(running[next].until) {
				next = i
			}
		}
		now = running[next].until
		load -= running[next].peak
		running = slices.Delete(running, next, next+1)
	}
}

func onlyUnknown(waiting []simulatedBuild) bool {
	return !slices.ContainsFunc(waiting, func(q simulatedBuild) bool { return q.measured })
}

// mayStart is buildQueue's check of a single package, buildingBlocks included.
func mayStart(q *simulatedBuild, running []simulatedBuild, load datasize.ByteSize, unknownBuilds bool) bool {
	if q.measured && !fitsMemory(load, len(running), q.peak) || !q.measured && !unknownBuilds {
		return false
	}
	return !slices.ContainsFunc(running, func(r simulatedBuild) bool {
		return r.pkg.Pkgbase == q.pkg.Pkgbase && (r.pkg.March == q.pkg.March || !r.measured || !q.measured)
	})
}
