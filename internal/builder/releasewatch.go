package builder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/releaseset"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

const (
	releaseModeEnforce = "enforce"
	releaseModeObserve = "observe"
	releaseModeOff     = "off"

	defaultReleaseInterval = 5 * time.Minute
	minReleaseInterval     = time.Minute
	defaultBurstGap        = 2 * time.Minute
	defaultReleaseLookback = 336 * time.Hour

	// watchDir is the watcher's clone under the work dir. It is bare, and the
	// fetched head lives in watchRef.
	watchDir = "state-watch"
	watchRef = "refs/watch/head"
	// watchMargin keeps the clone's shallow boundary outside the lookback window.
	// git lists the whole tree of a boundary commit as added, so those commits
	// are skipped, and the margin keeps that from dropping a change that counts.
	watchMargin = 24 * time.Hour
)

// badModes holds the invalid modes already warned about, since the mode is
// read every interval and every cycle.
var badModes sync.Map

// releaseSetsMode falls back to observe for a value it does not know, so a typo
// never withdraws anything.
func releaseSetsMode() string {
	switch mode := conf.ReleaseSets.Mode; mode {
	case "":
		return releaseModeEnforce
	case releaseModeEnforce, releaseModeObserve, releaseModeOff:
		return mode
	default:
		if _, warned := badModes.LoadOrStore(mode, struct{}{}); !warned {
			log.Warningf("invalid release_sets.mode %q, falling back to %s", mode, releaseModeObserve)
		}
		return releaseModeObserve
	}
}

func releaseSetsInterval() time.Duration {
	d := config.Duration(conf.ReleaseSets.Interval, defaultReleaseInterval, "release_sets.interval")
	if d < minReleaseInterval {
		log.Warningf("release_sets.interval %s is below %s, falling back to %s",
			d, minReleaseInterval, defaultReleaseInterval)
		return defaultReleaseInterval
	}
	return d
}

func releaseSetsBurstGap() time.Duration {
	return config.Duration(conf.ReleaseSets.BurstGap, defaultBurstGap, "release_sets.burst_gap")
}

func releaseSetsLookback() time.Duration {
	return config.Duration(conf.ReleaseSets.Lookback, defaultReleaseLookback, "release_sets.lookback")
}

// releaseWatcher holds the release sets derived from its clone of state.git.
type releaseWatcher struct {
	dir string
	io  releaseset.PassIO

	// mu guards sets and result, which are replaced and never modified. It is
	// held for a read or a swap only, never across git, a database read or a
	// channel wait, and never together with passMu by anything that waits.
	mu     sync.Mutex
	sets   []releaseset.Set
	result *releaseset.PassResult

	// passMu serializes passes and publishes for their whole length.
	passMu sync.Mutex

	// what sets was derived from, touched only by the goroutine deriving
	head         string
	idx          *releaseset.DepIndex
	known        map[string]struct{}
	historyReads int
}

func newReleaseWatcher(dir string) *releaseWatcher {
	return &releaseWatcher{dir: dir, io: releaseset.PassIO{Read: readMarchListings, Withdraw: requestWithdrawals}}
}

// fetch creates the clone when it is missing and fetches the state repo's head
// into it, with history back to the lookback window.
func (w *releaseWatcher) fetch(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, stateRepoPullTimeout)
	defer cancel()

	if _, err := os.Stat(w.dir); os.IsNotExist(err) {
		if res, err := upstream.GitCommand(ctx, "", "init", "--bare", "--quiet", w.dir).CombinedOutput(); err != nil {
			return fmt.Errorf("error creating %s: %w: %s", w.dir, err, strings.TrimSpace(string(res)))
		}
	} else if err != nil {
		return err
	}

	// only the watcher runs git in its clone, one command at a time, and the
	// fetch runs its automatic maintenance in the foreground, so a lock found
	// here is left from a fetch the timeout killed and would fail every fetch
	// after it
	upstream.RemoveGitLocks(w.dir)

	since := time.Now().Add(-releaseSetsLookback() - watchMargin)
	res, err := upstream.GitCommand(ctx, "", "-c", "gc.autoDetach=false", "-c", "maintenance.autoDetach=false",
		"--git-dir="+w.dir, "fetch", "--quiet", "--no-tags",
		"--shallow-since="+since.Format(time.RFC3339), conf.StateRepo, "+HEAD:"+watchRef).CombinedOutput()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("fetch of %s did not finish: %w", conf.StateRepo, ctxErr)
		}
		return fmt.Errorf("error fetching %s: %w: %s", conf.StateRepo, err, strings.TrimSpace(string(res)))
	}
	return nil
}

// derive replaces the set list when the clone's head or idx changed since the
// last derivation. On any error the previous list stays.
func (w *releaseWatcher) derive(ctx context.Context, idx *releaseset.DepIndex, now time.Time) error {
	if idx == nil {
		return errors.New("no dependency index yet")
	}
	out, err := upstream.GitCommand(ctx, "", "--git-dir="+w.dir, "rev-parse", "--verify", "--quiet", watchRef).Output()
	if err != nil {
		return fmt.Errorf("error reading the head in %s: %w", w.dir, err)
	}
	head := strings.TrimSpace(string(out))
	if head == w.head && idx == w.idx {
		return nil
	}

	w.historyReads++
	changes, err := releaseset.Changes(ctx, w.dir, watchRef, now.Add(-releaseSetsLookback()))
	if err != nil {
		return err
	}
	sets := releaseset.DeriveSets(changes, releaseSetsBurstGap(), idx)

	known := make(map[string]struct{}, len(sets))
	for _, s := range sets {
		key := releaseset.Key(s)
		known[key] = struct{}{}
		if _, seen := w.known[key]; !seen {
			log.Infof("[RS] release by %s at %s: %s, %d members", s.Author,
				s.Released.Format(time.RFC3339), s.Label(), len(s.Members))
		}
	}
	w.head, w.idx, w.known = head, idx, known

	w.mu.Lock()
	w.sets = sets
	w.mu.Unlock()
	return nil
}

// currentSets returns the set list. Callers must not modify it.
func (w *releaseWatcher) currentSets() []releaseset.Set {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sets
}

// readMarchListings reads every march of conf.March, leaving out the ones whose
// databases cannot be read.
func readMarchListings(ctx context.Context) map[string]repodb.Listing {
	listings := make(map[string]repodb.Listing, len(conf.March))
	for _, march := range conf.March {
		listing, err := readMarchListing(ctx, march)
		if err != nil {
			log.Warningf("[RS] leaving %s alone, its databases cannot be read: %v", march, err)
			continue
		}
		listings[march] = listing
	}
	return listings
}

// requestWithdrawals hands ws to the repo workers, one request per repo, and
// waits until they are through with them.
func requestWithdrawals(ctx context.Context, ws []releaseset.Withdrawal) {
	byRepo := make(map[string][]releaseset.Withdrawal)
	for _, w := range ws {
		byRepo[w.FullRepo] = append(byRepo[w.FullRepo], w)
	}
	var dones []<-chan struct{}
	for fullRepo, entries := range byRepo {
		ch, ok := buildManager.repoWithdraw[fullRepo]
		if !ok {
			log.Warningf("[RS] no repo worker for %s", fullRepo)
			continue
		}
		done := make(chan struct{})
		select {
		case ch <- withdrawRequest{entries: entries, done: done}:
			dones = append(dones, done)
		case <-ctx.Done():
			return
		}
	}
	waitAll(ctx, dones...)
}

// hold takes the pass mutex and a shared repo lock. A pass and a publish hold
// both from start to end, so the mirror push only ever ships the state a pass
// ends in.
func (w *releaseWatcher) hold() (release func()) {
	w.passMu.Lock()
	lock := lockRepoShared()
	return func() {
		unlockRepo(lock)
		w.passMu.Unlock()
	}
}

// passLocked runs a pass for a caller that holds what hold takes. Nothing it
// calls takes the pass mutex.
func (w *releaseWatcher) passLocked(ctx context.Context, mode string) {
	if mode == releaseModeOff {
		return
	}
	res := releaseset.RunPass(ctx, w.currentSets(), slices.Clone(conf.March), w.io, mode == releaseModeEnforce)
	// a pass cut short by shutdown may have read nothing, keep the last full one
	if ctx.Err() != nil {
		return
	}

	w.mu.Lock()
	prev := w.result
	w.result = &res
	w.mu.Unlock()

	// once per withdrawal rather than once per pass: observe runs for days
	for _, wd := range releaseset.NewlyWanted(prev, res.Wanted) {
		log.Infof("[RS] %s->%s would be withdrawn: %s", wd.FullRepo, wd.Pkgbase, releaseset.SetsOf(wd.Pkgbase, res.Sets))
	}

	if buildManager == nil || buildManager.metrics.releaseSets == nil {
		return
	}
	for march, mixed := range res.Mixed {
		buildManager.metrics.releaseSets.WithLabelValues(march, "old").Set(float64(len(res.EntirelyOld[march])))
		buildManager.metrics.releaseSets.WithLabelValues(march, "mixed").Set(float64(mixed))
		buildManager.metrics.releaseSets.WithLabelValues(march, "settled").Set(float64(res.Settled[march]))
	}
	for _, wd := range res.Withdrawn {
		buildManager.metrics.releaseWithdrawals.WithLabelValues(wd.FullRepo).Add(float64(len(wd.Pkgs)))
	}
	for _, wd := range res.Stuck {
		buildManager.metrics.releaseStuck.WithLabelValues(wd.FullRepo).Add(float64(len(wd.Pkgs)))
	}
}

func (w *releaseWatcher) pass(ctx context.Context, mode string) {
	release := w.hold()
	defer release()
	w.passLocked(ctx, mode)
}

// start derives the sets from the clone as it is and runs one pass, so the
// first housekeeping after a restart already has a result to ask.
func (w *releaseWatcher) start(ctx context.Context) {
	mode := releaseSetsMode()
	if mode == releaseModeOff {
		return
	}
	if _, err := os.Stat(w.dir); err != nil {
		return
	}
	if err := w.derive(ctx, buildManager.depIndex.Load(), time.Now()); err != nil {
		log.Warningf("[RS] unable to derive release sets: %v", err)
		return
	}
	w.pass(ctx, mode)
}

// run fetches, derives and runs a pass every interval until ctx ends. A failed
// fetch or derivation still runs the pass on the list in force, which catches
// what changed in the repos meanwhile.
func (w *releaseWatcher) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(releaseSetsInterval()):
		}

		mode := releaseSetsMode()
		if mode == releaseModeOff {
			continue
		}
		if err := w.fetch(ctx); err != nil {
			log.Warningf("[RS] unable to fetch the state repo: %v", err)
		}
		if err := w.derive(ctx, buildManager.depIndex.Load(), time.Now()); err != nil {
			log.Warningf("[RS] unable to derive release sets: %v", err)
		}
		w.pass(ctx, mode)
	}
}

// keepsSoname reports whether a stale soname of pkgbase is still served by ALHP
// in march: pkgbase is a member of a set the last pass found entirely old there,
// and one of providers belongs to another member of that set. Without this every
// soname rebuild would lose its consumers at the next cycle start, while ALHP
// still serves the old library to the same users.
//
// Sets and EntirelyOld come from one stored result, because the indexes belong to
// the list that pass classified and the current list may have been derived since.
func (w *releaseWatcher) keepsSoname(march, pkgbase string, providers []string, idx *releaseset.DepIndex) bool {
	if w == nil || idx == nil {
		return false
	}
	w.mu.Lock()
	res := w.result
	w.mu.Unlock()
	if res == nil {
		return false
	}

	bases := make([]string, 0, len(providers))
	for _, name := range providers {
		if base, ok := idx.PkgbaseOf(name); ok {
			bases = append(bases, base)
		}
	}
	if !releaseset.SonameKept(pkgbase, bases, res.Sets, res.EntirelyOld[march]) {
		return false
	}
	log.Debugf("[RS] %s->%s served old with its release %s, keeping it linked against %v",
		march, pkgbase, releaseset.SetsOf(pkgbase, res.Sets), providers)
	return true
}
