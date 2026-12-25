package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
)

// The release watcher follows state.git while a build cycle runs.
//
// The cycle pulls its state checkout once at its start and then builds for up to
// days, so a release that lands meanwhile stays invisible to it until the next
// cycle. The watcher fetches into a clone of its own instead of the cycle's
// checkout, which has to stay the snapshot the queue was generated from.
//
// Sets are derived from the clone's history and the dependency index whenever
// either changes, and never stored: the history is the record, so a list that
// lives only in memory cannot drift from it across a restart or a missed fetch.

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

	// logHeader starts a commit in stableChanges' log format, logSep separates
	// its fields. Neither can start or occur in a diff line of a state file.
	logHeader = "\x1e"
	logSep    = "\x1f"
)

var (
	reStableDir = regexp.MustCompile(`^(core|extra|multilib)-(x86_64|any)$`)
	// badModes holds the invalid modes already warned about, since the mode is
	// read every interval and every cycle.
	badModes sync.Map
)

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

// stableChanges reads the added and modified state files of the stable repos
// since the given time from the clone in dir, oldest first. One git log reads
// the whole window, because it holds thousands of changes.
func stableChanges(ctx context.Context, dir, ref string, since time.Time) ([]stableChange, error) {
	// the prefixes are spelled out because parseStableLog reads b/, which
	// diff.noprefix and diff.mnemonicPrefix would change
	out, err := gitCommand(ctx, "", "--git-dir="+dir, "log", "--reverse", "--no-renames",
		"--diff-filter=AM", "--no-color", "--no-ext-diff", "--unified=0", "-p",
		"--src-prefix=a/", "--dst-prefix=b/",
		"--format="+logHeader+"%at"+logSep+"%ae"+logSep+"%P",
		"--since="+since.Format(time.RFC3339), ref, "--").Output()
	if err != nil {
		return nil, fmt.Errorf("error reading the history in %s: %w", dir, err)
	}

	changes := parseStableLog(string(out), since)
	// git orders by commit date; the bursts need author dates in order
	slices.SortStableFunc(changes, func(a, b stableChange) int { return a.When.Compare(b.When) })
	return changes, nil
}

// parseStableLog reads stableChanges' log output. A state file's content is the
// one line its hunk adds.
func parseStableLog(out string, since time.Time) []stableChange {
	var changes []stableChange
	var commit stableChange
	skip := true
	file := ""
	inHunk := false
	for line := range strings.SplitSeq(out, "\n") {
		switch {
		case inHunk && strings.HasPrefix(line, "+"):
			inHunk = false
			state, err := parseState(line[1:])
			if err != nil {
				log.Debugf("[RS] skipping %s by %s: %v", file, commit.Author, err)
				continue
			}
			changes = append(changes, stableChange{
				Pkgbase: state.Pkgbase, Author: commit.Author, When: commit.When, PkgVer: state.PkgVer,
			})
		case strings.HasPrefix(line, logHeader):
			file, inHunk = "", false
			fields := strings.Split(strings.TrimPrefix(line, logHeader), logSep)
			const headerFields = 3
			if len(fields) != headerFields {
				skip = true
				continue
			}
			secs, err := strconv.ParseInt(fields[0], 10, 64)
			commit = stableChange{Author: fields[1], When: time.Unix(secs, 0)}
			// a commit without parents is the root or a shallow boundary, whose
			// diff lists every state file as added
			skip = err != nil || fields[2] == "" || commit.When.Before(since)
		case strings.HasPrefix(line, "diff --git "):
			file, inHunk = "", false
		case strings.HasPrefix(line, "+++ b/") && !skip:
			name := strings.TrimPrefix(line, "+++ b/")
			if !reStableDir.MatchString(path.Dir(name)) {
				log.Debugf("[RS] skipping %s by %s: not a stable repo", name, commit.Author)
				continue
			}
			file = name
		case strings.HasPrefix(line, "@@"):
			inHunk = file != ""
		}
	}
	return changes
}

// releaseWatcher holds the release sets derived from its clone of state.git.
type releaseWatcher struct {
	dir string
	io  passIO

	// mu guards sets and result, which are replaced and never modified. It is
	// held for a read or a swap only, never across git, a database read or a
	// channel wait, and never together with passMu by anything that waits.
	mu     sync.Mutex
	sets   []releaseSet
	result *passResult

	// passMu serializes passes and publishes for their whole length.
	passMu sync.Mutex

	// what sets was derived from, touched only by the goroutine deriving
	head         string
	idx          *depIndex
	known        map[string]struct{}
	historyReads int
}

func newReleaseWatcher(dir string) *releaseWatcher {
	return &releaseWatcher{dir: dir, io: passIO{read: readMarchListings, withdraw: requestWithdrawals}}
}

// fetch creates the clone when it is missing and fetches the state repo's head
// into it, with history back to the lookback window.
func (w *releaseWatcher) fetch(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, stateRepoPullTimeout)
	defer cancel()

	if _, err := os.Stat(w.dir); os.IsNotExist(err) {
		if res, err := gitCommand(ctx, "", "init", "--bare", "--quiet", w.dir).CombinedOutput(); err != nil {
			return fmt.Errorf("error creating %s: %w: %s", w.dir, err, strings.TrimSpace(string(res)))
		}
	} else if err != nil {
		return err
	}

	// only the watcher runs git in its clone, one command at a time, and the
	// fetch runs its automatic maintenance in the foreground, so a lock found
	// here is left from a fetch the timeout killed and would fail every fetch
	// after it
	removeGitLocks(w.dir)

	since := time.Now().Add(-releaseSetsLookback() - watchMargin)
	res, err := gitCommand(ctx, "", "-c", "gc.autoDetach=false", "-c", "maintenance.autoDetach=false",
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
func (w *releaseWatcher) derive(ctx context.Context, idx *depIndex, now time.Time) error {
	if idx == nil {
		return errors.New("no dependency index yet")
	}
	out, err := gitCommand(ctx, "", "--git-dir="+w.dir, "rev-parse", "--verify", "--quiet", watchRef).Output()
	if err != nil {
		return fmt.Errorf("error reading the head in %s: %w", w.dir, err)
	}
	head := strings.TrimSpace(string(out))
	if head == w.head && idx == w.idx {
		return nil
	}

	w.historyReads++
	changes, err := stableChanges(ctx, w.dir, watchRef, now.Add(-releaseSetsLookback()))
	if err != nil {
		return err
	}
	sets := deriveSets(changes, releaseSetsBurstGap(), idx)

	known := make(map[string]struct{}, len(sets))
	for _, s := range sets {
		key := setKey(s)
		known[key] = struct{}{}
		if _, seen := w.known[key]; !seen {
			log.Infof("[RS] release by %s at %s: %s, %d members", s.Author,
				s.Released.Format(time.RFC3339), s.label(), len(s.Members))
		}
	}
	w.head, w.idx, w.known = head, idx, known

	w.mu.Lock()
	w.sets = sets
	w.mu.Unlock()
	return nil
}

// setKey identifies a set across derivations.
func setKey(s releaseSet) string {
	parts := make([]string, 0, len(s.Members)+2)
	parts = append(parts, s.Author, strconv.FormatInt(s.Released.Unix(), 10))
	for base, target := range s.Members {
		parts = append(parts, base+"="+target)
	}
	slices.Sort(parts[2:])
	return strings.Join(parts, " ")
}

// currentSets returns the set list. Callers must not modify it.
func (w *releaseWatcher) currentSets() []releaseSet {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sets
}

// passIO is what a pass reads and changes, so the pass itself can be tested
// against listings in memory.
type passIO struct {
	// read returns the listings of the readable marches only.
	read func(ctx context.Context) map[string]repodb.Listing
	// withdraw returns once the withdrawals were applied or given up on.
	withdraw func(ctx context.Context, w []withdrawal)
}

// passResult is what one pass found. Sets is the list it classified, and the
// indexes in EntirelyOld point into it.
type passResult struct {
	Sets []releaseSet
	// Withdrawn were requested and are no longer listed, Stuck are still listed.
	Withdrawn []withdrawal
	Stuck     []withdrawal
	// Wanted is what the rules demand in a pass that does not enforce them.
	Wanted      []withdrawal
	EntirelyOld map[string]map[int]struct{}
	// Mixed and Settled count per readable march the sets still mixed and the
	// sets with no old member when the pass ended.
	Mixed   map[string]int
	Settled map[string]int
}

// runPass applies the rules to what the repos list, withdraws what they demand,
// and applies them again to what is listed then, until no rule fires or a round
// of withdrawals changed nothing. A withdrawal that did not apply is never built
// on: the next round reads it as still listed.
func runPass(ctx context.Context, sets []releaseSet, marches []string, io passIO, enforce bool) passResult {
	res := passResult{Sets: sets}
	if ctx.Err() != nil {
		return res
	}
	listings := io.read(ctx)

	type key struct{ fullRepo, pkgbase string }
	requested := make(map[key]withdrawal)
	for ctx.Err() == nil {
		demanded := applyRules(sets, marches, listings)
		if len(demanded) == 0 {
			break
		}
		if !enforce {
			res.Wanted = demanded
			break
		}

		io.withdraw(ctx, demanded)
		if ctx.Err() != nil {
			break
		}
		listings = io.read(ctx)

		applied := 0
		for _, w := range demanded {
			requested[key{w.FullRepo, w.Pkgbase}] = w
			if listed, known := listedIn(listings, w); known {
				applied += len(w.Pkgs) - len(listed)
			}
		}
		if applied == 0 {
			break
		}
	}

	for _, w := range requested {
		listed, known := listedIn(listings, w)
		switch {
		case !known:
			log.Warningf("[RS] %s->%s withdrawal requested, outcome unknown: its march could not be read again", w.FullRepo, w.Pkgbase)
		case len(listed) > 0:
			res.Stuck = append(res.Stuck, w)
			log.Errorf("[RS] %s->%s still listed after withdrawing it: %s", w.FullRepo, w.Pkgbase, setsOf(w.Pkgbase, sets))
		default:
			res.Withdrawn = append(res.Withdrawn, w)
			log.Infof("[RS] %s->%s withdrawn: %s", w.FullRepo, w.Pkgbase, setsOf(w.Pkgbase, sets))
		}
	}
	sortWithdrawals(res.Withdrawn)
	sortWithdrawals(res.Stuck)

	res.EntirelyOld = entirelyOld(sets, marches, listings)
	res.Mixed, res.Settled = make(map[string]int), make(map[string]int)
	for _, march := range marches {
		if _, ok := listings[march]; ok {
			res.Mixed[march], res.Settled[march] = 0, 0
		}
	}
	for _, s := range sets {
		for march, members := range classes(s, marches, listings) {
			switch old, _, _ := countClasses(members); {
			case old == 0:
				res.Settled[march]++
			case old < len(members):
				res.Mixed[march]++
			}
		}
	}
	return res
}

// listedIn returns the packages of w that listings still carries, and false when
// the march of w could not be read.
func listedIn(listings map[string]repodb.Listing, w withdrawal) ([]repodb.Entry, bool) {
	_, march := repodb.SplitRepo(w.FullRepo)
	listing, ok := listings[march]
	if !ok {
		return nil, false
	}
	return stillListed(listing[w.Pkgbase], w), true
}

// setsOf names the sets pkgbase is a member of, for logs.
func setsOf(pkgbase string, sets []releaseSet) string {
	var labels []string
	for _, s := range sets {
		if _, ok := s.Members[pkgbase]; ok {
			labels = append(labels, "{"+s.label()+"}")
		}
	}
	return "released with " + strings.Join(labels, ", ")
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
func requestWithdrawals(ctx context.Context, ws []withdrawal) {
	byRepo := make(map[string][]withdrawal)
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
	res := runPass(ctx, w.currentSets(), slices.Clone(conf.March), w.io, mode == releaseModeEnforce)
	// a pass cut short by shutdown may have read nothing, keep the last full one
	if ctx.Err() != nil {
		return
	}

	w.mu.Lock()
	prev := w.result
	w.result = &res
	w.mu.Unlock()

	// once per withdrawal rather than once per pass: observe runs for days
	for _, wd := range newlyWanted(prev, res.Wanted) {
		log.Infof("[RS] %s->%s would be withdrawn: %s", wd.FullRepo, wd.Pkgbase, setsOf(wd.Pkgbase, res.Sets))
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

// newlyWanted returns the entries of cur that the previous pass did not want yet.
func newlyWanted(prev *passResult, cur []withdrawal) []withdrawal {
	if prev == nil {
		return cur
	}
	var out []withdrawal
	for _, w := range cur {
		if !slices.ContainsFunc(prev.Wanted, func(p withdrawal) bool {
			return p.FullRepo == w.FullRepo && p.Pkgbase == w.Pkgbase
		}) {
			out = append(out, w)
		}
	}
	return out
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

// supersededStaged returns the staged files of one waiting directory that belong
// to a build superseded by a release, and their pkgbases. A file whose pkgbase
// cannot be read is left for movePackagesLive to judge.
func supersededStaged(files []string, sets []releaseSet) (drop, pkgbases []string) {
	for _, file := range files {
		pkg := pkgfile.Package(file)
		base, err := pkg.Pkgbase()
		if err != nil {
			log.Debugf("[RS] leaving %s staged, pkgbase unreadable: %v", filepath.Base(file), err)
			continue
		}
		if !superseded(base, pkg.Version(), sets) {
			continue
		}
		drop = append(drop, file)
		if !slices.Contains(pkgbases, base) {
			pkgbases = append(pkgbases, base)
		}
	}
	return drop, pkgbases
}

// keepsSoname reports whether a stale soname of pkgbase is still served by ALHP
// in march: pkgbase is a member of a set the last pass found entirely old there,
// and one of providers belongs to another member of that set. Without this every
// soname rebuild would lose its consumers at the next cycle start, while ALHP
// still serves the old library to the same users.
//
// Sets and EntirelyOld come from one stored result, because the indexes belong to
// the list that pass classified and the current list may have been derived since.
func (w *releaseWatcher) keepsSoname(march, pkgbase string, providers []string, idx *depIndex) bool {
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
		if base, ok := idx.pkgbaseOf(name); ok {
			bases = append(bases, base)
		}
	}
	if !soNameKept(pkgbase, bases, res.Sets, res.EntirelyOld[march]) {
		return false
	}
	log.Debugf("[RS] %s->%s served old with its release %s, keeping it linked against %v",
		march, pkgbase, setsOf(pkgbase, res.Sets), providers)
	return true
}

// soNameKept reports whether pkgbase and one of providerBases are in the same
// entirely old set. old holds the indexes into sets of the sets that are.
func soNameKept(pkgbase string, providerBases []string, sets []releaseSet, old map[int]struct{}) bool {
	for i := range old {
		if i >= len(sets) {
			continue
		}
		members := sets[i].Members
		if _, ok := members[pkgbase]; !ok {
			continue
		}
		for _, base := range providerBases {
			if _, ok := members[base]; ok && base != pkgbase {
				return true
			}
		}
	}
	return false
}
