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

var reStableDir = regexp.MustCompile(`^(core|extra|multilib)-(x86_64|any)$`)

// releaseSetsMode falls back to observe for a value it does not know, so a typo
// never withdraws anything.
func releaseSetsMode() string {
	switch mode := conf.ReleaseSets.Mode; mode {
	case "":
		return releaseModeEnforce
	case releaseModeEnforce, releaseModeObserve, releaseModeOff:
		return mode
	default:
		log.Warningf("invalid release_sets.mode %q, falling back to %s", mode, releaseModeObserve)
		return releaseModeObserve
	}
}

func releaseSetsInterval() time.Duration {
	d := confDuration(conf.ReleaseSets.Interval, defaultReleaseInterval, "release_sets.interval")
	if d < minReleaseInterval {
		log.Warningf("release_sets.interval %s is below %s, falling back to %s",
			d, minReleaseInterval, defaultReleaseInterval)
		return defaultReleaseInterval
	}
	return d
}

func releaseSetsBurstGap() time.Duration {
	return confDuration(conf.ReleaseSets.BurstGap, defaultBurstGap, "release_sets.burst_gap")
}

func releaseSetsLookback() time.Duration {
	return confDuration(conf.ReleaseSets.Lookback, defaultReleaseLookback, "release_sets.lookback")
}

// stableChanges reads the added and modified state files of the stable repos
// since the given time from the clone in dir, oldest first. One git log reads
// the whole window, because it holds thousands of changes.
func stableChanges(ctx context.Context, dir string, since time.Time) ([]stableChange, error) {
	// the prefixes are spelled out because parseStableLog reads b/, which
	// diff.noprefix and diff.mnemonicPrefix would change
	out, err := gitCommand(ctx, "", "--git-dir="+dir, "log", "--reverse", "--no-renames",
		"--diff-filter=AM", "--no-color", "--no-ext-diff", "--unified=0", "-p",
		"--src-prefix=a/", "--dst-prefix=b/",
		"--format="+logHeader+"%at"+logSep+"%ae"+logSep+"%P",
		"--since="+since.Format(time.RFC3339), watchRef, "--").Output()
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

	// mu guards sets, which is replaced and never modified. It is held for a
	// read or a swap only, never across git, a database read or a channel wait.
	mu   sync.Mutex
	sets []releaseSet

	// what sets was derived from, touched only by the goroutine deriving
	head         string
	idx          *depIndex
	known        map[string]struct{}
	historyReads int
}

func newReleaseWatcher(dir string) *releaseWatcher {
	return &releaseWatcher{dir: dir}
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
	locks, _ := filepath.Glob(filepath.Join(w.dir, "*.lock"))
	locks = append(locks, filepath.Join(w.dir, watchRef+".lock"))
	for _, lock := range locks {
		_ = os.Remove(lock)
	}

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
	changes, err := stableChanges(ctx, w.dir, now.Add(-releaseSetsLookback()))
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
