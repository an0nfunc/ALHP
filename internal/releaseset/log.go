package releaseset

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

const (
	// logHeader starts a commit in Changes' log format, logSep separates
	// its fields. Neither can start or occur in a diff line of a state file.
	logHeader = "\x1e"
	logSep    = "\x1f"
)

var reStableDir = regexp.MustCompile(`^(core|extra|multilib)-(x86_64|any)$`)

// Changes reads the added and modified state files of the stable repos
// since the given time from the clone in dir, oldest first. One git log reads
// the whole window, because it holds thousands of changes.
func Changes(ctx context.Context, dir, ref string, since time.Time) ([]Change, error) {
	// the prefixes are spelled out because parseStableLog reads b/, which
	// diff.noprefix and diff.mnemonicPrefix would change
	out, err := upstream.GitCommand(ctx, "", "--git-dir="+dir, "log", "--reverse", "--no-renames",
		"--diff-filter=AM", "--no-color", "--no-ext-diff", "--unified=0", "-p",
		"--src-prefix=a/", "--dst-prefix=b/",
		"--format="+logHeader+"%at"+logSep+"%ae"+logSep+"%P",
		"--since="+since.Format(time.RFC3339), ref, "--").Output()
	if err != nil {
		return nil, fmt.Errorf("error reading the history in %s: %w", dir, err)
	}

	changes := parseStableLog(string(out), since)
	// git orders by commit date; the bursts need author dates in order
	slices.SortStableFunc(changes, func(a, b Change) int { return a.When.Compare(b.When) })
	return changes, nil
}

// parseStableLog reads Changes' log output. A state file's content is the
// one line its hunk adds.
func parseStableLog(out string, since time.Time) []Change {
	var changes []Change
	var commit Change
	skip := true
	file := ""
	inHunk := false
	for line := range strings.SplitSeq(out, "\n") {
		switch {
		case inHunk && strings.HasPrefix(line, "+"):
			inHunk = false
			state, err := upstream.ParseState(line[1:])
			if err != nil {
				log.Debugf("[RS] skipping %s by %s: %v", file, commit.Author, err)
				continue
			}
			changes = append(changes, Change{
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
			commit = Change{Author: fields[1], When: time.Unix(secs, 0)}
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
