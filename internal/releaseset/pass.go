package releaseset

import (
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
)

// StillListed returns the packages of e that listing still carries at the
// version they were classified old at. A newer build of the same pkgname is not
// what was classified, so it stays.
func StillListed(listing []repodb.Entry, e Withdrawal) []repodb.Entry {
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

// Key identifies a set across derivations.
func Key(s Set) string {
	parts := make([]string, 0, len(s.Members)+2)
	parts = append(parts, s.Author, strconv.FormatInt(s.Released.Unix(), 10))
	for base, target := range s.Members {
		parts = append(parts, base+"="+target)
	}
	slices.Sort(parts[2:])
	return strings.Join(parts, " ")
}

// PassIO is what a pass reads and changes, so the pass itself can be tested
// against listings in memory.
type PassIO struct {
	// Read returns the listings of the readable marches only.
	Read func(ctx context.Context) map[string]repodb.Listing
	// Withdraw returns once the withdrawals were applied or given up on.
	Withdraw func(ctx context.Context, w []Withdrawal)
}

// PassResult is what one pass found. Sets is the list it classified, and the
// indexes in EntirelyOld point into it.
type PassResult struct {
	Sets []Set
	// Withdrawn were requested and are no longer listed, Stuck are still listed.
	Withdrawn []Withdrawal
	Stuck     []Withdrawal
	// Wanted is what the rules demand in a pass that does not enforce them.
	Wanted      []Withdrawal
	EntirelyOld map[string]map[int]struct{}
	// Mixed and Settled count per readable march the sets still mixed and the
	// sets with no old member when the pass ended.
	Mixed   map[string]int
	Settled map[string]int
}

// RunPass applies the rules to what the repos list, withdraws what they demand,
// and applies them again to what is listed then, until no rule fires or a round
// of withdrawals changed nothing. A withdrawal that did not apply is never built
// on: the next round reads it as still listed.
func RunPass(ctx context.Context, sets []Set, marches []string, io PassIO, enforce bool) PassResult {
	res := PassResult{Sets: sets}
	if ctx.Err() != nil {
		return res
	}
	listings := io.Read(ctx)

	type key struct{ fullRepo, pkgbase string }
	requested := make(map[key]Withdrawal)
	for ctx.Err() == nil {
		demanded := applyRules(sets, marches, listings)
		if len(demanded) == 0 {
			break
		}
		if !enforce {
			res.Wanted = demanded
			break
		}

		io.Withdraw(ctx, demanded)
		if ctx.Err() != nil {
			break
		}
		listings = io.Read(ctx)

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
			log.Errorf("[RS] %s->%s still listed after withdrawing it: %s", w.FullRepo, w.Pkgbase, SetsOf(w.Pkgbase, sets))
		default:
			res.Withdrawn = append(res.Withdrawn, w)
			log.Infof("[RS] %s->%s withdrawn: %s", w.FullRepo, w.Pkgbase, SetsOf(w.Pkgbase, sets))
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
func listedIn(listings map[string]repodb.Listing, w Withdrawal) ([]repodb.Entry, bool) {
	_, march := repodb.SplitRepo(w.FullRepo)
	listing, ok := listings[march]
	if !ok {
		return nil, false
	}
	return StillListed(listing[w.Pkgbase], w), true
}

// SetsOf names the sets pkgbase is a member of, for logs.
func SetsOf(pkgbase string, sets []Set) string {
	var labels []string
	for _, s := range sets {
		if _, ok := s.Members[pkgbase]; ok {
			labels = append(labels, "{"+s.Label()+"}")
		}
	}
	return "released with " + strings.Join(labels, ", ")
}

// NewlyWanted returns the entries of cur that the previous pass did not want yet.
func NewlyWanted(prev *PassResult, cur []Withdrawal) []Withdrawal {
	if prev == nil {
		return cur
	}
	var out []Withdrawal
	for _, w := range cur {
		if !slices.ContainsFunc(prev.Wanted, func(p Withdrawal) bool {
			return p.FullRepo == w.FullRepo && p.Pkgbase == w.Pkgbase
		}) {
			out = append(out, w)
		}
	}
	return out
}

// SupersededStaged returns the staged files of one waiting directory that belong
// to a build superseded by a release, and their pkgbases. A file whose pkgbase
// cannot be read is left for movePackagesLive to judge.
func SupersededStaged(files []string, sets []Set) (drop, pkgbases []string) {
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

// SonameKept reports whether pkgbase and one of providerBases are in the same
// entirely old set. old holds the indexes into sets of the sets that are.
func SonameKept(pkgbase string, providerBases []string, sets []Set, old map[int]struct{}) bool {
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
