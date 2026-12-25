package main

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Jguer/go-alpm/v2"
)

// Release sets: packages Arch released together that only work together.
//
// pacman takes each package from the first repo listing it, so a user gets
// Arch's packages with ALHP's builds substituted wherever ALHP has one. When
// Arch releases a coupled set (python with everything built for it, a kernel
// with its modules) and ALHP serves only part of it at the new version, the
// user gets Arch's new packages next to ALHP's old builds. The rules here decide
// which of ALHP's old builds are withdrawn so that every user sees each set
// either entirely old or not old at all.
//
// A set is a group of changes one packager pushed to the stable repos in one
// burst, linked through depends or optdepends. That catches every kind of ABI
// coupling the packager encoded as a dependency, where detecting couplings from
// build artifacts needs a detector per kind and misses unknown ones silently.
//
// What is classified is what the repo databases list, not the DBPackage rows,
// because the databases are what users get and the rows can disagree with them
// (a repo-add that did not apply, a purge still queued). Apart from building
// the dependency index from the sync DBs, nothing in this file does IO.

// stableChange is one change to a state file in a stable repo of state.git.
type stableChange struct {
	Pkgbase string
	Author  string
	When    time.Time
	PkgVer  string
}

// releaseSet maps each member's pkgbase to its target, the version the burst
// released it at.
type releaseSet struct {
	Members  map[string]string
	Author   string
	Released time.Time
}

// labelMembers is how many members label names before summarizing the rest.
const labelMembers = 3

func (s releaseSet) label() string {
	names := slices.Sorted(maps.Keys(s.Members))
	if len(names) <= labelMembers {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:labelMembers], ", ") + " (+" + strconv.Itoa(len(names)-labelMembers) + ")"
}

// depIndex resolves dependency names to pkgbases for one sync database snapshot.
type depIndex struct {
	bases     map[string]string
	providers map[string]map[string]struct{}
	deps      map[string]map[string]struct{}
}

func newDepIndex() *depIndex {
	return &depIndex{
		bases:     make(map[string]string),
		providers: make(map[string]map[string]struct{}),
		deps:      make(map[string]map[string]struct{}),
	}
}

// depName strips a version constraint ("python>=3.14", "libfoo.so=1-64") or an
// optdepends description ("qt6-svg: SVG support") off a dependency entry.
func depName(raw string) string {
	if i := strings.IndexAny(raw, "<>=:"); i >= 0 {
		raw = raw[:i]
	}
	return strings.TrimSpace(raw)
}

func addTo(m map[string]map[string]struct{}, key, value string) {
	if m[key] == nil {
		m[key] = make(map[string]struct{})
	}
	m[key][value] = struct{}{}
}

func (d *depIndex) add(pkgbase, pkgname string, provides, depends []string) {
	d.bases[pkgname] = pkgbase
	for _, p := range provides {
		addTo(d.providers, depName(p), pkgbase)
	}
	for _, dep := range depends {
		addTo(d.deps, pkgbase, depName(dep))
	}
}

// collectDepIndex builds the index from all registered sync DBs.
// Callers must hold the lock that guards h.
func collectDepIndex(h *alpm.Handle) (*depIndex, error) {
	dbs, err := h.SyncDBs()
	if err != nil {
		return nil, err
	}

	idx := newDepIndex()
	for _, db := range dbs.Slice() {
		err := db.PkgCache().ForEach(func(pkg alpm.IPackage) error {
			depends := append(depNames(pkg.Depends()), depNames(pkg.OptionalDepends())...)
			idx.add(cmp.Or(pkg.Base(), pkg.Name()), pkg.Name(), depNames(pkg.Provides()), depends)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return idx, nil
}

func depNames(deps alpm.IDependList) []string {
	list := deps.Slice()
	out := make([]string, 0, len(list))
	for _, dep := range list {
		out = append(out, dep.Name)
	}
	return out
}

func (d *depIndex) pkgbaseOf(pkgname string) (string, bool) {
	base, ok := d.bases[pkgname]
	return base, ok
}

// resolve returns the pkgbases a dependency name points at. A package of that
// name wins over providers, as it does for pacman.
func (d *depIndex) resolve(name string) []string {
	if base, ok := d.bases[name]; ok {
		return []string{base}
	}
	out := make([]string, 0, len(d.providers[name]))
	for base := range d.providers[name] {
		out = append(out, base)
	}
	return out
}

// groupBursts splits changes into bursts: a change joins its author's open burst
// when it follows that burst's last change by at most gap, whatever other
// authors pushed in between. changes must be sorted by When.
func groupBursts(changes []stableChange, gap time.Duration) [][]stableChange {
	var bursts [][]stableChange
	open := make(map[string]int)
	for _, c := range changes {
		if i, ok := open[c.Author]; ok && c.When.Sub(bursts[i][len(bursts[i])-1].When) <= gap {
			bursts[i] = append(bursts[i], c)
			continue
		}
		open[c.Author] = len(bursts)
		bursts = append(bursts, []stableChange{c})
	}
	return bursts
}

// deriveSets forms the sets of every burst: the connected components of two or
// more pkgbases, linked when a dependency of one resolves to the other. A
// member's target is its last change in the burst, so for changes with equal
// times the later slice element wins.
func deriveSets(changes []stableChange, gap time.Duration, idx *depIndex) []releaseSet {
	if idx == nil {
		return nil
	}
	var sets []releaseSet
	for _, burst := range groupBursts(changes, gap) {
		targets := make(map[string]string)
		var members []string
		for _, c := range burst {
			if _, seen := targets[c.Pkgbase]; !seen {
				members = append(members, c.Pkgbase)
			}
			targets[c.Pkgbase] = c.PkgVer
		}

		parent := make(map[string]string, len(members))
		var find func(string) string
		find = func(x string) string {
			if parent[x] == x {
				return x
			}
			parent[x] = find(parent[x])
			return parent[x]
		}
		for _, m := range members {
			parent[m] = m
		}
		// walked from each member's own dependencies so a burst of hundreds is
		// not compared pairwise
		for _, a := range members {
			for dep := range idx.deps[a] {
				for _, b := range idx.resolve(dep) {
					if _, inBurst := targets[b]; inBurst && b != a {
						parent[find(a)] = find(b)
					}
				}
			}
		}

		// roots in the order their first member appears in the burst, so sets
		// come out in a stable order
		components := make(map[string]map[string]string)
		var roots []string
		for _, m := range members {
			root := find(m)
			if components[root] == nil {
				components[root] = make(map[string]string)
				roots = append(roots, root)
			}
			components[root][m] = targets[m]
		}
		for _, root := range roots {
			if len(components[root]) < 2 {
				continue
			}
			sets = append(sets, releaseSet{
				Members:  components[root],
				Author:   burst[0].Author,
				Released: burst[len(burst)-1].When,
			})
		}
	}
	return sets
}

// atLeast reports whether an ALHP version (upstream version plus our build
// number) was built from target or something newer.
//
// upstreamVersion strips one dot-separated component, which for an upstream
// pkgrel carrying a dot of its own leaves "1.0-2" for both 1.0-2.1 and 1.0-2.2.
// For such a target, a build of the same pkgver and pkgrel base counts as at
// least the target when its build number is above the target's sub-release.
func atLeast(alhpVersion, target string) bool {
	upstream := upstreamVersion(alhpVersion)
	if upstream != alhpVersion {
		targetRel := pkgRel(target)
		if dot := strings.LastIndex(targetRel, "."); dot >= 0 {
			targetBase := target[:len(target)-len(targetRel)] + targetRel[:dot]
			if alpm.VerCmp(upstream, targetBase) == 0 {
				return alpm.VerCmp(alhpVersion[len(upstream)+1:], targetRel[dot+1:]) > 0
			}
		}
	}
	return alpm.VerCmp(upstream, target) >= 0
}

// listedPkg is one entry of a repo database.
type listedPkg struct {
	Name, Base, Version, Filename, FullRepo string
}

// marchListing maps a pkgbase to its packages listed in any repo of one march.
type marchListing map[string][]listedPkg

type memberClass int

const (
	classAbsent memberClass = iota
	classOld
	classNew
)

// classify counts a member as old when any of its listed packages is below the
// target, so a half-updated split pkgbase is still withdrawn.
func classify(listed []listedPkg, target string) memberClass {
	if len(listed) == 0 {
		return classAbsent
	}
	for _, p := range listed {
		if !atLeast(p.Version, target) {
			return classOld
		}
	}
	return classNew
}

// withdrawal names the old packages of one pkgbase in one repo.
type withdrawal struct {
	FullRepo string
	Pkgbase  string
	Pkgs     []listedPkg
}

func sortWithdrawals(ws []withdrawal) {
	slices.SortFunc(ws, func(a, b withdrawal) int {
		return cmp.Or(cmp.Compare(a.FullRepo, b.FullRepo), cmp.Compare(a.Pkgbase, b.Pkgbase))
	})
}

// marchLevel reads the feature level off a march name.
func marchLevel(march string) (level int, ok bool) {
	rest, found := strings.CutPrefix(march, "x86-64-v")
	if !found {
		return 0, false
	}
	level, err := strconv.Atoi(rest)
	if err != nil {
		return 0, false
	}
	return level, true
}

// higher orders marches for rule 2. A march without a level cannot be placed,
// so it counts as higher than every other march and every other march as higher
// than it: rule 2 then errs toward withdrawing.
func higher(a, b string) bool {
	if a == b {
		return false
	}
	la, okA := marchLevel(a)
	lb, okB := marchLevel(b)
	if !okA || !okB {
		return true
	}
	return la > lb
}

// classes classifies every member of s in every readable march.
func classes(s releaseSet, marches []string, listings map[string]marchListing) map[string]map[string]memberClass {
	out := make(map[string]map[string]memberClass)
	for _, march := range marches {
		listing, ok := listings[march]
		if !ok {
			continue
		}
		out[march] = make(map[string]memberClass, len(s.Members))
		for base, target := range s.Members {
			out[march][base] = classify(listing[base], target)
		}
	}
	return out
}

func countClasses(cls map[string]memberClass) (old, nw, absent int) {
	for _, c := range cls {
		switch c {
		case classOld:
			old++
		case classNew:
			nw++
		case classAbsent:
			absent++
		}
	}
	return old, nw, absent
}

// applyRules returns the withdrawals rules 1 and 2 demand for the listings as
// they are. listings has no entry for a march whose databases could not be
// read; such a march is neither acted on nor triggers rule 2. Follow-ups of
// these withdrawals are left to the next round.
func applyRules(sets []releaseSet, marches []string, listings map[string]marchListing) []withdrawal {
	type key struct{ fullRepo, pkgbase string }
	found := make(map[key]map[string]listedPkg)
	withdraw := func(march, base, target string) {
		for _, p := range listings[march][base] {
			if atLeast(p.Version, target) {
				continue
			}
			k := key{p.FullRepo, base}
			if found[k] == nil {
				found[k] = make(map[string]listedPkg)
			}
			found[k][p.Name] = p
		}
	}

	for _, s := range sets {
		cls := classes(s, marches, listings)
		for march, members := range cls {
			old, nw, absent := countClasses(members)
			if old == 0 {
				continue
			}
			if nw+absent > 0 {
				// rule 1: a mix inside the march
				for base, c := range members {
					if c == classOld {
						withdraw(march, base, s.Members[base])
					}
				}
				continue
			}
			// rule 2: entirely old below a march that serves part of the set new
			for other, upper := range cls {
				if !higher(other, march) {
					continue
				}
				if _, n, a := countClasses(upper); n > 0 && a > 0 {
					for base, target := range s.Members {
						withdraw(march, base, target)
					}
					break
				}
			}
		}
	}

	out := make([]withdrawal, 0, len(found))
	for k, pkgs := range found {
		w := withdrawal{FullRepo: k.fullRepo, Pkgbase: k.pkgbase}
		for _, p := range pkgs {
			w.Pkgs = append(w.Pkgs, p)
		}
		slices.SortFunc(w.Pkgs, func(a, b listedPkg) int { return cmp.Compare(a.Name, b.Name) })
		out = append(out, w)
	}
	sortWithdrawals(out)
	return out
}

// superseded reports whether an ALHP build of pkgbase is older than one of its
// targets, which means Arch has released past what it was built from.
func superseded(pkgbase, alhpVersion string, sets []releaseSet) bool {
	for _, s := range sets {
		if target, ok := s.Members[pkgbase]; ok && !atLeast(alhpVersion, target) {
			return true
		}
	}
	return false
}

// belowTarget reports whether an upstream version of pkgbase (a state file's
// PkgVer) is below one of its targets.
func belowTarget(pkgbase, upstreamVer string, sets []releaseSet) bool {
	for _, s := range sets {
		if target, ok := s.Members[pkgbase]; ok && alpm.VerCmp(upstreamVer, target) < 0 {
			return true
		}
	}
	return false
}

// entirelyOld returns per readable march the indexes into sets of the sets whose
// members are all old there.
func entirelyOld(sets []releaseSet, marches []string, listings map[string]marchListing) map[string]map[int]struct{} {
	out := make(map[string]map[int]struct{})
	for i, s := range sets {
		for march, members := range classes(s, marches, listings) {
			if old, _, _ := countClasses(members); old != len(members) {
				continue
			}
			if out[march] == nil {
				out[march] = make(map[int]struct{})
			}
			out[march][i] = struct{}{}
		}
	}
	return out
}
