package main

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

const (
	testMarchZnver4 = "znver4"
	setZlib         = "zlib"
	setLibsoup      = "libsoup3"
)

var burstStart = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func change(pkgbase, author string, after time.Duration, pkgver string) stableChange {
	return stableChange{Pkgbase: pkgbase, Author: author, When: burstStart.Add(after), PkgVer: pkgver}
}

func TestGroupBursts(t *testing.T) {
	t.Parallel()

	gap := 2 * time.Minute
	for _, tc := range []struct {
		name    string
		changes []stableChange
		want    [][]string
	}{
		{
			name: "two authors interleaved",
			changes: []stableChange{
				change("a1", testkit.AuthorAlice, 0, testkit.VersionTarget),
				change("b1", testkit.AuthorBob, 30*time.Second, testkit.VersionTarget),
				change("a2", testkit.AuthorAlice, 90*time.Second, testkit.VersionTarget),
				change("b2", testkit.AuthorBob, 140*time.Second, testkit.VersionTarget),
			},
			want: [][]string{{"a1", "a2"}, {"b1", "b2"}},
		},
		{
			name: "exactly gap apart",
			changes: []stableChange{
				change("a1", testkit.AuthorAlice, 0, testkit.VersionTarget),
				change("a2", testkit.AuthorAlice, gap, testkit.VersionTarget),
			},
			want: [][]string{{"a1", "a2"}},
		},
		{
			name: "one nanosecond past gap",
			changes: []stableChange{
				change("a1", testkit.AuthorAlice, 0, testkit.VersionTarget),
				change("a2", testkit.AuthorAlice, gap+time.Nanosecond, testkit.VersionTarget),
			},
			want: [][]string{{"a1"}, {"a2"}},
		},
		{
			name: "gap measured from the last change, not the first",
			changes: []stableChange{
				change("a1", testkit.AuthorAlice, 0, testkit.VersionTarget),
				change("a2", testkit.AuthorAlice, gap, testkit.VersionTarget),
				change("a3", testkit.AuthorAlice, 2*gap, testkit.VersionTarget),
			},
			want: [][]string{{"a1", "a2", "a3"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			bursts := groupBursts(tc.changes, gap)
			got := make([][]string, 0, len(bursts))
			for _, burst := range bursts {
				bases := make([]string, 0, len(burst))
				for _, c := range burst {
					bases = append(bases, c.Pkgbase)
				}
				got = append(got, bases)
			}
			if !slices.EqualFunc(got, tc.want, slices.Equal) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func testDepIndex() *depIndex {
	idx := newDepIndex()
	idx.add(testkit.Python, testkit.Python, nil, []string{"glibc"})
	idx.add(testkit.PythonFoo, testkit.PythonFoo, nil, []string{"python>=3.14"})
	idx.add(setZlib, setZlib, nil, nil)
	// one soname provided by two pkgbases
	idx.add("qux", "qux", []string{"libqux.so=1-64"}, nil)
	idx.add("lib32-qux", "lib32-qux", []string{"libqux.so=1-32"}, nil)
	idx.add("qux-app", "qux-app", nil, []string{"libqux.so"})
	// a name that is both a package and provided by another pkgbase
	idx.add("libbar", "libbar", nil, nil)
	idx.add("libbar-git", "libbar-git", []string{"libbar=2.0"}, nil)
	idx.add("bar-app", "bar-app", nil, []string{"libbar"})
	// an optdepends entry as pacman lists it
	idx.add("qt6-svg", "qt6-svg", nil, nil)
	idx.add("kde-app", "kde-app", nil, []string{"qt6-svg: SVG support"})
	return idx
}

func TestDeriveSets(t *testing.T) {
	t.Parallel()

	gap := 2 * time.Minute
	for _, tc := range []struct {
		name    string
		changes []stableChange
		want    []map[string]string
	}{
		{
			name: "linked pair, unlinked third",
			changes: []stableChange{
				change(testkit.Python, testkit.AuthorAlice, 0, "3.14.1-1"),
				change(testkit.PythonFoo, testkit.AuthorAlice, time.Second, "1.0-3"),
				change(setZlib, testkit.AuthorAlice, 2*time.Second, "1.3-1"),
			},
			want: []map[string]string{{testkit.Python: "3.14.1-1", testkit.PythonFoo: "1.0-3"}},
		},
		{
			name: "provided name with two providers links both",
			changes: []stableChange{
				change("qux", testkit.AuthorAlice, 0, testkit.VersionTarget),
				change("lib32-qux", testkit.AuthorAlice, time.Second, testkit.VersionTarget),
				change("qux-app", testkit.AuthorAlice, 2*time.Second, testkit.VersionTarget),
			},
			want: []map[string]string{{"qux": testkit.VersionTarget, "lib32-qux": testkit.VersionTarget, "qux-app": testkit.VersionTarget}},
		},
		{
			name: "package name wins over a provider",
			changes: []stableChange{
				change("libbar", testkit.AuthorAlice, 0, testkit.VersionTarget),
				change("libbar-git", testkit.AuthorAlice, time.Second, testkit.VersionTarget),
				change("bar-app", testkit.AuthorAlice, 2*time.Second, testkit.VersionTarget),
			},
			want: []map[string]string{{"libbar": testkit.VersionTarget, "bar-app": testkit.VersionTarget}},
		},
		{
			name: "same pkgbase twice in a burst",
			changes: []stableChange{
				change(testkit.Python, testkit.AuthorAlice, 0, "3.14.1-1"),
				change(testkit.PythonFoo, testkit.AuthorAlice, time.Second, "1.0-3"),
				change(testkit.Python, testkit.AuthorAlice, 2*time.Second, "3.14.1-2"),
			},
			want: []map[string]string{{testkit.Python: "3.14.1-2", testkit.PythonFoo: "1.0-3"}},
		},
		{
			name: "identical times, later element wins",
			changes: []stableChange{
				change(testkit.Python, testkit.AuthorAlice, 0, "3.14.1-2"),
				change(testkit.PythonFoo, testkit.AuthorAlice, 0, "1.0-3"),
				change(testkit.Python, testkit.AuthorAlice, 0, "3.14.1-1"),
			},
			want: []map[string]string{{testkit.Python: "3.14.1-1", testkit.PythonFoo: "1.0-3"}},
		},
		{
			name:    "single member yields no set",
			changes: []stableChange{change(testkit.PythonFoo, testkit.AuthorAlice, 0, "1.0-3")},
		},
		{
			name: "linked packages by different authors",
			changes: []stableChange{
				change(testkit.Python, testkit.AuthorAlice, 0, "3.14.1-1"),
				change(testkit.PythonFoo, testkit.AuthorBob, time.Second, "1.0-3"),
			},
		},
		{
			name: "linked packages in different bursts",
			changes: []stableChange{
				change(testkit.Python, testkit.AuthorAlice, 0, "3.14.1-1"),
				change(testkit.PythonFoo, testkit.AuthorAlice, gap+time.Second, "1.0-3"),
			},
		},
		{
			name: "optdepends with a description",
			changes: []stableChange{
				change("qt6-svg", testkit.AuthorAlice, 0, testkit.VersionTarget),
				change("kde-app", testkit.AuthorAlice, time.Second, testkit.VersionTarget),
			},
			want: []map[string]string{{"qt6-svg": testkit.VersionTarget, "kde-app": testkit.VersionTarget}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sets := deriveSets(tc.changes, gap, testDepIndex())
			if len(sets) != len(tc.want) {
				t.Fatalf("got %d sets %v, want %v", len(sets), sets, tc.want)
			}
			for i, s := range sets {
				if !maps.Equal(s.Members, tc.want[i]) {
					t.Errorf("set %d: got %v, want %v", i, s.Members, tc.want[i])
				}
				if s.Author != tc.changes[0].Author {
					t.Errorf("set %d: author %q, want %q", i, s.Author, tc.changes[0].Author)
				}
				if last := tc.changes[len(tc.changes)-1].When; !s.Released.Equal(last) {
					t.Errorf("set %d: released %v, want %v", i, s.Released, last)
				}
			}
		})
	}

	if sets := deriveSets([]stableChange{change(testkit.Python, testkit.AuthorAlice, 0, testkit.VersionTarget)}, gap, nil); sets != nil {
		t.Errorf("nil index: got %v, want nothing", sets)
	}
}

func TestDepIndex(t *testing.T) {
	t.Parallel()

	idx := newDepIndex()
	idx.add("linux", "linux", nil, nil)
	idx.add("linux", "linux-headers", nil, []string{"linux"})

	if base, ok := idx.pkgbaseOf("linux-headers"); !ok || base != "linux" {
		t.Errorf("pkgbaseOf(linux-headers) = %q, %t, want linux, true", base, ok)
	}
	if base, ok := idx.pkgbaseOf("linux-zen"); ok {
		t.Errorf("pkgbaseOf(linux-zen) = %q, true, want false", base)
	}
}

func TestReleaseSetLabel(t *testing.T) {
	t.Parallel()

	two := releaseSet{Members: map[string]string{"b": testkit.VersionTarget, "a": testkit.VersionTarget}}
	if got := two.label(); got != "a, b" {
		t.Errorf("two members: %q", got)
	}
	five := releaseSet{Members: map[string]string{"e": "", "c": "", "a": "", "d": "", "b": ""}}
	if got := five.label(); got != "a, b, c (+2)" {
		t.Errorf("five members: %q", got)
	}
}

func TestAtLeast(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		alhp, target string
		want         bool
	}{
		{"2.0-1.1", "2.0-1", true},
		{"2.0-1.1", "2.0-2", false},
		{"2.1-1.1", "2.0-5", true},
		{"1:2.0-1.1", "1:2.0-1", true},
		{"2.0-1.1", "1:0.9-1", false},
		// dotted target, build number above the dot
		{"1.0-2.2", testkit.VersionNew, true},
		// dotted target, build number not above the dot
		{testkit.VersionNew, testkit.VersionNew, false},
		{"1.0-3.1", testkit.VersionNew, true},
		{"1.0-2.5", testkit.VersionTarget, true},
		// a build of a dotted upstream pkgrel carries both dots
		{"1.0-2.1.1", testkit.VersionNew, true},
		{"1.0-2.1.1", "1.0-2.2", false},
	} {
		if got := atLeast(tc.alhp, tc.target); got != tc.want {
			t.Errorf("atLeast(%q, %q) = %t, want %t", tc.alhp, tc.target, got, tc.want)
		}
	}
}

func listed(name, base, version, fullRepo string) repodb.Entry {
	return repodb.Entry{
		Name: name, Base: base, Version: version, FullRepo: fullRepo,
		Filename: name + "-" + version + "-x86_64.pkg.tar.zst",
	}
}

func TestClassify(t *testing.T) {
	t.Parallel()

	repo := testkit.RepoExtra + "-" + testkit.MarchV3
	for _, tc := range []struct {
		name   string
		listed []repodb.Entry
		want   memberClass
	}{
		{"nothing listed", nil, classAbsent},
		{"below target", []repodb.Entry{listed("a", "a", testkit.VersionOld, repo)}, classOld},
		{"split package half updated", []repodb.Entry{
			listed("a", "a", testkit.VersionNew, repo), listed("a-docs", "a", testkit.VersionOld, repo),
		}, classOld},
		{"listed in two repos, one old", []repodb.Entry{
			listed("a", "a", testkit.VersionNew, repo), listed("a", "a", testkit.VersionOld, testkit.RepoCore+"-"+testkit.MarchV3),
		}, classOld},
		{"all at least the target", []repodb.Entry{
			listed("a", "a", testkit.VersionNew, repo), listed("a-docs", "a", "1.0-3.1", repo),
		}, classNew},
	} {
		if got := classify(tc.listed, testkit.VersionTarget); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

// classes per member, absent members left out
type marchClasses map[string]memberClass

// listingOf lists every old or new member once, in extra unless inCore names it.
func listingOf(march string, members marchClasses, inCore ...string) repodb.Listing {
	out := make(repodb.Listing)
	for base, c := range members {
		repo := testkit.RepoExtra
		if slices.Contains(inCore, base) {
			repo = testkit.RepoCore
		}
		switch c {
		case classOld:
			out[base] = []repodb.Entry{listed(base, base, testkit.VersionOld, repo+"-"+march)}
		case classNew:
			out[base] = []repodb.Entry{listed(base, base, testkit.VersionNew, repo+"-"+march)}
		case classAbsent:
		}
	}
	return out
}

func setOf(members ...string) releaseSet {
	s := releaseSet{Members: make(map[string]string)}
	for _, m := range members {
		s.Members[m] = testkit.VersionTarget
	}
	return s
}

// withdrawFrom removes the packages of w from listings, as an applied withdrawal
// does.
func withdrawFrom(listings map[string]repodb.Listing, w withdrawal) {
	for _, listing := range listings {
		listing[w.Pkgbase] = slices.DeleteFunc(listing[w.Pkgbase], func(p repodb.Entry) bool {
			return p.FullRepo == w.FullRepo && slices.ContainsFunc(w.Pkgs, func(o repodb.Entry) bool {
				return o.Name == p.Name && o.Version == p.Version
			})
		})
	}
}

func withdrawalKeys(ws []withdrawal) []string {
	out := make([]string, 0, len(ws))
	for _, w := range ws {
		out = append(out, w.FullRepo+"/"+w.Pkgbase)
	}
	return out
}

func TestApplyRules(t *testing.T) {
	t.Parallel()

	allMarches := []string{testkit.MarchV2, testkit.MarchV3, testkit.MarchV4}
	ab := []releaseSet{setOf("A", "B")}
	oldOld := marchClasses{"A": classOld, "B": classOld}
	newAbsent := marchClasses{"A": classNew}
	extra := func(march, base string) string { return testkit.RepoExtra + "-" + march + "/" + base }

	for _, tc := range []struct {
		name     string
		sets     []releaseSet
		marches  []string
		listings map[string]repodb.Listing
		want     []string
	}{
		{
			name: "all old in every march",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: listingOf(testkit.MarchV2, oldOld),
				testkit.MarchV3: listingOf(testkit.MarchV3, oldOld),
				testkit.MarchV4: listingOf(testkit.MarchV4, oldOld),
			},
		},
		{
			name: "one absent, two old in two repos",
			sets: []releaseSet{setOf("A", "B", "C")},
			listings: map[string]repodb.Listing{
				testkit.MarchV2: {},
				testkit.MarchV3: listingOf(testkit.MarchV3, oldOld, "A"),
				testkit.MarchV4: {},
			},
			want: []string{testkit.RepoCore + "-" + testkit.MarchV3 + "/A", extra(testkit.MarchV3, "B")},
		},
		{
			name: "one new, one old",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: {},
				testkit.MarchV3: listingOf(testkit.MarchV3, marchClasses{"A": classNew, "B": classOld}),
				testkit.MarchV4: {},
			},
			want: []string{extra(testkit.MarchV3, "B")},
		},
		{
			name: "all absent",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: {}, testkit.MarchV3: {}, testkit.MarchV4: {},
			},
		},
		{
			name: "all new",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: {},
				testkit.MarchV3: listingOf(testkit.MarchV3, marchClasses{"A": classNew, "B": classNew}),
				testkit.MarchV4: {},
			},
		},
		{
			name: "rule 2",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: listingOf(testkit.MarchV2, oldOld),
				testkit.MarchV3: listingOf(testkit.MarchV3, newAbsent),
				testkit.MarchV4: {},
			},
			want: []string{extra(testkit.MarchV2, "A"), extra(testkit.MarchV2, "B")},
		},
		{
			name: "rule 2 below all new",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: listingOf(testkit.MarchV2, oldOld),
				testkit.MarchV3: listingOf(testkit.MarchV3, marchClasses{"A": classNew, "B": classNew}),
				testkit.MarchV4: {},
			},
		},
		{
			name: "rule 2 below all absent",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: listingOf(testkit.MarchV2, oldOld),
				testkit.MarchV3: {},
				testkit.MarchV4: {},
			},
		},
		{
			name: "rule 2 below all old",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: listingOf(testkit.MarchV2, oldOld),
				testkit.MarchV3: listingOf(testkit.MarchV3, oldOld),
				testkit.MarchV4: {},
			},
		},
		{
			name: "rule 2 does not look ahead",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: listingOf(testkit.MarchV2, oldOld),
				testkit.MarchV3: listingOf(testkit.MarchV3, marchClasses{"A": classNew, "B": classOld}),
				testkit.MarchV4: {},
			},
			want: []string{extra(testkit.MarchV3, "B")},
		},
		{
			name: "unreadable march is not acted on and does not trigger rule 2",
			sets: ab,
			listings: map[string]repodb.Listing{
				testkit.MarchV2: listingOf(testkit.MarchV2, oldOld),
				testkit.MarchV4: {},
			},
		},
		{
			name:    "a march without a level is higher than a leveled one",
			sets:    ab,
			marches: []string{testkit.MarchV3, testMarchZnver4},
			listings: map[string]repodb.Listing{
				testkit.MarchV3: listingOf(testkit.MarchV3, oldOld),
				testMarchZnver4: listingOf(testMarchZnver4, newAbsent),
			},
			want: []string{extra(testkit.MarchV3, "A"), extra(testkit.MarchV3, "B")},
		},
		{
			name:    "a leveled march is higher than one without a level",
			sets:    ab,
			marches: []string{testkit.MarchV3, testMarchZnver4},
			listings: map[string]repodb.Listing{
				testkit.MarchV3: listingOf(testkit.MarchV3, newAbsent),
				testMarchZnver4: listingOf(testMarchZnver4, oldOld),
			},
			want: []string{extra(testMarchZnver4, "A"), extra(testMarchZnver4, "B")},
		},
		{
			name: "two sets sharing a member",
			sets: []releaseSet{setOf("A", "B"), setOf("B", "C", "D")},
			listings: map[string]repodb.Listing{
				testkit.MarchV2: {},
				testkit.MarchV3: listingOf(testkit.MarchV3, marchClasses{"B": classOld, "C": classOld, "D": classNew}),
				testkit.MarchV4: {},
			},
			want: []string{extra(testkit.MarchV3, "B"), extra(testkit.MarchV3, "C")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			marches := tc.marches
			if marches == nil {
				marches = allMarches
			}
			got := withdrawalKeys(applyRules(tc.sets, marches, tc.listings))
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestApplyRulesWithdrawsOnlyOldPackages covers a split pkgbase whose packages
// disagree: only the package below the target is named.
func TestApplyRulesWithdrawsOnlyOldPackages(t *testing.T) {
	t.Parallel()

	repo := testkit.RepoExtra + "-" + testkit.MarchV3
	listings := map[string]repodb.Listing{testkit.MarchV3: {
		"A": {listed("a-docs", "A", testkit.VersionOld, repo), listed("a", "A", testkit.VersionNew, repo)},
	}}
	got := applyRules([]releaseSet{setOf("A", "B")}, []string{testkit.MarchV3}, listings)
	if len(got) != 1 || len(got[0].Pkgs) != 1 || got[0].Pkgs[0].Name != "a-docs" {
		t.Errorf("got %+v, want only a-docs", got)
	}
}

// soupSets holds libsoup3 in two sets with different targets.
func soupSets() []releaseSet {
	return []releaseSet{
		{Members: map[string]string{setLibsoup: "2.86.1-1", "pango": "1.56-1"}},
		{Members: map[string]string{setLibsoup: "2.86.1-2", "gtk4": "4.20-1"}},
	}
}

func TestSuperseded(t *testing.T) {
	t.Parallel()

	sets := soupSets()
	for _, tc := range []struct {
		pkgbase, version string
		want             bool
	}{
		{setLibsoup, "2.86.1-1.1", true},
		{setLibsoup, "2.86.1-2.1", false},
		{"pango", "1.56-1.1", false},
		{"cairo", "1.18-1.1", false},
	} {
		if got := superseded(tc.pkgbase, tc.version, sets); got != tc.want {
			t.Errorf("superseded(%s, %s) = %t, want %t", tc.pkgbase, tc.version, got, tc.want)
		}
	}
}

func TestBelowTarget(t *testing.T) {
	t.Parallel()

	sets := soupSets()
	for _, tc := range []struct {
		pkgbase, version string
		want             bool
	}{
		{setLibsoup, "2.86.1-1", true},
		{setLibsoup, "2.86.1-2", false},
		{setLibsoup, "2.87-1", false},
		{"cairo", "1.18-1", false},
	} {
		if got := belowTarget(tc.pkgbase, tc.version, sets); got != tc.want {
			t.Errorf("belowTarget(%s, %s) = %t, want %t", tc.pkgbase, tc.version, got, tc.want)
		}
	}
}

func TestEntirelyOld(t *testing.T) {
	t.Parallel()

	listings := map[string]repodb.Listing{
		testkit.MarchV2: listingOf(testkit.MarchV2, marchClasses{"A": classOld, "B": classOld}),
		testkit.MarchV3: listingOf(testkit.MarchV3, marchClasses{"A": classNew, "B": classOld}),
	}
	got := entirelyOld([]releaseSet{setOf("A", "B")}, []string{testkit.MarchV2, testkit.MarchV3}, listings)
	if _, ok := got[testkit.MarchV2][0]; !ok {
		t.Errorf("set not reported entirely old in %s: %v", testkit.MarchV2, got)
	}
	if len(got[testkit.MarchV3]) != 0 {
		t.Errorf("set reported entirely old in %s: %v", testkit.MarchV3, got)
	}
}

// TestRulesLeaveNoMix runs the rules on every combination of classes of a
// three-member set over three marches: once no rule fires, no chain of marches
// a user can stack shows an old member next to one that is not old.
func TestRulesLeaveNoMix(t *testing.T) {
	t.Parallel()

	marches := []string{testkit.MarchV4, testkit.MarchV3, testkit.MarchV2}
	members := []string{"A", "B", "C"}
	sets := []releaseSet{setOf(members...)}
	all := []memberClass{classAbsent, classOld, classNew}

	cells := len(marches) * len(members)
	combinations := 1
	for range cells {
		combinations *= len(all)
	}

	for n := range combinations {
		listings := make(map[string]repodb.Listing)
		rest := n
		for _, march := range marches {
			cls := make(marchClasses)
			for _, m := range members {
				cls[m] = all[rest%len(all)]
				rest /= len(all)
			}
			listings[march] = listingOf(march, cls)
		}
		start := describe(marches, members, listings)

		rounds := 0
		for ws := applyRules(sets, marches, listings); len(ws) > 0; ws = applyRules(sets, marches, listings) {
			rounds++
			if rounds > len(marches)*len(members) {
				t.Fatalf("%s: rules still fire after %d rounds", start, rounds)
			}
			for _, w := range ws {
				withdrawFrom(listings, w)
			}
		}

		// every non-empty chain of marches, highest first
		for mask := 1; mask < 1<<len(marches); mask++ {
			var chain []string
			for i, march := range marches {
				if mask&(1<<i) != 0 {
					chain = append(chain, march)
				}
			}
			old := 0
			for _, m := range members {
				for _, march := range chain {
					if c := classify(listings[march][m], testkit.VersionTarget); c != classAbsent {
						if c == classOld {
							old++
						}
						break
					}
				}
			}
			if old != 0 && old != len(members) {
				t.Fatalf("%s: chain %v ends with %d of %d members old: %s",
					start, chain, old, len(members), describe(marches, members, listings))
			}
		}
	}
}

func describe(marches, members []string, listings map[string]repodb.Listing) string {
	letters := map[memberClass]string{classAbsent: "-", classOld: "o", classNew: "n"}
	var b strings.Builder
	for _, march := range marches {
		b.WriteString(march + "[")
		for _, m := range members {
			b.WriteString(letters[classify(listings[march][m], testkit.VersionTarget)])
		}
		b.WriteString("] ")
	}
	return b.String()
}
