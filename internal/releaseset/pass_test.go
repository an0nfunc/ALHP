package releaseset

import (
	"context"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestStillListed(t *testing.T) {
	t.Parallel()

	repo := testkit.RepoExtra + "-" + testkit.MarchV3
	const mesa = "mesa"
	e := Withdrawal{FullRepo: repo, Pkgbase: mesa, Pkgs: []repodb.Entry{
		listed(mesa, mesa, testkit.VersionOld, repo),
		listed("vulkan-radeon", mesa, testkit.VersionOld, repo),
		listed("opencl-mesa", mesa, testkit.VersionOld, repo),
	}}
	listing := []repodb.Entry{
		// still at the classified version
		listed(mesa, mesa, testkit.VersionOld, repo),
		// replaced by a newer build since
		listed("vulkan-radeon", mesa, testkit.VersionNew, repo),
		// opencl-mesa is no longer listed at all; this one belongs to another pkgbase
		listed("opencl-mesa", "mesa-split", testkit.VersionOld, repo),
	}

	got := StillListed(listing, e)
	if len(got) != 1 || got[0].Name != mesa || got[0].Version != testkit.VersionOld {
		t.Errorf("got %+v, want only mesa at %s", got, testkit.VersionOld)
	}
}

// memRepos backs a PassIO with listings in memory. Withdrawing removes what is
// asked for, except for the pkgbases in refuse.
type memRepos struct {
	listings map[string]repodb.Listing
	refuse   []string
	reads    int
	rounds   [][]string
}

func (m *memRepos) io() PassIO {
	return PassIO{
		Read: func(context.Context) map[string]repodb.Listing {
			m.reads++
			out := make(map[string]repodb.Listing, len(m.listings))
			for march, listing := range m.listings {
				out[march] = make(repodb.Listing, len(listing))
				for base, pkgs := range listing {
					out[march][base] = slices.Clone(pkgs)
				}
			}
			return out
		},
		Withdraw: func(_ context.Context, ws []Withdrawal) {
			m.rounds = append(m.rounds, withdrawalKeys(ws))
			for _, w := range ws {
				if !slices.Contains(m.refuse, w.Pkgbase) {
					withdrawFrom(m.listings, w)
				}
			}
		},
	}
}

func TestNewlyWanted(t *testing.T) {
	t.Parallel()

	known := Withdrawal{FullRepo: "extra-" + testkit.MarchV4, Pkgbase: "A"}
	fresh := Withdrawal{FullRepo: "extra-" + testkit.MarchV4, Pkgbase: "B"}
	otherRepo := Withdrawal{FullRepo: "core-" + testkit.MarchV4, Pkgbase: "A"}
	cur := []Withdrawal{known, fresh, otherRepo}

	if got := withdrawalKeys(NewlyWanted(nil, cur)); len(got) != len(cur) {
		t.Errorf("without a previous pass got %v, want all of them", got)
	}
	prev := &PassResult{Wanted: []Withdrawal{known}}
	want := withdrawalKeys([]Withdrawal{fresh, otherRepo})
	if got := withdrawalKeys(NewlyWanted(prev, cur)); !slices.Equal(got, want) {
		t.Errorf("after a pass that wanted %v got %v, want %v", withdrawalKeys(prev.Wanted), got, want)
	}
}

func TestRunPass(t *testing.T) {
	t.Parallel()

	v2, v3 := testkit.MarchV2, testkit.MarchV3
	marches := []string{v2, v3}
	extra := func(march, base string) string { return testkit.RepoExtra + "-" + march + "/" + base }

	for _, tc := range []struct {
		name          string
		sets          []Set
		listings      map[string]repodb.Listing
		refuse        []string
		enforce       bool
		canceled      bool
		wantRounds    [][]string
		wantReads     int
		wantWithdrawn []string
		wantStuck     []string
		wantWanted    []string
		wantMixed     map[string]int
		wantSettled   map[string]int
		wantOld       map[string][]int
	}{
		{
			name: "nothing mixed",
			sets: []Set{setOf("A", "B")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"A": classOld, "B": classOld}),
			},
			enforce:     true,
			wantReads:   1,
			wantMixed:   map[string]int{v2: 0, v3: 0},
			wantSettled: map[string]int{v2: 1, v3: 0},
			wantOld:     map[string][]int{v3: {0}},
		},
		{
			name: "one round",
			sets: []Set{setOf("A", "B", "C")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"B": classOld, "C": classOld}),
			},
			enforce:       true,
			wantRounds:    [][]string{{extra(v3, "B"), extra(v3, "C")}},
			wantReads:     2,
			wantWithdrawn: []string{extra(v3, "B"), extra(v3, "C")},
			wantMixed:     map[string]int{v2: 0, v3: 0},
			wantSettled:   map[string]int{v2: 1, v3: 1},
		},
		{
			name: "overlapping sets follow up in the same pass",
			sets: []Set{setOf("A", "B"), setOf("B", "C")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"B": classOld, "C": classOld}),
			},
			enforce:       true,
			wantRounds:    [][]string{{extra(v3, "B")}, {extra(v3, "C")}},
			wantReads:     3,
			wantWithdrawn: []string{extra(v3, "B"), extra(v3, "C")},
			wantMixed:     map[string]int{v2: 0, v3: 0},
			wantSettled:   map[string]int{v2: 2, v3: 2},
		},
		{
			name: "a refused withdrawal is not followed up",
			sets: []Set{setOf("A", "B"), setOf("B", "C")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"B": classOld, "C": classOld}),
			},
			refuse:      []string{"B"},
			enforce:     true,
			wantRounds:  [][]string{{extra(v3, "B")}},
			wantReads:   2,
			wantStuck:   []string{extra(v3, "B")},
			wantMixed:   map[string]int{v2: 0, v3: 1},
			wantSettled: map[string]int{v2: 2, v3: 0},
			wantOld:     map[string][]int{v3: {1}},
		},
		{
			name: "one of two refused",
			sets: []Set{setOf("A", "B", "C")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"B": classOld, "C": classOld}),
			},
			refuse:        []string{"C"},
			enforce:       true,
			wantRounds:    [][]string{{extra(v3, "B"), extra(v3, "C")}, {extra(v3, "C")}},
			wantReads:     3,
			wantWithdrawn: []string{extra(v3, "B")},
			wantStuck:     []string{extra(v3, "C")},
			wantMixed:     map[string]int{v2: 0, v3: 1},
			wantSettled:   map[string]int{v2: 1, v3: 0},
		},
		{
			name: "rule 2 follows rule 1",
			sets: []Set{setOf("A", "B")},
			listings: map[string]repodb.Listing{
				v2: listingOf(v2, marchClasses{"A": classOld, "B": classOld}),
				v3: listingOf(v3, marchClasses{"A": classNew, "B": classOld}),
			},
			enforce:       true,
			wantRounds:    [][]string{{extra(v3, "B")}, {extra(v2, "A"), extra(v2, "B")}},
			wantReads:     3,
			wantWithdrawn: []string{extra(v2, "A"), extra(v2, "B"), extra(v3, "B")},
			wantMixed:     map[string]int{v2: 0, v3: 0},
			wantSettled:   map[string]int{v2: 1, v3: 1},
		},
		{
			name: "not enforcing",
			sets: []Set{setOf("A", "B")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"A": classNew, "B": classOld}),
			},
			wantReads:   1,
			wantWanted:  []string{extra(v3, "B")},
			wantMixed:   map[string]int{v2: 0, v3: 1},
			wantSettled: map[string]int{v2: 1, v3: 0},
		},
		{
			name: "canceled",
			sets: []Set{setOf("A", "B")},
			listings: map[string]repodb.Listing{
				v2: {}, v3: listingOf(v3, marchClasses{"A": classNew, "B": classOld}),
			},
			enforce:  true,
			canceled: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := &memRepos{listings: tc.listings, refuse: tc.refuse}
			before := describe(marches, []string{"A", "B", "C"}, tc.listings)
			ctx := t.Context()
			if tc.canceled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			res := RunPass(ctx, tc.sets, marches, m.io(), tc.enforce)

			if !slices.EqualFunc(m.rounds, tc.wantRounds, slices.Equal) {
				t.Errorf("rounds %v, want %v", m.rounds, tc.wantRounds)
			}
			if m.reads != tc.wantReads {
				t.Errorf("%d reads, want %d", m.reads, tc.wantReads)
			}
			if got := withdrawalKeys(res.Withdrawn); !slices.Equal(got, tc.wantWithdrawn) {
				t.Errorf("withdrawn %v, want %v", got, tc.wantWithdrawn)
			}
			if got := withdrawalKeys(res.Stuck); !slices.Equal(got, tc.wantStuck) {
				t.Errorf("stuck %v, want %v", got, tc.wantStuck)
			}
			if got := withdrawalKeys(res.Wanted); !slices.Equal(got, tc.wantWanted) {
				t.Errorf("wanted %v, want %v", got, tc.wantWanted)
			}
			if len(res.Sets) != len(tc.sets) || (len(tc.sets) > 0 && &res.Sets[0] != &tc.sets[0]) {
				t.Error("Sets is not the list passed in")
			}
			if !tc.enforce || tc.canceled {
				if after := describe(marches, []string{"A", "B", "C"}, tc.listings); after != before {
					t.Errorf("listing changed from %s to %s", before, after)
				}
			}
			if !maps.Equal(res.Mixed, tc.wantMixed) {
				t.Errorf("mixed %v, want %v", res.Mixed, tc.wantMixed)
			}
			if !maps.Equal(res.Settled, tc.wantSettled) {
				t.Errorf("settled %v, want %v", res.Settled, tc.wantSettled)
			}
			for _, march := range marches {
				got := slices.Sorted(maps.Keys(res.EntirelyOld[march]))
				if !slices.Equal(got, tc.wantOld[march]) {
					t.Errorf("entirely old in %s: %v, want %v", march, got, tc.wantOld[march])
				}
			}
		})
	}
}

func TestSupersededStaged(t *testing.T) {
	t.Parallel()

	const (
		pyFoo      = "python-foo-1.0-1.1-x86_64.pkg.tar.zst"
		pyFooDebug = "python-foo-debug-1.0-1.1-x86_64.pkg.tar.zst"
		pyqt       = "pyqt"
	)
	target := func(base, ver string) []Set {
		return []Set{{Members: map[string]string{base: ver, testkit.Python: "3.14.1-1"}}}
	}

	for _, tc := range []struct {
		name      string
		files     map[string]string // file -> pkgbase in its .PKGINFO
		sets      []Set
		wantDrop  []string
		wantBases []string
	}{
		{
			name:      "built below the target, with its debug package",
			files:     map[string]string{pyFoo: testkit.PythonFoo, pyFooDebug: testkit.PythonFoo},
			sets:      target(testkit.PythonFoo, "1.0-2"),
			wantDrop:  []string{pyFoo, pyFooDebug},
			wantBases: []string{testkit.PythonFoo},
		},
		{
			name:  "built at the target",
			files: map[string]string{pyFoo: testkit.PythonFoo, pyFooDebug: testkit.PythonFoo},
			sets:  target(testkit.PythonFoo, "1.0-1"),
		},
		{
			name: "split package",
			files: map[string]string{
				"pyqt6-1.0-1.1-x86_64.pkg.tar.zst":      pyqt,
				"pyqt6-sip-1.0-1.1-x86_64.pkg.tar.zst":  pyqt,
				"pyqt6-docs-1.0-1.1-any.pkg.tar.zst":    pyqt,
				"unrelated-1.0-1.1-x86_64.pkg.tar.zst":  "unrelated",
				"unreadable-1.0-1.1-x86_64.pkg.tar.zst": "",
			},
			sets: target(pyqt, "1.0-2"),
			wantDrop: []string{
				"pyqt6-1.0-1.1-x86_64.pkg.tar.zst", "pyqt6-docs-1.0-1.1-any.pkg.tar.zst",
				"pyqt6-sip-1.0-1.1-x86_64.pkg.tar.zst",
			},
			wantBases: []string{pyqt},
		},
		{
			name:  "a file without .PKGINFO is left alone",
			files: map[string]string{"pyqt6-1.0-1.1-x86_64.pkg.tar.zst": ""},
			sets:  target("pyqt6", "1.0-2"),
		},
		{
			name:      "epoch below the target",
			files:     map[string]string{"dmd-1:2.0-1.1-x86_64.pkg.tar.zst": "dmd"},
			sets:      target("dmd", "1:2.0-2"),
			wantDrop:  []string{"dmd-1:2.0-1.1-x86_64.pkg.tar.zst"},
			wantBases: []string{"dmd"},
		},
		{
			name:  "epoch above a target without one",
			files: map[string]string{"dmd-1:2.0-1.1-x86_64.pkg.tar.zst": "dmd"},
			sets:  target("dmd", "3.0-1"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			files := make([]string, 0, len(tc.files))
			for file, base := range tc.files {
				files = append(files, testkit.StagedPackage(t, dir, file, base))
			}
			slices.Sort(files)

			drop, bases := SupersededStaged(files, tc.sets)
			got := make([]string, 0, len(drop))
			for _, f := range drop {
				got = append(got, filepath.Base(f))
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.wantDrop) {
				t.Errorf("drop %v, want %v", got, tc.wantDrop)
			}
			if !slices.Equal(bases, tc.wantBases) {
				t.Errorf("pkgbases %v, want %v", bases, tc.wantBases)
			}
		})
	}
}

func TestSoNameKept(t *testing.T) {
	t.Parallel()

	pair := setOf(testkit.Consumer, testkit.Provider)
	for _, tc := range []struct {
		name      string
		providers []string
		sets      []Set
		old       []int
		want      bool
	}{
		{"provider in the same entirely old set", []string{testkit.Provider}, []Set{pair}, []int{0}, true},
		{"set not entirely old", []string{testkit.Provider}, []Set{pair}, nil, false},
		{"provider not a member", []string{"libother"}, []Set{pair}, []int{0}, false},
		{"provider is the package itself", []string{testkit.Consumer}, []Set{pair}, []int{0}, false},
		{"second of two sets", []string{testkit.Provider}, []Set{setOf(testkit.Consumer, "baz"), pair}, []int{1}, true},
		{"provider only in a set not entirely old", []string{testkit.Provider}, []Set{setOf(testkit.Consumer, "baz"), pair}, []int{0}, false},
	} {
		old := make(map[int]struct{})
		for _, i := range tc.old {
			old[i] = struct{}{}
		}
		if got := SonameKept(testkit.Consumer, tc.providers, tc.sets, old); got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}
