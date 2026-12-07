package main

import (
	"slices"
	"testing"
)

// sonames reused across the table tests below
const (
	soLowdown3 = "liblowdown.so.3"
	soNixUtil  = "libnixutil.so"
	soLdLinux  = "ld-linux-x86-64.so.2"
	soLibc6    = "libc.so.6"
	soPrivate  = "libprivate.so.1"
	soLLVM20   = "libLLVM.so.20.1"

	baseLdLinux = "ld-linux-x86-64.so"
)

func TestSonameRoundTrip(t *testing.T) {
	t.Parallel()

	for _, want := range []soname{
		{Name: soLowdown3, Bits: 64},
		{Name: "libbz2.so.1.0", Bits: 32},
		{Name: soNixUtil, Bits: 64},
	} {
		got, err := parseSoname(want.String())
		if err != nil {
			t.Fatalf("parseSoname(%q): %v", want.String(), err)
		}
		if got != want {
			t.Errorf("round trip: got %+v, want %+v", got, want)
		}
	}

	for _, in := range []string{soLowdown3, "liblowdown.so.3|", "liblowdown.so.3|abc", ""} {
		if _, err := parseSoname(in); err == nil {
			t.Errorf("parseSoname(%q): expected error", in)
		}
	}
}

func TestSonameBase(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		wantBase    string
		wantVersion string
		wantOK      bool
	}{
		{soLowdown3, "liblowdown.so", "3", true},
		{"libjxl.so.0.11", "libjxl.so", "0.11", true},
		{"libnixutil.so.2.35.1", soNixUtil, "2.35.1", true},
		{soLdLinux, baseLdLinux, "2", true},
		// unversioned: nothing to compare against
		{soNixUtil, "", "", false},
	}

	for _, tt := range tests {
		base, version, ok := soname{Name: tt.name, Bits: 64}.base()
		if ok != tt.wantOK || base != tt.wantBase || version != tt.wantVersion {
			t.Errorf("%q: got (%q, %q, %v), want (%q, %q, %v)",
				tt.name, base, version, ok, tt.wantBase, tt.wantVersion, tt.wantOK)
		}
	}
}

// index mirrors the state that broke nix: lowdown moved from liblowdown.so.3 to
// .so.4, libjxl from 0.11 to 0.12, plus a 32-bit entry from multilib. Merged
// with a file-list part for what ships without a soname provides entry.
func testProvided() providedSonames {
	provided := providedSonames{
		{Base: "liblowdown.so", Bits: 64}: {"4": "lowdown"},
		{Base: "libjxl.so", Bits: 64}:     {"0.12": "libjxl"},
		{Base: "libc.so", Bits: 64}:       {"6": depGlibc},
		{Base: "libz.so", Bits: 32}:       {"1": pkgLib32Zlib},
		// parallel-installed versions of the same base
		{Base: "libLLVM.so", Bits: 64}: {"22.1": "llvm-libs"},
	}
	provided.merge(providedSonames{
		{Base: baseLdLinux, Bits: 64}:  {"2": depGlibc},
		{Base: "libLLVM.so", Bits: 64}: {"20.1": "llvm20-libs", "22.1": "llvm-libs"},
	})
	return provided
}

func TestProvidedSonamesMismatch(t *testing.T) {
	t.Parallel()

	provided := testProvided()

	tests := []struct {
		desc         string
		in           soname
		wantMismatch bool
	}{
		{"satisfied at the needed version", soname{Name: soLibc6, Bits: 64}, false},
		{"provided only at another version", soname{Name: soLowdown3, Bits: 64}, true},
		{"provided only at another version, multi-part", soname{Name: "libjxl.so.0.11", Bits: 64}, true},
		{"shipped only as a file", soname{Name: soLdLinux, Bits: 64}, false},
		{"parallel install in a private dir", soname{Name: soLLVM20, Bits: 64}, false},
		// a base nothing carries: upstream Arch links it the same way
		{"base not carried at all", soname{Name: soPrivate, Bits: 64}, false},
		{"unversioned soname", soname{Name: soNixUtil, Bits: 64}, false},
		// bitness must not cross over
		{"32-bit need against 32-bit provide", soname{Name: "libz.so.1", Bits: 32}, false},
		{"64-bit need against 32-bit provide only", soname{Name: "libz.so.1", Bits: 64}, false},
	}

	for _, tt := range tests {
		got := provided.mismatch(tt.in)
		if (got != nil) != tt.wantMismatch {
			t.Errorf("%s: mismatch(%+v) = %v, want mismatch=%v", tt.desc, tt.in, got, tt.wantMismatch)
		}
	}

	m := provided.mismatch(soname{Name: soLowdown3, Bits: 64})
	if m == nil {
		t.Fatal("expected mismatch for liblowdown.so.3")
	}
	if want := "liblowdown.so.3 (need 3, lowdown provide 4)"; m.String() != want {
		t.Errorf("String() = %q, want %q", m.String(), want)
	}
}

func TestProvidedSonamesSatisfied(t *testing.T) {
	t.Parallel()

	provided := testProvided()

	for _, s := range []soname{
		{Name: soLibc6, Bits: 64},
		{Name: soLdLinux, Bits: 64},
		{Name: soLLVM20, Bits: 64},
	} {
		if !provided.satisfied(s) {
			t.Errorf("%+v should be satisfied", s)
		}
	}
	// unlike mismatch, a base nothing carries is not satisfied either: there is
	// no baseline worth recording for it
	for _, s := range []soname{
		{Name: soLowdown3, Bits: 64},
		{Name: soPrivate, Bits: 64},
		{Name: soNixUtil, Bits: 64},
	} {
		if provided.satisfied(s) {
			t.Errorf("%+v should not be satisfied", s)
		}
	}
}

func TestStaleRecorded(t *testing.T) {
	t.Parallel()

	provided := testProvided()

	recorded := []string{
		"libc.so.6|64",            // still fine
		"liblowdown.so.3|64",      // soname bumped underneath us
		"libjxl.so.0.11|64",       // same
		"ld-linux-x86-64.so.2|64", // still shipped
		"libprivate.so.1|64",      // nothing carries it, must stay quiet
		"garbage-entry",           // malformed, must not wedge housekeeping
	}

	stale := staleRecorded(recorded, provided)
	if len(stale) != 2 {
		t.Fatalf("got %d stale entries (%s), want 2", len(stale), mismatchStrings(stale))
	}
	for _, m := range stale {
		if m.Needed.Name != soLowdown3 && m.Needed.Name != "libjxl.so.0.11" {
			t.Errorf("unexpected stale entry %s", m)
		}
	}

	if got := staleRecorded(nil, provided); len(got) != 0 {
		t.Errorf("no recorded sonames: got %d stale, want 0", len(got))
	}
}

func TestPackageSonamesExternal(t *testing.T) {
	t.Parallel()

	scan := &packageSonames{
		Needed: map[soname]struct{}{
			{Name: soLowdown3, Bits: 64}: {},
			{Name: soLLVM20, Bits: 64}:   {},
			{Name: soLibc6, Bits: 64}:    {},
		},
		// the package carries libLLVM.so.20.1 itself, reached via RPATH
		Shipped: map[string]struct{}{soLLVM20: {}},
	}

	external := scan.external()
	if len(external) != 2 {
		t.Fatalf("got %d external sonames, want 2", len(external))
	}
	for _, s := range external {
		if s.Name == soLLVM20 {
			t.Error("bundled soname should not be resolved through the repos")
		}
	}
}

func TestPackageSonamesTrackable(t *testing.T) {
	t.Parallel()

	provided := testProvided()
	scan := &packageSonames{
		Needed: map[soname]struct{}{
			{Name: soLibc6, Bits: 64}:          {}, // recorded
			{Name: soLowdown3, Bits: 64}:       {}, // not currently resolvable
			{Name: soPrivate, Bits: 64}:        {}, // nothing carries it
			{Name: soLdLinux, Bits: 64}:        {}, // recorded, shipped as a file
			{Name: "libjxl.so.0.12", Bits: 64}: {}, // recorded
			{Name: "libz.so.1", Bits: 32}:      {}, // recorded, 32-bit
		},
		Shipped: map[string]struct{}{},
	}

	// a package with nothing trackable must still return a non-nil slice: it is
	// what distinguishes "scanned, nothing to record" from "never scanned", and
	// housekeeping re-scans the latter every cycle
	empty := &packageSonames{
		Needed:  map[soname]struct{}{{Name: soLibc6, Bits: 64}: {}},
		Shipped: map[string]struct{}{},
	}
	if got := empty.trackable(providedSonames{}); got == nil {
		t.Error("trackable returned nil, want an empty non-nil slice")
	}

	got := scan.trackable(provided)
	want := []string{"ld-linux-x86-64.so.2|64", "libc.so.6|64", "libjxl.so.0.12|64", "libz.so.1|32"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %q, want %q (sorted output expected)", i, got[i], want[i])
		}
	}
}

func TestParseRepoDBDesc(t *testing.T) {
	t.Parallel()

	// two entries as repo-add writes them, concatenated the way bsdtar emits
	// them, including a field we do not care about between the two we do
	desc := `%FILENAME%
nix-2.35.1-2.1-x86_64.pkg.tar.zst

%NAME%
nix

%BASE%
nix

%VERSION%
2.35.1-2.1

%DEPENDS%
lowdown
sqlite

%FILENAME%
geeqie-2.9-3.1-x86_64.pkg.tar.zst

%NAME%
geeqie

%VERSION%
2.9-3.1
`

	got := parseRepoDBDesc(desc)
	want := map[string]string{
		"nix":    "nix-2.35.1-2.1-x86_64.pkg.tar.zst",
		"geeqie": "geeqie-2.9-3.1-x86_64.pkg.tar.zst",
	}

	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for name, filename := range want {
		if got[name] != filename {
			t.Errorf("%s: got %q, want %q", name, got[name], filename)
		}
	}

	if got := parseRepoDBDesc(""); len(got) != 0 {
		t.Errorf("empty input: got %v, want empty", got)
	}
}

// Some libraries ship only the full-version file and leave the soname link to
// ldconfig (deepin-pw-check ships libdeepin_pw_check.so.1.1, its users need
// .so.1).
func TestSonamePrefixRule(t *testing.T) {
	t.Parallel()

	const deepinFull = "1.1"
	provided := providedSonames{
		{Base: "libdeepin_pw_check.so", Bits: 64}: {deepinFull: "deepin-pw-check"},
		{Base: "libten.so", Bits: 64}:             {"10": "ten"},
		{Base: "libcmark-gfm.so", Bits: 64}:       {"0.29.0.gfm.14": pkgCmarkGfm},
	}

	tests := []struct {
		need          string
		wantSatisfied bool
	}{
		{"libdeepin_pw_check.so.1", true},
		{"libten.so.1", false},
		{"libcmark-gfm.so.0.29.0.gfm.13", false},
	}
	for _, tt := range tests {
		s := soname{Name: tt.need, Bits: 64}
		if got := provided.satisfied(s); got != tt.wantSatisfied {
			t.Errorf("satisfied(%s) = %v, want %v", tt.need, got, tt.wantSatisfied)
		}
		if got := provided.mismatch(s); (got == nil) != tt.wantSatisfied {
			t.Errorf("mismatch(%s) = %v, want mismatch %v", tt.need, got, !tt.wantSatisfied)
		}
		stale := staleRecorded([]string{s.String()}, provided)
		if (len(stale) == 0) != tt.wantSatisfied {
			t.Errorf("staleRecorded(%s) = %v, want stale %v", tt.need, mismatchStrings(stale), !tt.wantSatisfied)
		}
	}
}

// testIndexes are the same repo state with and without its file-list part:
// libfile.so is only shipped as a file at 1, while a provides entry carries its
// base at 2 only, as when two packages ship the same base differently.
func testIndexes() (complete, incomplete sonameIndex) {
	provides := func() providedSonames {
		return providedSonames{
			{Base: "liblowdown.so", Bits: 64}: {"4": "lowdown"},
			{Base: "libfile.so", Bits: 64}:    {"2": "other-lib"},
		}
	}
	incomplete = sonameIndex{provided: provides()}
	complete = sonameIndex{provided: provides(), complete: true,
		filesByPkg: map[string][]sonameKey{"file": {{Base: "libfile.so", Bits: 64}}}}
	complete.provided.merge(providedSonames{{Base: "libfile.so", Bits: 64}: {"1": "file"}})
	return complete, incomplete
}

func TestSonameIndexBaseline(t *testing.T) {
	t.Parallel()

	complete, incomplete := testIndexes()
	scan := &packageSonames{
		Needed: map[soname]struct{}{
			{Name: "liblowdown.so.4", Bits: 64}: {},
			{Name: "libfile.so.1", Bits: 64}:    {},
		},
		Shipped: map[string]struct{}{},
	}

	got, marked := complete.baseline(scan)
	if want := []string{"libfile.so.1|64", "liblowdown.so.4|64"}; !slices.Equal(got, want) || !marked {
		t.Errorf("complete: baseline = %v marked %v, want %v marked", got, marked, want)
	}
	got, marked = incomplete.baseline(scan)
	if want := []string{"liblowdown.so.4|64"}; !slices.Equal(got, want) || marked {
		t.Errorf("incomplete: baseline = %v marked %v, want %v unmarked", got, marked, want)
	}
}

func TestRecordedVerdict(t *testing.T) {
	t.Parallel()

	complete, incomplete := testIndexes()
	good := []string{"liblowdown.so.4|64"}
	stale := []string{"liblowdown.so.3|64"}
	// fine against the file lists, stale against the provides part alone
	fileDerived := []string{"libfile.so.1|64"}

	tests := []struct {
		desc         string
		recorded     []string
		marked       bool
		index        sonameIndex
		budget       bool
		wantStale    bool
		wantBackfill bool
	}{
		{"complete, marked, fine", good, true, complete, true, false, false},
		{"complete, unmarked, fine: re-scanned", good, false, complete, true, false, true},
		{"complete, never scanned", nil, false, complete, true, false, true},
		{"complete, unmarked, budget spent", good, false, complete, false, false, false},
		{"complete, unmarked, stale: purged, not backfilled", stale, false, complete, true, true, false},
		{"complete, marked, stale", stale, true, complete, true, true, false},
		{"complete, marked file-derived entry", fileDerived, true, complete, true, false, false},
		{"incomplete, marked file-derived entry: neither judged nor backfilled", fileDerived, true, incomplete, true, false, false},
		{"incomplete, marked, stale: waits for a complete cycle", stale, true, incomplete, true, false, false},
		{"incomplete, unmarked, stale against provides", stale, false, incomplete, true, true, false},
		{"incomplete, unmarked, fine", good, false, incomplete, true, false, false},
		{"incomplete, never scanned", nil, false, incomplete, true, false, false},
	}
	for _, tt := range tests {
		gotStale, gotBackfill := recordedVerdict(tt.recorded, tt.marked, tt.index, tt.budget)
		if (len(gotStale) > 0) != tt.wantStale || gotBackfill != tt.wantBackfill {
			t.Errorf("%s: stale %v backfill %v, want stale %v backfill %v", tt.desc,
				mismatchStrings(gotStale), gotBackfill, tt.wantStale, tt.wantBackfill)
		}
	}
}
