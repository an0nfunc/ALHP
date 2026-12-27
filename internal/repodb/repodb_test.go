package repodb

import (
	"slices"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestSplitFullRepo(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		fullRepo string
		repo     dbpackage.Repository
		march    string
	}{
		{"core-" + testkit.MarchV3, dbpackage.RepositoryCore, testkit.MarchV3},
		{"extra-" + testkit.MarchV2, dbpackage.RepositoryExtra, testkit.MarchV2},
		{"multilib-" + testkit.MarchV4, dbpackage.RepositoryMultilib, testkit.MarchV4},
	} {
		repo, march := SplitRepo(tc.fullRepo)
		if repo != tc.repo || march != tc.march {
			t.Errorf("SplitRepo(%q) = %q, %q, want %q, %q", tc.fullRepo, repo, march, tc.repo, tc.march)
		}
		if err := dbpackage.RepositoryValidator(repo); err != nil {
			t.Errorf("SplitRepo(%q): %v", tc.fullRepo, err)
		}
	}
}

func TestParseRepoDBListing(t *testing.T) {
	t.Parallel()

	const fullRepo = "extra-x86-64-v3"
	out := testkit.DescEntry("qt6-base-6.10.1-1.1-x86_64.pkg.tar.zst", "qt6-base", "qt6-base", "6.10.1-1.1") +
		testkit.DescEntry("qt6-xcb-private-headers-6.10.1-1.1-x86_64.pkg.tar.zst", "qt6-xcb-private-headers", "qt6-base", "6.10.1-1.1") +
		testkit.DescEntry(testkit.OtherFile, "other", "", "1.0-1.1") +
		testkit.DescEntry("ldc-3:1.42.0-1.1-x86_64.pkg.tar.zst", "ldc", "ldc", "3:1.42.0-1.1")

	want := []Entry{
		{Name: "qt6-base", Base: "qt6-base", Version: "6.10.1-1.1",
			Filename: "qt6-base-6.10.1-1.1-x86_64.pkg.tar.zst", FullRepo: fullRepo, Size: 1024},
		{Name: "qt6-xcb-private-headers", Base: "qt6-base", Version: "6.10.1-1.1",
			Filename: "qt6-xcb-private-headers-6.10.1-1.1-x86_64.pkg.tar.zst", FullRepo: fullRepo, Size: 1024},
		{Name: "other", Base: "other", Version: "1.0-1.1", Filename: testkit.OtherFile, FullRepo: fullRepo, Size: 1024},
		{Name: "ldc", Base: "ldc", Version: "3:1.42.0-1.1",
			Filename: "ldc-3:1.42.0-1.1-x86_64.pkg.tar.zst", FullRepo: fullRepo, Size: 1024},
	}
	if got := Parse(out, fullRepo); !slices.Equal(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if got := Parse("", fullRepo); len(got) != 0 {
		t.Errorf("empty input: got %+v", got)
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
