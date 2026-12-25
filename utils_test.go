package main

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v2"
)

// Versions are named after the case that produced this pair of helpers: upstream
// tagged obs-studio 32.2.1-4 as an mbedtls3 rebuild for staging while extra kept
// 32.2.1-3, and building from main published a package whose dependency no
// released repo carried.
const (
	// verReleased is what upstream published; verStaged is the tag sitting on
	// main for a repo upstream has not promoted yet.
	verReleased = "32.2.1-3"
	verStaged   = "32.2.1-4"
	// verStateStale is a version state.git still records after upstream moved
	// on to verSyncAhead.
	verStateStale = "3.6.5-1"
	verSyncAhead  = "3.6.7-1"
)

func TestDriftToMain(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		syncVer  string
		stateVer string
		repoVer  string
		want     bool
	}{
		// state.git is current: main may hold tags upstream has not released,
		// so the pinned tag is the only safe ref.
		{"state-current-never-built", verReleased, verReleased, "", false},
		{"state-current-ordinary-update", verReleased, verReleased, "32.1.2-7.1", false},
		// state.git lags what upstream published: main is where the truth is.
		{"state-stale-never-built", verSyncAhead, verStateStale, "", true},
		{"state-stale-behind-upstream", verSyncAhead, verStateStale, "3.6.5-1.1", true},
		// state.git still stale, but we already published what upstream has:
		// nothing left to chase, and rebuilding every cycle is the loop that
		// comparing against repoVer alone was meant to stop.
		{"state-stale-caught-up", verSyncAhead, verStateStale, "3.6.7-1.1", false},
		{"state-stale-ahead-of-upstream", verSyncAhead, verStateStale, "3.6.7-2.1", false},
		// we built from the pinned tag before the mirror synced.
		{"mirror-behind-state", "32.2.1-2", verReleased, "32.2.1-3.1", false},
		{"epoch-beats-pkgver", "1:1.0-1", "9.0-1", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := driftToMain(tc.syncVer, tc.stateVer, tc.repoVer); got != tc.want {
				t.Errorf("driftToMain(%q, %q, %q) = %v, want %v",
					tc.syncVer, tc.stateVer, tc.repoVer, got, tc.want)
			}
		})
	}
}

func TestAheadOfUpstream(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		ver      string
		stateVer string
		syncVer  string
		want     bool
	}{
		// main carried a tag staged but never released: no repo has it.
		{"staged-tag", verStaged, verReleased, verReleased, true},
		// legitimate drift rebuild: state.git lags, the mirror does carry it.
		{"drift-rebuild-matches-mirror", verSyncAhead, verStateStale, verSyncAhead, false},
		// built from the pinned tag before the mirror synced.
		{"ahead-of-mirror-only", verReleased, verReleased, "32.2.1-2", false},
		{"in-step", verReleased, verReleased, verReleased, false},
		{"behind-both", "32.1.2-7", verReleased, verReleased, false},
		{"epoch-beats-pkgver", "1:1.0-1", "9.0-1", "9.0-1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := aheadOfUpstream(tc.ver, tc.stateVer, tc.syncVer); got != tc.want {
				t.Errorf("aheadOfUpstream(%q, %q, %q) = %v, want %v",
					tc.ver, tc.stateVer, tc.syncVer, got, tc.want)
			}
		})
	}
}

func TestUpstreamVersion(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		repoVer string
		want    string
	}{
		// the cases found stranded in the repos, where the Version column had
		// already been rewritten and RepoVersion was the only record left.
		{"ouch", "0.8.1-1.1", "0.8.1-1"},
		{"python-hypothesis", "6.165.2-1.1", "6.165.2-1"},
		{"ruby-debug", "3.4.3-2.1", "3.4.3-2"},
		{"obs-studio", verStaged + ".1", verStaged},
		{"epoch-kept", "1:1.2.0-2.1", "1:1.2.0-2"},
		// no build number appended: already the upstream version. Stripping the
		// last dot of the whole string would wrongly yield "32.2" here, which is
		// why the search is anchored after the last dash.
		{"no-build-number", verReleased, verReleased},
		// upstream pkgrel carrying its own dot: lands below the real version,
		// which misses a purge rather than causing a wrong one.
		{"dotted-upstream-pkgrel", "1.0-4.2", "1.0-4"},
		{"single-digit-pkgver", "1-1.1", "1-1"},
		{"no-dash", "garbage", "garbage"},
		{"empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := upstreamVersion(tc.repoVer); got != tc.want {
				t.Errorf("upstreamVersion(%q) = %q, want %q", tc.repoVer, got, tc.want)
			}
		})
	}
}

// fakeDirEntry is the minimum of os.DirEntry sweepTargets reads.
type fakeDirEntry struct {
	name string
	dir  bool
}

func (f fakeDirEntry) Name() string      { return f.name }
func (f fakeDirEntry) IsDir() bool       { return f.dir }
func (f fakeDirEntry) Type() fs.FileMode { return 0 }

// never called: sweepTargets reads only Name and IsDir.
func (f fakeDirEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrInvalid }

func TestSweepTargets(t *testing.T) {
	t.Parallel()

	// the pristine chroot and its lock share this directory with the working
	// copies, and everything sweepTargets returns is deleted.
	entries := []os.DirEntry{
		fakeDirEntry{name: pristineChroot, dir: true},
		fakeDirEntry{name: pristineChroot + ".lock", dir: false},
		fakeDirEntry{name: "build_26b4fa2f-4aaf-4f37-82da-9199770a8975", dir: true},
		fakeDirEntry{name: "build_26b4fa2f-4aaf-4f37-82da-9199770a8975.lock", dir: false},
		fakeDirEntry{name: "build_3dba0086-3139-4bfa-b02a-830b45f39a26", dir: true},
		// no chrootPrefix: not ours, must survive
		fakeDirEntry{name: "buildsomething", dir: true},
		fakeDirEntry{name: "somedir", dir: true},
	}

	copies, locks := sweepTargets(entries)

	wantCopies := []string{
		"build_26b4fa2f-4aaf-4f37-82da-9199770a8975",
		"build_3dba0086-3139-4bfa-b02a-830b45f39a26",
	}
	if !slices.Equal(copies, wantCopies) {
		t.Errorf("copies = %q, want %q", copies, wantCopies)
	}

	wantLocks := []string{"build_26b4fa2f-4aaf-4f37-82da-9199770a8975.lock"}
	if !slices.Equal(locks, wantLocks) {
		t.Errorf("locks = %q, want %q", locks, wantLocks)
	}

	for _, name := range append(append([]string{}, copies...), locks...) {
		if name == pristineChroot || name == pristineChroot+".lock" {
			t.Fatalf("sweepTargets selected the pristine chroot %q for deletion", name)
		}
	}
}

func TestSweepTargetsEmpty(t *testing.T) {
	t.Parallel()

	// ReadDir on a missing directory yields no entries, which must be a no-op
	// rather than a nil-deref or a blanket match.
	copies, locks := sweepTargets(nil)
	if len(copies) != 0 || len(locks) != 0 {
		t.Errorf("sweepTargets(nil) = %q, %q, want empty", copies, locks)
	}
}

func TestSplitPkgRel(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		pkgrel      string
		wantBase    string
		wantBuildNo int
		wantErr     bool
	}{
		{"plain pkgrel carries no build number", "1", "1", 0, false},
		{"our own build number", "1.3", "1", 3, false},
		{"upstream pkgrel with our build number on top", "1.2.5", "1.2", 5, false},
		{"non-numeric trailing component", "1.beta", "", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			base, buildNo, err := splitPkgRel(tc.pkgrel)
			if (err != nil) != tc.wantErr {
				t.Fatalf("splitPkgRel(%q) error = %v, wantErr %t", tc.pkgrel, err, tc.wantErr)
			}
			if base != tc.wantBase || buildNo != tc.wantBuildNo {
				t.Errorf("splitPkgRel(%q) = %q, %d, want %q, %d",
					tc.pkgrel, base, buildNo, tc.wantBase, tc.wantBuildNo)
			}
		})
	}
}

// TestPclmulOnlyFromV3Up guards what each feature level is allowed to assume.
// PCLMULQDQ is part of no x86-64 level, and x86-64-v2's baseline is Nehalem,
// which predates the instruction, so a v2 build carrying -mpclmul ships packages
// that SIGILL on CPUs the dynamic linker reports as supported: liblzma put
// pclmulqdq straight into lzma_crc32 and took pacman down with it. Every CPU
// meeting x86-64-v3 has the instruction, so it stays enabled from v3 up, for
// Fortran and Rust as much as for C.
// https://somegit.dev/ALHP/ALHP.GO/issues/302
// https://somegit.dev/ALHP/ALHP.GO/issues/288
// https://somegit.dev/ALHP/ALHP.GO/issues/307
func TestPclmulOnlyFromV3Up(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(repoFile(t, flagConfig))
	if err != nil {
		t.Fatalf("read %s: %v", flagConfig, err)
	}
	var flagCfg map[string]any
	if err := yaml.Unmarshal(raw, &flagCfg); err != nil {
		t.Fatalf("parse %s: %v", flagConfig, err)
	}

	// Each subsection runs against a stub carrying only its own variable: the
	// others key off makepkg.conf variables the stub deliberately does not carry.
	subsectionOf := func(section any, key string) any {
		s, ok := section.(map[any]any)
		if !ok {
			return nil
		}
		flags, ok := s[key]
		if !ok {
			return nil
		}
		return map[any]any{key: flags}
	}
	stubs := map[string]string{
		"cflags": `CFLAGS="-march=x86-64 -mtune=generic -O2"`,
		// devtools' fortran.conf spreads FFLAGS over several lines
		"fflags":    "FFLAGS=\"-march=x86-64 -mtune=generic -O2 -pipe -fno-plt \\\n        -fno-omit-frame-pointer\"",
		"rustflags": `RUSTFLAGS="-Cforce-frame-pointers=yes"`,
	}
	// -Ctarget-cpu=x86-64-v3 leaves PCLMULQDQ off just like -march does
	pclmul := map[string]string{"cflags": "-mpclmul", "fflags": "-mpclmul", "rustflags": "-Ctarget-feature=+pclmulqdq"}

	for _, tc := range []struct {
		march string
		want  bool
	}{
		{"x86-64-v2", false},
		{"x86-64-v3", true},
		{"x86-64-v4", true},
	} {
		for key, stub := range stubs {
			t.Run(tc.march+"/"+key, func(t *testing.T) {
				t.Parallel()

				got, err := parseFlagSection(subsectionOf(flagCfg["common"], key), stub, tc.march, 0)
				if err != nil {
					t.Fatalf("common section: %v", err)
				}
				got, err = parseFlagSection(subsectionOf(flagCfg[tc.march], key), got, tc.march, 0)
				if err != nil {
					t.Fatalf("%s section: %v", tc.march, err)
				}

				if has := strings.Contains(got, pclmul[key]); has != tc.want {
					t.Errorf("%s present = %t, want %t, in: %s", pclmul[key], has, tc.want, got)
				}
				if key == "rustflags" {
					if !strings.Contains(got, "-Ctarget-cpu="+tc.march) {
						t.Errorf("want -Ctarget-cpu=%s, in: %s", tc.march, got)
					}
					return
				}
				// replaced rather than appended, so the baseline -march is gone
				if n := strings.Count(got, "-march="); n != 1 || !strings.Contains(got, "-march="+tc.march) {
					t.Errorf("want exactly -march=%s, in: %s", tc.march, got)
				}
				if strings.Contains(got, "-mtune=generic") {
					t.Errorf("-mtune=generic not removed, in: %s", got)
				}
			})
		}
	}
}

// TestFlagSectionMissingTarget covers devtools rewording a default the flag config
// rewrites. Removing a flag that is not there used to panic, and replacing one
// that is not there silently dropped the replacement, -march included.
func TestFlagSectionMissingTarget(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		entry map[any]any
	}{
		{"remove", map[any]any{"-mtune=generic": nil}},
		{"replace", map[any]any{"-march=x86-64": "-march=$march$"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			section := map[any]any{"cflags": []any{tc.entry}}
			if _, err := parseFlagSection(section, `CFLAGS="-march=x86-64-v2 -O2"`, "x86-64-v3", 0); err == nil {
				t.Errorf("want an error for a flag missing from the conf")
			}
		})
	}
}

// TestMakepkgConfBuildDir covers PKGBUILDs that hardcode paths under /build, like
// jxrlib's .pc fixup. BUILDDIR must not be exported, or it leaks into the
// package's own build system. PKGDEST must stay unset because artifacts are
// collected from the PKGBUILD's directory.
// https://somegit.dev/ALHP/ALHP.GO/issues/305
func TestMakepkgConfBuildDir(t *testing.T) {
	t.Parallel()

	if _, err := os.Stat(makepkgConf); err != nil {
		t.Skipf("devtools not installed: %v", err)
	}
	workDir := t.TempDir()

	raw, err := os.ReadFile(repoFile(t, flagConfig))
	if err != nil {
		t.Fatalf("read %s: %v", flagConfig, err)
	}
	var flagCfg map[string]any
	if err := yaml.Unmarshal(raw, &flagCfg); err != nil {
		t.Fatalf("parse %s: %v", flagConfig, err)
	}
	if err := setupMakepkg(workDir, testMarchV3, 0, flagCfg); err != nil {
		t.Fatalf("setupMakepkg: %v", err)
	}

	for _, name := range []string{makepkg, makepkgLTO} {
		path := filepath.Join(workDir, makepkgDir, fmt.Sprintf(name, testMarchV3))
		cmd := exec.CommandContext(t.Context(), "bash", "--norc", "--noprofile", "-c",
			`source "$1" && declare -p BUILDDIR && echo "PKGDEST=${PKGDEST-unset}"`, "bash", path)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("source %s: %v: %s", name, err, out)
		}
		if got, want := string(out), "declare -- BUILDDIR=\"/build\"\nPKGDEST=unset\n"; got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

// repoFile returns the path of a file in the repository root, wherever below it
// the test runs.
func repoFile(t *testing.T, name string) string {
	t.Helper()

	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, name)
		}
		if dir == filepath.Dir(dir) {
			t.Fatal("not inside the repository")
		}
		dir = filepath.Dir(dir)
	}
}
