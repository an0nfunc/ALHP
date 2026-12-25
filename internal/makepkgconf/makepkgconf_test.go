package makepkgconf

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v2"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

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

	raw, err := os.ReadFile(testkit.RepoFile(t, FlagsFile))
	if err != nil {
		t.Fatalf("read %s: %v", FlagsFile, err)
	}
	var flagCfg map[string]any
	if err := yaml.Unmarshal(raw, &flagCfg); err != nil {
		t.Fatalf("parse %s: %v", FlagsFile, err)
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

	if _, err := os.Stat(DevtoolsConf); err != nil {
		t.Skipf("devtools not installed: %v", err)
	}
	workDir := t.TempDir()

	raw, err := os.ReadFile(testkit.RepoFile(t, FlagsFile))
	if err != nil {
		t.Fatalf("read %s: %v", FlagsFile, err)
	}
	var flagCfg map[string]any
	if err := yaml.Unmarshal(raw, &flagCfg); err != nil {
		t.Fatalf("parse %s: %v", FlagsFile, err)
	}
	if err := Write(workDir, testkit.MarchV3, 0, flagCfg); err != nil {
		t.Fatalf("Write: %v", err)
	}

	for _, name := range []string{File, FileNoLTO} {
		path := filepath.Join(workDir, Dir, fmt.Sprintf(name, testkit.MarchV3))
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
