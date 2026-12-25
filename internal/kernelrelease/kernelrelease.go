// Package kernelrelease gives a rebuilt kernel the same release string as Arch's,
// so modules built elsewhere still load.
package kernelrelease

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Kernel release pinning.
//
// Arch's kernel PKGBUILDs derive the kernel release from $pkgrel, so our pkgrel
// bump would publish linux 7.3.6.arch1-2.1 as release 7.3.6-arch1-2.1. Arch
// builds without CONFIG_MODVERSIONS, so a module loads only if its vermagic
// names the running release, and every prebuilt module package (nvidia-open,
// acpi_call, ...) targets Arch's 7.3.6-arch1-2. ALHP kernels therefore keep
// upstream's release, matched by line shape so a new kernel pkgbase needs no
// listing here, and carry a distinct build host so they stay identifiable.

// kernelBuildHost replaces Arch's KBUILD_BUILD_HOST in a pinned PKGBUILD.
const kernelBuildHost = "alhp"

var (
	rePkgrelRef       = regexp.MustCompile(`\$\{pkgrel\}|\$pkgrel\b`)
	reKbuildBuildHost = regexp.MustCompile(`(?m)^(\s*(?:export\s+)?KBUILD_BUILD_HOST=).*$`)
	reUpstreamPkgrel  = regexp.MustCompile(`^\d+(?:\.\d+)?$`)
)

// Pin returns pkgbuild with upstreamPkgrel substituted for
// $pkgrel and ${pkgrel} on every line that names a localversion file, and
// with KBUILD_BUILD_HOST set to kernelBuildHost. pinned reports whether a
// localversion line was rewritten; when none was, out equals pkgbuild.
// It errors when a line qualifies but upstreamPkgrel is not
// integer[.integer].
func Pin(pkgbuild, upstreamPkgrel string) (out string, pinned bool, err error) {
	lines := strings.Split(pkgbuild, "\n")
	for i, line := range lines {
		if !strings.Contains(line, "localversion") || !rePkgrelRef.MatchString(line) {
			continue
		}
		// lands in shell source, so accept only pkgrel syntax
		if !reUpstreamPkgrel.MatchString(upstreamPkgrel) {
			return "", false, fmt.Errorf("upstream pkgrel %q is not integer[.integer]", upstreamPkgrel)
		}
		lines[i] = rePkgrelRef.ReplaceAllLiteralString(line, upstreamPkgrel)
		pinned = true
	}
	if !pinned {
		return pkgbuild, false, nil
	}

	out = reKbuildBuildHost.ReplaceAllString(strings.Join(lines, "\n"), "${1}"+kernelBuildHost)
	return out, true, nil
}

// Unpinned returns, sorted, the releases that carry
// buildPkgrel as a hyphen-delimited component.
func Unpinned(releases map[string]struct{}, buildPkgrel string) []string {
	var drift []string
	for release := range releases {
		if slices.Contains(strings.Split(release, "-"), buildPkgrel) {
			drift = append(drift, release)
		}
	}
	slices.Sort(drift)
	return drift
}
