// Package pkgver takes package versions apart. ALHP counts its own builds in the
// last part of the pkgrel, so a version it publishes always differs from the one
// Arch released.
package pkgver

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Jguer/go-alpm/v2"
)

// Construct joins the parts of a version the way pacman writes it.
func Construct(pkgver, pkgrel, epoch string) string {
	if epoch == "" {
		return pkgver + "-" + pkgrel
	}
	return epoch + ":" + pkgver + "-" + pkgrel
}

// Tag returns the name of the tag Arch's packaging repos give version. Git allows
// neither ":" nor "~" in one.
func Tag(version string) string {
	return strings.NewReplacer(":", "-", "~", ".").Replace(version)
}

// Drifted reports whether a package must be built from the tag of the version
// upstream publishes instead of the tag state.git pins.
//
// syncVer is what upstream actually publishes, stateVer what state.git records,
// repoVer what we published ourselves (empty when we never built it). Drift is
// state.git lagging upstream, so only syncVer against stateVer decides it:
// comparing against repoVer instead would call every ordinary update drift, since
// we are behind upstream by definition until we build it.
//
// repoVer gates the rebuild rather than defining drift. Once we have caught up
// with upstream there is nothing left to chase, which is what stops a stale state
// file from re-triggering a build every cycle.
func Drifted(syncVer, stateVer, repoVer string) bool {
	if alpm.VerCmp(syncVer, stateVer) <= 0 {
		return false
	}
	return repoVer == "" || alpm.VerCmp(syncVer, repoVer) > 0
}

// AheadOfUpstream reports whether ver is a version no upstream repo carries, like
// one that was only tagged for testing or staging.
//
// Being ahead of stateVer alone is a legitimate drift rebuild, and being ahead of
// syncVer alone is just building before the mirror synced. Both together mean
// nothing upstream has this version, and its dependencies may not be installable.
func AheadOfUpstream(ver, stateVer, syncVer string) bool {
	return alpm.VerCmp(ver, stateVer) > 0 && alpm.VerCmp(ver, syncVer) > 0
}

// Upstream strips the build number increasePkgRel appends to pkgrel,
// recovering the upstream version a published artifact was built from.
//
// RepoVersion is the only durable record of what we published, but it carries
// that build number, and "1.0-1.1" outranks its own upstream "1.0-1": fed to
// AheadOfUpstream unstripped it would match every package we ever built.
//
// The build number is always the last dot-separated component of pkgrel, so the
// search is anchored after the last dash; stripping the last dot of the whole
// string would turn a plain "1.2.3-1" into "1.2". When upstream's own pkgrel
// carries a dot, the result lands below the real version rather than above it,
// which misses a purge rather than causing a wrong one.
func Upstream(repoVer string) string {
	dash := strings.LastIndex(repoVer, "-")
	if dash < 0 {
		return repoVer
	}
	pkgrel := repoVer[dash+1:]
	dot := strings.LastIndex(pkgrel, ".")
	if dot < 0 {
		return repoVer
	}
	return repoVer[:dash+1] + pkgrel[:dot]
}

// PkgRel returns the pkgrel component of a full version. A version carrying no
// dash yields the whole string, which SplitPkgRel reads as having no build
// number.
func PkgRel(version string) string {
	return version[strings.LastIndex(version, "-")+1:]
}

// SplitPkgRel reads the build number off a pkgrel using the same rule as
// Upstream, the last dot-separated component. Upstream pkgrels carry a
// dot of their own often enough that the trailing component cannot be assumed to
// be ours. A pkgrel without one reports 0, below every number increasePkgRel
// hands out.
func SplitPkgRel(pkgrel string) (base string, buildNo int, err error) {
	dot := strings.LastIndex(pkgrel, ".")
	if dot < 0 {
		return pkgrel, 0, nil
	}

	buildNo, err = strconv.Atoi(pkgrel[dot+1:])
	if err != nil {
		return "", 0, fmt.Errorf("error while reading buildNo from pkgrel %q: %w", pkgrel, err)
	}

	return pkgrel[:dot], buildNo, nil
}
