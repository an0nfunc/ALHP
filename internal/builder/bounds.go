package builder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"github.com/Morganamilo/go-srcinfo"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/versionbound"
)

// boundHK reports published packages whose version defeats an upstream
// conflicts or replaces entry written against them, so a merge upstream can be
// announced before users run into the file conflicts it causes.
//
// Runs after the per-repo passes, not inside them: a package that left the repos
// this cycle no longer has a row to find here, and is reported from its artifact
// at the point the row is deleted instead.
//
// Counts rather than calling versionbound.ReportDefeated, because this condition
// holds every cycle until the declaring package next rebuilds, and a per-entry
// warning on that shape repeats forever. The purge and artifact sites are the ones that
// fire once and carry the actionable pacman -Rdd line; here one count per repo
// and the gauge carry the trend.
func boundHK(ctx context.Context) error {
	bounds := buildManager.bounds()

	// seeded so a repo that clears its last violation reports the zero. A gauge
	// child persists once set, so leaving it absent pins the last reading
	defeated := make(map[string]int, len(repos))
	for _, fullRepo := range repos {
		defeated[fullRepo] = 0
	}

	dbPkgs, err := db.DBPackage.Query().Where(
		dbpackage.RepoVersionNotNil(),
		dbpackage.RepoVersionNEQ(""),
	).All(ctx)
	if err != nil {
		return err
	}

	for _, dbPkg := range dbPkgs {
		fullRepo := dbPkg.Repository.String() + "-" + dbPkg.March
		for _, pkgname := range dbPkg.Packages {
			if len(bounds.ViolatedBy(pkgname, dbPkg.RepoVersion)) > 0 {
				defeated[fullRepo]++
			}
		}
	}

	for fullRepo, n := range defeated {
		buildManager.metrics.defeatedBoundPackages.WithLabelValues(fullRepo).Set(float64(n))
		if n > 0 {
			log.Infof("[HK/%s] %d published packages above an upstream conflicts/replaces bound", fullRepo, n)
		}
	}
	return nil
}

// Rewriting the upper-bounded conflicts/replaces entries our pkgrel bump defeats.
//
// See package versionbound for the failure this fixes. The transform is exact
// rather than a fudge: the only versions increasePkgRel publishes are V-R.N, so
//
//	name<=V-R   becomes   name<V-(R+1)
//
// which every build number satisfies (3.26.4-5.1 < 3.26.4-6) while upstream's
// own V-(R+1) stays excluded, because the operator is strict.
//
// PKGBUILD text is rewritten here, which the rest of ALHP deliberately avoids:
// the only other edits are rePkgRel, line-anchored on a variable every PKGBUILD
// must define, and kernelrelease.Pin, limited to PKGBUILDs that write $pkgrel
// into a localversion file. What makes this one acceptable is that the result
// is proven before the package can ship, by prepareBoundRewrite's three
// assertions and the artifact check in checkArtifactBounds. A rewrite that
// cannot be proven is reverted and the package builds exactly as it does today.
//
// Scope is deliberately narrow. Only `<=` is rewritten:
//
//   - `<` cannot be fixed. Against a fractional bound the version upstream
//     excludes and the version we publish are the same string.
//   - `=` would need an AND of two constraints, which a single pacman entry
//     cannot express.
//
// Both are also almost always written without a pkgrel, which makes them immune
// anyway: pacman compares only as far as the bound reaches, so a build number
// appended past it cannot change the result.

// errPkgbuildDirty reports a PKGBUILD left neither original nor proven, which is
// the one bound-rewrite failure the build must not continue through.
var errPkgbuildDirty = errors.New("PKGBUILD left in an unverified state")

// maxPkgbuildSize bounds the text versionbound.Spans will scan. Its paren handling is
// quadratic on an unbalanced run, so the cap sets the worst case: a megabyte of
// "(" takes minutes of one core, 256 KiB well under a minute. The largest real
// PKGBUILD is an order of magnitude below this, so refusing above it costs
// nothing real.
const maxPkgbuildSize = 256 << 10

// prepareBoundRewrite rewrites the upper-bounded conflicts/replaces entries in
// this package's PKGBUILD, keeping the result only if it can be proven correct.
//
// Must run before increasePkgRel, so the bound edit is the only one in flight,
// and before nextBuildNo, so a refusal costs no build number.
//
// The "before" snapshot is whatever p.Srcinfo already holds, which in production
// is the committed .SRCINFO genQueue fetched over HTTP rather than output from
// genSrcinfo. Assertion B therefore compares two producers, and a push landing
// between that fetch and the clone shows up as "changed more than the bounds"
// rather than as the version skew it really is. That fails closed, which is why
// it is acceptable, but it is the first thing to check when the message appears.
//
// A refusal is not an error: the package builds exactly as it does today, which
// is a package that still carries the bug and gets reported by
// versionbound.ReportDefeated rather than a package that goes missing.
func (p *ProtoPackage) prepareBoundRewrite(ctx context.Context) error {
	if p.Srcinfo == nil {
		if err := p.genSrcinfo(ctx); err != nil {
			return fmt.Errorf("error generating srcinfo: %w", err)
		}
	}

	targets := versionbound.Targets(p.Srcinfo)
	if len(targets) == 0 {
		return nil
	}

	// stat first, so an oversize PKGBUILD is refused before it is allocated
	info, err := os.Stat(p.Pkgbuild)
	if err != nil {
		return err
	}
	if info.Size() > maxPkgbuildSize {
		return fmt.Errorf("PKGBUILD is %d bytes, above the %d the bound scan will read", info.Size(), maxPkgbuildSize)
	}

	original, err := os.ReadFile(p.Pkgbuild)
	if err != nil {
		return err
	}
	if len(original) > maxPkgbuildSize {
		return fmt.Errorf("PKGBUILD grew to %d bytes, above the %d the bound scan will read", len(original), maxPkgbuildSize)
	}

	spans, err := versionbound.Spans(string(original))
	if err != nil {
		return fmt.Errorf("cannot delimit conflicts/replaces arrays: %w", err)
	}

	rewritten, counts := versionbound.Substitute(string(original), spans, targets)

	// assertion A: every target was found, and never more often than the srcinfo
	// says it occurs. More textual hits than entries means the literal also lives
	// somewhere the srcinfo cannot see, so the proof below would not cover it
	for _, t := range targets {
		switch {
		case counts[t.Old] == 0:
			return fmt.Errorf("bound %q resolved by makepkg but not found in the PKGBUILD text", t.Old)
		case counts[t.Old] > t.Entries:
			return fmt.Errorf("bound %q replaced %d times but carries only %d srcinfo entries",
				t.Old, counts[t.Old], t.Entries)
		}
	}

	// defined before the write, because os.WriteFile truncates before it writes:
	// a failure partway leaves the PKGBUILD destroyed, and building against that
	// fails the package and purges what is published
	revert := func(cause error) error {
		if err := os.WriteFile(p.Pkgbuild, original, 0o644); err != nil { //nolint:gosec
			// the PKGBUILD is now neither the original nor a proven rewrite, so
			// the build must not proceed against it
			return fmt.Errorf("%w: %w (reverting it failed: %w)", errPkgbuildDirty, cause, err)
		}

		return cause
	}

	if err := os.WriteFile(p.Pkgbuild, []byte(rewritten), 0o644); err != nil { //nolint:gosec
		return revert(err)
	}

	after, err := p.reparseSrcinfo(ctx)
	if err != nil {
		return revert(err)
	}

	// assertion B: conflicts and replaces carry the rewritten bounds and every
	// other field, per-split and per-arch overrides included, is untouched
	if want := versionbound.WantSrcinfo(p.Srcinfo, targets); !reflect.DeepEqual(want, after) {
		return revert(fmt.Errorf("rewrite changed more than the bounds in %s", p.Pkgbase))
	}

	// assertion C: nothing rewritable is left. Redundant given B, since want is
	// before with every <= form replaced by a < form and versionbound.Rewritten never
	// matches those, so it is kept only as a cheap independent check that does
	// not share B's comparison
	if leftover := versionbound.Targets(after); len(leftover) > 0 {
		return revert(fmt.Errorf("%d bound(s) in %s survived the rewrite", len(leftover), p.Pkgbase))
	}

	for _, t := range targets {
		log.Infof("[P] %s->%s rewrote bound %s -> %s", p.FullRepo, p.Pkgbase, t.Old, t.New)
	}
	p.Srcinfo = after

	return nil
}

// reparseSrcinfo reads the srcinfo of the PKGBUILD as it stands now. genSrcinfo
// cannot be used because it caches on p.Srcinfo, which still holds the snapshot
// the comparison needs.
func (p *ProtoPackage) reparseSrcinfo(ctx context.Context) (*srcinfo.Srcinfo, error) {
	return printSrcinfo(ctx, p.Pkgbuild)
}

// checkArtifactBounds reports rewritable bounds that survived into the built
// artifacts, and returns how many it found.
//
// This is the only check that sees the real bash evaluation. `makepkg
// --printsrcinfo` is a lint-grade approximation: extract_function_variable greps
// the `declare -f` body and evals each assignment in the PKGBUILD's GLOBAL scope,
// so a function-local variable resolves empty and a bound built from one is
// reported truncated at exit 0. prepareBoundRewrite's assertions all pass on such
// a package, because the bound it can see is not rewritable, while the artifact
// carries the real one.
//
// Reports without discarding, deliberately. A surviving bound means the artifact
// is what ALHP ships today, so removing it costs users a package and a rebuild
// would produce the same thing. Partial rewrites need no special handling either:
// pacman treats every partial state as at least as good as none. A rewritten
// replaces with a stale conflicts still removes the old package, and a rewritten
// conflicts with a stale replaces turns a mid-transaction file conflict into a
// prompt before anything is downloaded.
func (p *ProtoPackage) checkArtifactBounds() int {
	found := 0
	for _, pkgFile := range p.runtimePkgFiles() {
		bounds, err := versionbound.InPackage(pkgFile)
		if err != nil {
			log.Warningf("[P] %s->%s unable to read artifact bounds: %v", p.FullRepo, p.Pkgbase, err)
			continue
		}

		for _, bound := range bounds {
			if next, ok := versionbound.Rewritten(bound); ok {
				found++
				log.Warningf("[P] %s->%s published %s with %q, which our build numbers defeat; "+
					"expected %s", p.FullRepo, p.Pkgbase, filepath.Base(pkgFile), bound, next)
			}
		}
	}

	return found
}
