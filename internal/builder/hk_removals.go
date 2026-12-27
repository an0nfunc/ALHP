package builder

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/versionbound"
)

// removal takes one package out because it is no longer in Arch or lacks files, or a
// file no row claims.
type removal struct {
	pkg    *ProtoPackage
	reason string
	// orphan is the pkgbase of a file without a row, or its name if that can't be read
	orphan string
	// file is the published file that showed it, "" if the row did
	file pkgfile.Package
	// purge withdraws the published files, deleteRow deletes the row
	purge, deleteRow bool
	// rebuild queues the package again
	rebuild bool
}

// removals collects what one housekeeping pass over a repo found to have left Arch.
// A broken sync database or an empty state checkout makes every package look like
// that, a lost package database makes every file look like an orphan, and a repo
// directory that is only partly there makes packages look incomplete. So whether to
// remove any is decided once all of them are known. A row is in it at most once.
type removals []removal

// has reports whether the package of a row is already to be removed.
func (r removals) has(row *ent.DBPackage) bool {
	return slices.ContainsFunc(r, func(rem removal) bool { return rem.pkg.DBPackage != nil && rem.pkg.DBPackage.ID == row.ID })
}

// implausible returns why the removals are too many to be believed among the rows of
// the repo, "" if they are not. The published ones have a limit of their own, or a
// repo with many rows and few published packages could lose all of those. Orphans
// count as published ones, by pkgbase, since a split package leaves many files.
func (r removals) implausible(rows []*ent.DBPackage) string {
	published := 0
	for _, row := range rows {
		if row.RepoVersion != "" {
			published++
		}
	}
	removed, withdrawn, orphans := 0, 0, make(map[string]struct{})
	for _, rem := range r {
		if rem.pkg.DBPackage == nil {
			orphans[rem.orphan] = struct{}{}
			continue
		}
		removed++
		if rem.purge || rem.pkg.DBPackage.RepoVersion != "" {
			withdrawn++
		}
	}
	withdrawn += len(orphans)
	if !tooMany(removed, len(rows)) && !tooMany(withdrawn, published) {
		return ""
	}
	return fmt.Sprintf("%d packages to remove and %d to withdraw are too many for a repo of %d, %d of them published",
		removed, withdrawn, len(rows), published)
}

// apply removes the collected packages, or none if there are too many.
func (r removals) apply(ctx context.Context, fullRepo string, rows []*ent.DBPackage, bounds versionbound.Index) {
	if reason := r.implausible(rows); reason != "" {
		log.Errorf("[HK/%s] removing nothing: %s", fullRepo, reason)
		return
	}
	for _, rem := range r {
		rem.apply(ctx, bounds)
	}
}

func (r removal) apply(ctx context.Context, bounds versionbound.Index) {
	pkg := r.pkg
	log.Infof("[HK] %s->%s removing: %s", pkg.FullRepo, cmp.Or(purgeBase(pkg), r.orphan), r.reason)

	// the last point where the version we published for this pkgname still exists
	// anywhere. A package leaving the repos is what a merge upstream looks like from
	// here, so a bound defeated by our build number has to be reported now or not at all
	if r.file != "" {
		if n := versionbound.ReportDefeated(bounds, pkg.FullRepo, r.file.Name(), r.file.Version()); n > 0 {
			buildManager.metrics.defeatedBoundEntries.WithLabelValues(pkg.FullRepo, "purged").Add(float64(n))
		}
	}

	if r.deleteRow {
		if r.purge {
			if err := pkg.findPkgFiles(); err != nil {
				log.Errorf("[HK] %s->%s unable to get pkg-files: %v", pkg.FullRepo, pkg.Pkgbase, err)
				return
			}
		}
		// Deleting the row forfeits its build counter, so a package that returns under a
		// different repository restarts numbering. Accepted: keeping it would need the
		// counter to outlive the row it keys on.
		if err := db.DBPackage.DeleteOne(pkg.DBPackage).Exec(ctx); err != nil && !ent.IsNotFound(err) {
			log.Errorf("[HK] error deleting package %s->%s: %v", pkg.FullRepo, pkg.Pkgbase, err)
			return
		}
		pkg.DBPackage = nil
	}
	if r.rebuild {
		err := pkg.DBPackage.Update().ClearRepoVersion().ClearTagRev().SetStatus(dbpackage.StatusQueued).Exec(ctx)
		if err != nil {
			log.Errorf("[HK] error queueing %s->%s: %v", pkg.FullRepo, pkg.DBPackage.Pkgbase, err)
			return
		}
	}
	if r.purge {
		buildManager.repoPurge[pkg.FullRepo] <- []*ProtoPackage{pkg}
	}
}
