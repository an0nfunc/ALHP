package builder

import (
	"cmp"
	"context"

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
// remove any is decided once all of them are known.
type removals struct {
	list []removal
	rows map[int]struct{}
}

func (r *removals) add(rem removal) {
	r.list = append(r.list, rem)
	if rem.pkg.DBPackage == nil {
		return
	}
	if r.rows == nil {
		r.rows = make(map[int]struct{})
	}
	r.rows[rem.pkg.DBPackage.ID] = struct{}{}
}

// has reports whether the package of a row is already to be removed.
func (r *removals) has(row *ent.DBPackage) bool {
	_, ok := r.rows[row.ID]
	return ok
}

// plausible reports whether the removals are few enough among the rows of the repo
// to be believed. The published ones have a limit of their own, or a repo with many
// rows and few published packages could lose all of those. Orphans count as published
// ones, by pkgbase, since a split package leaves many files.
func (r *removals) plausible(rows []*ent.DBPackage) bool {
	published, withdrawn := 0, 0
	for _, row := range rows {
		if row.RepoVersion != "" {
			published++
		}
	}
	orphans := make(map[string]struct{})
	for _, rem := range r.list {
		if rem.orphan != "" {
			orphans[rem.orphan] = struct{}{}
		} else if rem.purge || rem.pkg.DBPackage.RepoVersion != "" {
			withdrawn++
		}
	}
	withdrawn += len(orphans)
	return len(r.rows) <= max(1, len(rows)/maxDBFixFraction) && withdrawn <= max(1, published/maxDBFixFraction)
}

// apply removes the collected packages, or none if there are too many.
func (r *removals) apply(ctx context.Context, fullRepo string, rows []*ent.DBPackage, bounds versionbound.Index) {
	if !r.plausible(rows) {
		log.Errorf("[HK/%s] %d packages and files to remove are too many for a repo of %d packages, removing none of them",
			fullRepo, len(r.list), len(rows))
		return
	}
	for _, rem := range r.list {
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
