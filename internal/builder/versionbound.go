package builder

import (
	"context"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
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
