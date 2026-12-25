package main

import (
	"context"
	"fmt"
	"github.com/Jguer/go-alpm/v2"
	log "github.com/sirupsen/logrus"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"strings"
	"sync"
	"time"
)

const defaultSigRecheckInterval = 24 * time.Hour

func sigRecheckInterval() time.Duration {
	return confDuration(conf.Housekeeping.SignatureRecheckInterval, defaultSigRecheckInterval,
		"housekeeping.signature_recheck_interval")
}

// defaultStuckBuiltTimeout is how long a row may sit at built with nothing staged
// before we treat the build as lost. movePackagesLive runs every cycle, so this
// only has to clear the longest plausible gap between the two.
const defaultStuckBuiltTimeout = time.Hour

func stuckBuiltTimeout() time.Duration {
	return confDuration(conf.Housekeeping.StuckBuiltTimeout, defaultStuckBuiltTimeout, "housekeeping.stuck_built_timeout")
}

// waitingMatches reports whether any staged artifact belongs to one of packages.
// Signatures are ignored: the caller globs only *.pkg.tar.zst, and a stray .sig
// alone is not a build we could publish.
func waitingMatches(files, packages []string) bool {
	for _, file := range files {
		if Contains(packages, Package(file).Name()) {
			return true
		}
	}
	return false
}

// hasWaitingArtifacts reports whether the waiting dir still holds a build for this
// row, which means movePackagesLive has yet to publish it and it must be left alone.
func hasWaitingArtifacts(fullRepo string, dbPkg *ent.DBPackage) bool {
	files, err := filepath.Glob(filepath.Join(conf.Basedir.Work, waitingDir, fullRepo, "*.pkg.tar.zst"))
	if err != nil {
		// an unreadable waiting dir is not evidence the build is gone
		log.Warningf("[HK] unable to read %s for %s: %v", waitingDir, fullRepo, err)
		return true
	}
	return waitingMatches(files, dbPkg.Packages)
}

func housekeeping(ctx context.Context, repo, march string, index sonameIndex, wg *sync.WaitGroup) error {
	defer wg.Done()
	fullRepo := repo + "-" + march
	log.Debugf("[%s] start housekeeping", fullRepo)
	packages, err := Glob(filepath.Join(conf.Basedir.Repo, fullRepo, "/**/*.pkg.tar.zst"))
	if err != nil {
		return err
	}

	if err := repoDBHK(ctx, fullRepo, packages); err != nil {
		log.Warningf("[HK/%s] repo-db check failed: %v", fullRepo, err)
	}

	// a stale soname is not stale for the users of this repo while we still serve
	// its provider old in this march, together with the rest of its release set
	keepServed := releaseSetsMode() == releaseModeEnforce
	idx := buildManager.depIndex.Load()

	// one snapshot for the whole pass, matching index
	bounds := buildManager.bounds()

	log.Debugf("[HK/%s] removing orphans, signature check", fullRepo)
	backfilled := 0
	for _, path := range packages {
		mPackage := Package(path)

		dbPkg, err := mPackage.DBPackage(ctx, db)
		switch {
		case ent.IsNotFound(err):
			log.Infof("[HK] removing orphan %s->%s", fullRepo, filepath.Base(path))
			pkg := &ProtoPackage{
				FullRepo: *mPackage.FullRepo(),
				PkgFiles: []string{path},
				March:    *mPackage.MArch(),
			}
			buildManager.repoPurge[pkg.FullRepo] <- []*ProtoPackage{pkg}
			continue
		case ent.IsNotSingular(err):
			// a stale row still claims this pkgname after an upstream pkgname move.
			// Skipping would exempt a published package from every check below for as
			// long as the collision lasts, so attribute it via its own .PKGINFO instead
			dbPkg, err = resolveOwner(ctx, mPackage, *mPackage.MArch(), mPackage.Repo(), db)
			if err != nil {
				// the checks below purge and requeue, so an unattributable artifact
				// has to be left alone rather than acted on against a guessed row
				log.Warningf("[HK] cannot attribute %s->%q, skipping: %v", fullRepo, path, err)
				continue
			}
		case err != nil:
			log.Warningf("[HK] error fetching %s->%q from db: %v", fullRepo, path, err)
			continue
		}

		pkg := &ProtoPackage{
			Pkgbase:   dbPkg.Pkgbase,
			Repo:      mPackage.Repo(),
			FullRepo:  *mPackage.FullRepo(),
			DBPackage: dbPkg,
			March:     *mPackage.MArch(),
			Arch:      *mPackage.Arch(),
		}

		// check if package is still part of repo
		dbs, err := alpmHandle.SyncDBs()
		if err != nil {
			return err
		}
		buildManager.alpmMutex.Lock()
		pkgResolved, err := dbs.FindSatisfier(mPackage.Name())
		buildManager.alpmMutex.Unlock()
		if err != nil ||
			pkgResolved.DB().Name() != pkg.DBPackage.Repository.String() ||
			pkgResolved.DB().Name() != pkg.Repo.String() ||
			pkgResolved.Architecture() != pkg.Arch ||
			pkgResolved.Name() != mPackage.Name() ||
			MatchGlobList(pkg.Pkgbase, conf.Blacklist.Packages) {
			switch {
			case err != nil:
				log.Infof("[HK] %s->%s not included in repo (resolve error: %v)", pkg.FullRepo, mPackage.Name(), err)
			case pkgResolved.DB().Name() != pkg.DBPackage.Repository.String():
				log.Infof("[HK] %s->%s not included in repo (repo mismatch: repo:%s != db:%s)", pkg.FullRepo,
					mPackage.Name(), pkgResolved.DB().Name(), pkg.DBPackage.Repository.String())
			case pkgResolved.DB().Name() != pkg.Repo.String():
				log.Infof("[HK] %s->%s not included in repo (repo mismatch: repo:%s != pkg:%s)", pkg.FullRepo,
					mPackage.Name(), pkgResolved.DB().Name(), pkg.Repo.String())
			case pkgResolved.Architecture() != pkg.Arch:
				log.Infof("[HK] %s->%s not included in repo (arch mismatch: repo:%s != pkg:%s)", pkg.FullRepo,
					mPackage.Name(), pkgResolved.Architecture(), pkg.Arch)
			case pkgResolved.Name() != mPackage.Name():
				log.Infof("[HK] %s->%s not included in repo (name mismatch: repo:%s != pkg:%s)", pkg.FullRepo,
					mPackage.Name(), pkgResolved.Name(), mPackage.Name())
			case MatchGlobList(pkg.Pkgbase, conf.Blacklist.Packages):
				log.Infof("[HK] %s->%s not included in repo (blacklisted pkgbase %s)", pkg.FullRepo, mPackage.Name(), pkg.Pkgbase)
			}

			// last point the version we published for this pkgname still exists
			// anywhere. A package leaving the repos is what a merge upstream looks
			// like from here, and the row is deleted a few lines down, so a bound
			// defeated by our build number has to be reported now or not at all
			if n := reportDefeatedBounds(bounds, pkg.FullRepo, mPackage.Name(), mPackage.Version()); n > 0 {
				buildManager.metrics.defeatedBoundEntries.WithLabelValues(pkg.FullRepo, "purged").Add(float64(n))
			}

			// package not found on mirror/db -> not part of any repo anymore.
			// Deleting the row forfeits its build counter, so a package that
			// returns under a different repository restarts numbering. Accepted:
			// keeping it would need the counter to outlive the row it keys on.
			err = pkg.findPkgFiles()
			if err != nil {
				log.Errorf("[HK] %s->%s unable to get pkg-files: %v", pkg.FullRepo, mPackage.Name(), err)
				continue
			}
			err = db.DBPackage.DeleteOne(pkg.DBPackage).Exec(ctx)
			pkg.DBPackage = nil
			buildManager.repoPurge[pkg.FullRepo] <- []*ProtoPackage{pkg}
			if err != nil {
				return err
			}
			continue
		}

		needsSigRecheck := pkg.DBPackage.LastVerified.Before(pkg.DBPackage.BuildTimeStart) ||
			time.Since(pkg.DBPackage.LastVerified) > sigRecheckInterval()

		if needsSigRecheck {
			valid, err := mPackage.HasValidSignature()
			if err != nil {
				return err
			}
			if !valid {
				log.Infof("[HK] %s->%s invalid package signature, purging+requeue", pkg.FullRepo, pkg.Pkgbase)
				pkg.DBPackage, err = pkg.DBPackage.Update().
					SetStatus(dbpackage.StatusQueued).
					ClearTagRev().
					SetLastVerified(time.Now().UTC()).
					Save(ctx)
				if err != nil {
					return err
				}
				buildManager.repoPurge[pkg.FullRepo] <- []*ProtoPackage{pkg}
				continue
			}
			if err := pkg.DBPackage.Update().SetLastVerified(time.Now().UTC()).Exec(ctx); err != nil {
				return err
			}
		}

		// compare db-version with repo version
		repoVer, err := pkg.repoVersion()
		if err == nil && repoVer != dbPkg.RepoVersion {
			log.Infof("[HK] %s->%s update repoVersion %s->%s", pkg.FullRepo, pkg.Pkgbase, dbPkg.RepoVersion, repoVer)
			update := pkg.DBPackage.Update().SetRepoVersion(repoVer).ClearTagRev()

			// the only place the row is reconciled against what is actually
			// published, so it is where a counter left behind the artifacts gets
			// caught: a restore from backup, or a row seedBuildNo could not read
			if maxVersionBase, buildNo := raiseBuildNo(dbPkg.MaxVersionBase, dbPkg.BuildNo, repoVer); maxVersionBase != "" {
				update.SetMaxVersionBase(maxVersionBase).SetBuildNo(buildNo)
			}

			pkg.DBPackage, err = update.Save(ctx)
			if err != nil {
				return err
			}
		}

		// detect packages linked against a soname the repos no longer carry.
		// Purging drops clients back to upstream Arch's working package right
		// away, the requeue then supersedes it with a pkgrel-bumped rebuild.
		// Only settled packages, for the same reason as the drift check below.
		if pkg.DBPackage.Status == dbpackage.StatusLatest {
			stale, backfill := recordedVerdict(pkg.DBPackage.Sonames, pkg.DBPackage.SonamesFiles, index,
				backfilled < sonameBackfillPerRepo)
			if backfill {
				backfilled++
				recorded, bErr := backfillSonames(ctx, pkg, pkgResolved, index)
				if bErr != nil {
					log.Warningf("[HK] %s->%s soname backfill failed: %v", pkg.FullRepo, pkg.Pkgbase, bErr)
				} else {
					stale = recorded
				}
			}

			if keepServed {
				stale = slices.DeleteFunc(stale, func(m SonameMismatch) bool {
					kept := buildManager.releases.keepsSoname(march, pkg.Pkgbase, m.Providers, idx)
					if kept {
						log.Debugf("[HK] %s->%s keeping despite %s", pkg.FullRepo, pkg.Pkgbase, m)
					}
					return kept
				})
			}

			if len(stale) > 0 {
				log.Infof("[HK] %s->%s soname mismatch (%s), purging+requeue", pkg.FullRepo, pkg.Pkgbase,
					mismatchStrings(stale))
				pkg.DBPackage, err = pkg.DBPackage.Update().
					SetStatus(dbpackage.StatusQueued).
					ClearTagRev().
					ClearSonames().
					SetSonamesFiles(false).
					Save(ctx)
				if err != nil {
					return err
				}
				buildManager.repoPurge[pkg.FullRepo] <- []*ProtoPackage{pkg}
				continue
			}
		}

		// detect upstream version drift: Arch sometimes ships a pkgrel
		// rebuild without updating state.git, so state.TagRev never
		// changes and genQueue never re-queues. Compare directly against
		// the pacman sync DB (always current) and force a re-queue.
		// Only act on settled packages; a Queued/Building/Delayed row is
		// already moving and our SetStatus(Queued) would race it.
		// Compare against RepoVersion (what we actually published): the
		// Version column gets rewritten to state.PkgVer by isEligible's
		// "repo higher than PKGBUILD" branch on subsequent passes, so it
		// would falsely report drift on every cycle for drift-built pkgs.
		if pkg.DBPackage.Status == dbpackage.StatusLatest &&
			pkg.DBPackage.RepoVersion != "" && pkgResolved.Version() != "" &&
			alpm.VerCmp(pkgResolved.Version(), pkg.DBPackage.RepoVersion) > 0 {
			log.Infof("[HK] %s->%s upstream version drift detected (repo: %s < upstream: %s), requeuing",
				pkg.FullRepo, pkg.Pkgbase, pkg.DBPackage.RepoVersion, pkgResolved.Version())
			pkg.DBPackage, err = pkg.DBPackage.Update().
				SetStatus(dbpackage.StatusQueued).
				ClearTagRev().
				Save(ctx)
			if err != nil {
				return err
			}
		}
	}

	// check all packages from db for existence
	dbPackages, err := db.DBPackage.Query().Where(
		dbpackage.And(
			dbpackage.RepositoryEQ(dbpackage.Repository(repo)),
			dbpackage.March(march),
		)).All(ctx)
	if err != nil {
		return err
	}

	log.Debugf("[HK/%s] checking %d packages from database", fullRepo, len(dbPackages))

	for _, dbPkg := range dbPackages {
		pkg := &ProtoPackage{
			Pkgbase:   dbPkg.Pkgbase,
			Repo:      dbPkg.Repository,
			March:     dbPkg.March,
			FullRepo:  dbPkg.Repository.String() + "-" + dbPkg.March,
			DBPackage: dbPkg,
		}

		if !pkg.isAvailable(ctx, alpmHandle) {
			// forfeits the build counter with the row, as above
			log.Infof("[HK] %s->%s not found on mirror, removing", pkg.FullRepo, pkg.Pkgbase)
			err = db.DBPackage.DeleteOne(dbPkg).Exec(ctx)
			if err != nil {
				log.Errorf("[HK] error deleting package %s->%s: %v", pkg.FullRepo, dbPkg.Pkgbase, err)
			}
			continue
		}

		switch {
		case dbPkg.Status == dbpackage.StatusBuilt &&
			time.Since(dbPkg.BuildTimeStart) > stuckBuiltTimeout() &&
			!hasWaitingArtifacts(fullRepo, dbPkg):
			// built with nothing staged means the artifacts were lost between the
			// build and movePackagesLive, so the package has to be built again.
			//
			// The waiting-dir check is the real guard, not the timeout: a long cycle
			// legitimately leaves a package at built for hours with its artifacts
			// staged, and BuildTimeStart is the build's start, so the timeout is
			// already satisfied for exactly those.
			//
			// The status predicate narrows, rather than closes, the window after
			// movePackagesLive removed the artifacts and before repoWorker sets
			// latest: repoWorker, unlike builds, runs concurrently with housekeeping.
			// It covers the gap between the row snapshot above and this update, which
			// is wide because the loop can spawn a subprocess per row. Losing the race
			// is harmless anyway, since repoWorker rewrites status, tag_rev and
			// repo_version afterwards; the cost is one misleading log line.
			requeued, uErr := db.DBPackage.Update().Where(
				dbpackage.ID(dbPkg.ID),
				dbpackage.StatusEQ(dbpackage.StatusBuilt),
			).SetStatus(dbpackage.StatusQueued).ClearTagRev().Save(ctx)
			if uErr != nil {
				return uErr
			}
			if requeued > 0 {
				log.Infof("[HK] requeue stranded built package %s->%s", fullRepo, dbPkg.Pkgbase)
			}
		case dbPkg.Status == dbpackage.StatusLatest && dbPkg.RepoVersion != "":
			// check lastVersionBuild
			if dbPkg.LastVersionBuild != dbPkg.RepoVersion {
				log.Infof("[HK] %s->%s updating lastVersionBuild %s -> %s", fullRepo, dbPkg.Pkgbase, dbPkg.LastVersionBuild, dbPkg.RepoVersion)
				nDBPkg, err := dbPkg.Update().SetLastVersionBuild(dbPkg.RepoVersion).Save(ctx)
				if err != nil {
					log.Warningf("[HK] error updating lastVersionBuild for %s->%s: %v", fullRepo, dbPkg.Pkgbase, err)
				} else {
					dbPkg = nDBPkg
				}
			}

			var existingSplits []string
			var missingSplits []string
			for _, splitPkg := range dbPkg.Packages {
				pkgFile := filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch,
					splitPkg+"-"+dbPkg.RepoVersion+"-"+conf.Arch+".pkg.tar.zst")
				_, err = os.Stat(pkgFile)
				switch {
				case os.IsNotExist(err):
					missingSplits = append(missingSplits, splitPkg)
				case err != nil:
					log.Warningf("[HK] error reading package-file %s: %v", splitPkg, err)
				default:
					existingSplits = append(existingSplits, pkgFile)
				}
			}
			if len(missingSplits) > 0 {
				log.Infof("[HK] %s->%s missing split-package(s): %s", fullRepo, dbPkg.Pkgbase, missingSplits)
				pkg.DBPackage, err = pkg.DBPackage.Update().
					ClearRepoVersion().
					ClearTagRev().
					SetStatus(dbpackage.StatusQueued).
					Save(ctx)
				if err != nil {
					return err
				}

				pkg := &ProtoPackage{
					FullRepo:  fullRepo,
					PkgFiles:  existingSplits,
					March:     march,
					DBPackage: dbPkg,
				}
				buildManager.repoPurge[fullRepo] <- []*ProtoPackage{pkg}
			}

			rawState, err := os.ReadFile(filepath.Join(conf.Basedir.Work, stateDir, dbPkg.Repository.String()+"-"+conf.Arch, dbPkg.Pkgbase))
			if err != nil {
				log.Infof("[HK] state not found for %s->%s: %v, removing package", fullRepo, dbPkg.Pkgbase, err)
				pkg := &ProtoPackage{
					FullRepo:  fullRepo,
					PkgFiles:  existingSplits,
					March:     march,
					DBPackage: dbPkg,
				}
				buildManager.repoPurge[fullRepo] <- []*ProtoPackage{pkg}
				continue
			}

			state, err := parseState(string(rawState))
			if err != nil {
				log.Warningf("[HK] error parsing state file for %s->%s: %v", fullRepo, dbPkg.Pkgbase, err)
				continue
			}

			// A drift rebuild that built from main and picked up a tag upstream
			// staged but never released. Purge it and rebuild from the pinned
			// tag; leaving it published ships a package no mirror carries.
			//
			// This assumes conf.Blacklist.Repo excludes the sub-repos, as the
			// shipped config does. genQueue would otherwise queue testing and
			// staging state files too, and such a build is legitimately ahead of
			// both the released state file and the mirror while looking identical
			// here: TagRev cannot tell the two apart, because movePackagesLive
			// re-pins it from the released state file for every published row.
			// The result would be a purge and rebuild every cycle.
			//
			// Keyed on RepoVersion, not Version: isEligible rewrites Version to
			// state.PkgVer on any later pass, so the row stops recording what it
			// actually published.
			if pkg.SyncPkg != nil && aheadOfUpstream(upstreamVersion(dbPkg.RepoVersion), state.PkgVer, pkg.SyncPkg.Version()) {
				log.Infof("[HK] %s->%s published %s which upstream never released (state: %s, upstream repo: %s), purging",
					fullRepo, dbPkg.Pkgbase, dbPkg.RepoVersion, state.PkgVer, pkg.SyncPkg.Version())
				pkg.DBPackage, err = pkg.DBPackage.Update().
					SetStatus(dbpackage.StatusQueued).
					ClearTagRev().
					ClearRepoVersion().
					Save(ctx)
				if err != nil {
					return err
				}
				buildManager.repoPurge[fullRepo] <- []*ProtoPackage{pkg}
				continue
			}

			// Only reset when state.git has moved ahead of us. If dbPkg is
			// already at-or-above state.PkgVer the mismatch is from a drift
			// rebuild (built from main while state.git stayed stale) and we
			// must not bounce it back to queued — that produces a build loop.
			if dbPkg.TagRev != nil && state.TagRev == *dbPkg.TagRev &&
				state.PkgVer != dbPkg.Version &&
				alpm.VerCmp(state.PkgVer, dbPkg.Version) > 0 {
				log.Infof("[HK] reseting package %s->%s with mismatched state information (%s!=%s)",
					fullRepo, dbPkg.Pkgbase, state.PkgVer, dbPkg.Version)
				err = dbPkg.Update().SetStatus(dbpackage.StatusQueued).ClearTagRev().Exec(ctx)
				if err != nil {
					return err
				}
			}
		case dbPkg.Status == dbpackage.StatusLatest && dbPkg.RepoVersion == "":
			log.Infof("[HK] reseting missing package %s->%s with no repo version", fullRepo, dbPkg.Pkgbase)
			err = dbPkg.Update().SetStatus(dbpackage.StatusQueued).ClearTagRev().ClearRepoVersion().Exec(ctx)
			if err != nil {
				return err
			}
		case dbPkg.Status == dbpackage.StatusSkipped && dbPkg.RepoVersion != "" && !strings.HasPrefix(dbPkg.SkipReason, "delayed"):
			log.Infof("[HK] delete skipped package %s->%s", fullRepo, dbPkg.Pkgbase)
			pkg := &ProtoPackage{
				FullRepo:  fullRepo,
				March:     march,
				DBPackage: dbPkg,
			}
			buildManager.repoPurge[fullRepo] <- []*ProtoPackage{pkg}
		case dbPkg.Status == dbpackage.StatusSkipped && dbPkg.SkipReason == "blacklisted" &&
			!MatchGlobList(pkg.Pkgbase, conf.Blacklist.Packages):
			log.Infof("[HK] requeue previously blacklisted package %s->%s", fullRepo, dbPkg.Pkgbase)
			err = dbPkg.Update().SetStatus(dbpackage.StatusQueued).ClearSkipReason().ClearTagRev().Exec(ctx)
			if err != nil {
				return err
			}
		case dbPkg.Status == dbpackage.StatusFailed && dbPkg.RepoVersion != "":
			log.Infof("[HK] package %s->%s failed but still present in repo, removing", fullRepo, dbPkg.Pkgbase)
			pkg := &ProtoPackage{
				FullRepo:  fullRepo,
				March:     march,
				DBPackage: dbPkg,
			}
			buildManager.repoPurge[fullRepo] <- []*ProtoPackage{pkg}
		}
	}

	log.Debugf("[HK/%s] all tasks finished", fullRepo)
	return nil
}

// recordedVerdict is housekeeping's soname check for one latest row: what its
// recorded baseline finds stale, and whether to re-scan it.
//
// Against an incomplete index only unmarked rows are judged: a marked baseline
// can hold a file-derived entry whose base has a provides entry at another
// version, and judged against provides alone it would purge a good package.
//
// Rows not baselined against the file lists (unmarked, or nil; an empty
// baseline is a scan with nothing trackable) are re-scanned while the index is
// complete, their old baseline staying in force until then. A row found stale
// is not: the re-scan is scoped to declared deps, so on a transitively linked
// library it would find nothing and record a marked baseline without the
// stale entry.
func recordedVerdict(recorded []string, marked bool, index sonameIndex, budgetLeft bool,
) (stale []SonameMismatch, backfill bool) {
	if index.complete || !marked {
		stale = staleRecorded(recorded, index.provided)
	}
	backfill = len(stale) == 0 && index.complete && (recorded == nil || !marked) && budgetLeft
	return stale, backfill
}

// backfillSonames reads the needed sonames off a published package and reports
// the ones the repos no longer satisfy. When the package is fine its baseline
// is stored, so later cycles are a map lookup instead of another pass over the
// artifacts.
//
// Declared dependencies come from the upstream packages rather than a SRCINFO:
// ALHP builds the same PKGBUILD, so the dependency lists are the same, and no
// clone is needed to read them.
func backfillSonames(ctx context.Context, pkg *ProtoPackage, syncPkg alpm.IPackage,
	index sonameIndex,
) ([]SonameMismatch, error) {
	if err := pkg.findPkgFiles(); err != nil {
		return nil, err
	}

	// findPkgFiles matches on pkgname alone, so an artifact paccache has not
	// collected yet would fold its own sonames into the scan. Filtered into a
	// local slice: pkg.PkgFiles is what the caller's purge acts on, and it has
	// to keep covering every version on disk.
	published := make([]string, 0, len(pkg.PkgFiles))
	for _, file := range pkg.runtimePkgFiles() {
		if Package(file).Version() == pkg.DBPackage.RepoVersion {
			published = append(published, file)
		}
	}

	scan, err := scanPackagesSonames(published)
	if err != nil {
		return nil, err
	}

	if len(scan.Needed) > 0 {
		buildManager.alpmMutex.Lock()
		deps := splitDepends(syncPkg.DB(), append([]string{syncPkg.Name()}, pkg.DBPackage.Packages...))
		stale, sErr := staleAgainstDeps(scan, deps, alpmHandle, index)
		buildManager.alpmMutex.Unlock()
		if sErr != nil {
			return nil, sErr
		}
		if len(stale) > 0 {
			return stale, nil
		}
	}

	// record even when there is nothing trackable, so this package is not
	// re-scanned on every future cycle
	recorded, marked := index.baseline(scan)
	if err := pkg.DBPackage.Update().SetSonames(recorded).SetSonamesFiles(marked).Exec(ctx); err != nil {
		return nil, fmt.Errorf("error recording sonames: %w", err)
	}
	return nil, nil
}

// splitDepends is the union of the depends db lists for the given pkgnames,
// matching what srcinfoDepends reads at build time for the whole pkgbase.
func splitDepends(db alpm.IDB, pkgnames []string) []string {
	var deps []string
	for _, name := range pkgnames {
		pkg := db.Pkg(name)
		if pkg == nil {
			continue
		}
		for _, dep := range pkg.Depends().Slice() {
			deps = append(deps, dep.Name)
		}
	}
	slices.Sort(deps)
	return slices.Compact(deps)
}

// repoDBHK compares a repo's pacman db against the package files on disk.
// Nothing else does: the loops above compare files against db_packages rows,
// and repoVersion reads the version off the filename, so a db entry pointing at
// a deleted file (404 for clients) or a package on disk the db never learned
// about (invisible to clients) passes every existing check.
func repoDBHK(ctx context.Context, fullRepo string, onDisk []string) error {
	repoDir := filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch)
	dbFile := repoDBPath(fullRepo)
	if _, err := os.Stat(dbFile); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	listed, err := repoDBEntries(ctx, dbFile)
	if err != nil {
		return err
	}
	if len(listed) == 0 && len(onDisk) == 0 {
		return nil
	}
	// guard both directions: an unreadable db makes every package look
	// unlisted, an empty file list makes every entry look orphaned
	if len(listed) == 0 || len(onDisk) == 0 {
		log.Warningf("[HK/%s] skipping repo-db check: %d db entries, %d packages on disk",
			fullRepo, len(listed), len(onDisk))
		return nil
	}

	diskFiles := make(map[string]struct{}, len(onDisk))
	diskByName := make(map[string]string, len(onDisk))
	for _, path := range onDisk {
		if filepath.Dir(path) != repoDir {
			continue
		}
		diskFiles[filepath.Base(path)] = struct{}{}
		name := Package(path).Name()
		// paccache can leave more than one version behind, keep the newest
		if prev, ok := diskByName[name]; !ok ||
			alpm.VerCmp(Package(path).Version(), Package(prev).Version()) > 0 {
			diskByName[name] = path
		}
	}

	fix, orphans := diffRepoDB(fullRepo, listed, diskFiles, diskByName)

	// a correct db never disagrees with disk at scale, so a large delta means our
	// own view is wrong (mid-move, partial mount) rather than the db. Bounds the
	// orphan removals only: a re-add cannot lose anything, and neither can the
	// removal paired with it, since the file is on disk and the add follows.
	if maxDrop := max(1, len(listed)/maxDBFixFraction); len(orphans) > maxDrop {
		log.Errorf("[HK/%s] repo-db check wants to drop %d of %d entries, refusing",
			fullRepo, len(orphans), len(listed))
		fix.remove = slices.DeleteFunc(fix.remove, func(name string) bool {
			return slices.Contains(orphans, name)
		})
		orphans = nil
	}

	// the db read and the file list were sampled a moment apart, so re-check the
	// removals that a missing file justified. The removals paired with a re-add
	// are exempt: a file existing is their precondition, not a contradiction.
	fix.remove = slices.DeleteFunc(fix.remove, func(name string) bool {
		if !slices.Contains(orphans, name) {
			return false
		}
		matches, err := filepath.Glob(filepath.Join(repoDir, name+"-*.pkg.tar.zst"))
		if err != nil {
			return true
		}
		// the glob is a prefix match, so an unrelated split package can match:
		// only a file whose pkgname is this one counts
		return slices.ContainsFunc(matches, func(match string) bool {
			return Package(match).Name() == name
		})
	})

	if len(fix.readd) > 0 || len(fix.remove) > 0 {
		buildManager.repoFix[fullRepo] <- fix
	}
	return nil
}

// diffRepoDB works out how to bring a repo db back in line with the packages on
// disk. Split out from repoDBHK so the decision logic is testable without a
// repo, a db or the worker channels.
//
// orphans are the removals justified by no package file existing for that
// pkgname, as opposed to the ones paired with a re-add. Only those are worth
// re-checking against the directory, since a file appearing is what would
// invalidate them.
func diffRepoDB(fullRepo string, listed map[string]string, diskFiles map[string]struct{},
	diskByName map[string]string,
) (fix repoDBFix, orphans []string) {
	// a re-add whose pkgname the db already lists has to be paired with a
	// removal: repo-add is invoked with -n (skip if pkgname-pkgver is already
	// there) and -p (skip a downgrade), either of which would silently ignore
	// the file. repoWorker runs the removals first, so the add then lands.
	queued := make(map[string]struct{})
	readd := func(name, path string) {
		// both loops below can reach the same package
		if _, dup := queued[name]; dup {
			return
		}
		queued[name] = struct{}{}
		fix.readd = append(fix.readd, path)
		if _, stale := listed[name]; stale {
			fix.remove = append(fix.remove, name)
		}
	}

	for name, filename := range listed {
		if _, ok := diskFiles[filename]; ok {
			continue
		}
		path, ok := diskByName[name]
		if !ok {
			log.Infof("[HK] %s->%s db lists missing %s with no package on disk, dropping entry",
				fullRepo, name, filename)
			fix.remove = append(fix.remove, name)
			orphans = append(orphans, name)
			continue
		}
		log.Infof("[HK] %s->%s db lists missing %s, re-adding %s", fullRepo, name,
			filename, filepath.Base(path))
		readd(name, path)
	}

	for name, path := range diskByName {
		filename, ok := listed[name]
		if !ok {
			log.Infof("[HK] %s->%s on disk but absent from db, adding %s", fullRepo, name,
				filepath.Base(path))
			readd(name, path)
			continue
		}
		// the db lists an older version whose file still exists, which a
		// partially applied repo-add leaves behind
		if alpm.VerCmp(Package(path).Version(), Package(filename).Version()) > 0 {
			log.Infof("[HK] %s->%s db lists %s but %s is newer, re-adding", fullRepo, name,
				filename, filepath.Base(path))
			readd(name, path)
		}
	}

	return fix, orphans
}

// fields of a repo db desc entry that repoDBEntries and parseRepoDBListing read
const (
	dbDescFilename = "%FILENAME%"
	dbDescName     = "%NAME%"
	dbDescBase     = "%BASE%"
	dbDescVersion  = "%VERSION%"
)

const (
	// maxDBFixFraction bounds how much of a db one check may drop, as 1/n.
	maxDBFixFraction = 10
	// sonameBackfillPerRepo bounds how many packages one housekeeping pass
	// reads sonames off, since each one decompresses the whole package.
	sonameBackfillPerRepo = 50
)

// repoDBEntries maps pkgname to the %FILENAME% the repo db advertises for it.
// Read via bsdtar since the db is tar.xz and the stdlib has no xz decoder.
func repoDBEntries(ctx context.Context, dbFile string) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, "bsdtar", "-xOf", dbFile, "*/desc")
	out, err := cmd.Output()
	if err != nil {
		// an empty db has no members to match, which bsdtar reports as an error
		if cmd.ProcessState.ExitCode() == 1 && len(out) == 0 {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("error reading %s: %w", dbFile, err)
	}

	return parseRepoDBDesc(string(out)), nil
}

// parseRepoDBDesc pulls pkgname and %FILENAME% out of concatenated desc files.
func parseRepoDBDesc(out string) map[string]string {
	entries := make(map[string]string)
	var name, filename string
	flush := func() {
		if name != "" && filename != "" {
			entries[name] = filename
		}
		name, filename = "", ""
	}

	// every field is a %NAME% line followed by its value, so read ahead by one
	// instead of tracking which section we are in
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if i+1 >= len(lines) {
			break
		}
		switch line {
		case dbDescFilename:
			// the first field of every entry, so the previous one is complete
			flush()
			filename = lines[i+1]
		case dbDescName:
			name = lines[i+1]
		}
	}
	flush()

	return entries
}

// parseRepoDBListing reads the entries of concatenated desc files. An entry
// without %BASE% is its own pkgbase.
func parseRepoDBListing(out, fullRepo string) []listedPkg {
	var pkgs []listedPkg
	cur := listedPkg{FullRepo: fullRepo}
	flush := func() {
		if cur.Name != "" && cur.Filename != "" {
			if cur.Base == "" {
				cur.Base = cur.Name
			}
			pkgs = append(pkgs, cur)
		}
		cur = listedPkg{FullRepo: fullRepo}
	}

	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if i+1 >= len(lines) {
			break
		}
		switch line {
		case dbDescFilename:
			flush()
			cur.Filename = lines[i+1]
		case dbDescName:
			cur.Name = lines[i+1]
		case dbDescBase:
			cur.Base = lines[i+1]
		case dbDescVersion:
			cur.Version = lines[i+1]
		}
	}
	flush()

	return pkgs
}

// readRepoListing lists the entries of a repo database. A database that does
// not exist yet lists nothing, but one that exists and cannot be read is an
// error, so a corrupt database never passes for an empty one. repoDBEntries'
// rule cannot tell the two apart: bsdtar answers a corrupt file the way it
// answers an empty archive, and lists a zero-byte file as an empty archive.
func readRepoListing(ctx context.Context, fullRepo string) ([]listedPkg, error) {
	dbFile := repoDBPath(fullRepo)
	stat, err := os.Stat(dbFile)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() == 0 {
		return nil, fmt.Errorf("%s is not a readable database", dbFile)
	}

	members, err := exec.CommandContext(ctx, "bsdtar", "-tf", dbFile).Output()
	if err != nil {
		return nil, fmt.Errorf("error listing %s: %w", dbFile, err)
	}
	if !slices.ContainsFunc(strings.Split(string(members), "\n"), func(m string) bool {
		return strings.HasSuffix(m, "/desc")
	}) {
		return nil, nil
	}

	out, err := exec.CommandContext(ctx, "bsdtar", "-xOf", dbFile, "*/desc").Output()
	if err != nil {
		return nil, fmt.Errorf("error reading %s: %w", dbFile, err)
	}
	return parseRepoDBListing(string(out), fullRepo), nil
}

// readMarchListing lists every repo of one march by pkgbase. One unreadable
// database makes the whole march unreadable, because a member it would have
// listed would otherwise count as absent.
func readMarchListing(ctx context.Context, march string) (marchListing, error) {
	listing := make(marchListing)
	for _, repo := range conf.Repos {
		pkgs, err := readRepoListing(ctx, repo+"-"+march)
		if err != nil {
			return nil, err
		}
		for _, p := range pkgs {
			listing[p.Base] = append(listing[p.Base], p)
		}
	}
	return listing, nil
}

// logFile is a failure log, named after its pkgbase, in a level's log directory.
type logFile struct {
	path, pkgbase, march string
}

// logFiles lists l's failure logs in the configured marches. Nothing below a
// march directory is read, so stable never sees a level's logs.
func logFiles(l *level) ([]logFile, error) {
	var files []logFile
	for _, march := range conf.March {
		paths, err := filepath.Glob(filepath.Join(l.logDir(march), "*.log"))
		if err != nil {
			return nil, err
		}
		for _, path := range paths {
			files = append(files, logFile{path: path, pkgbase: strings.TrimSuffix(filepath.Base(path), ".log"), march: march})
		}
	}
	return files, nil
}

func logHK(ctx context.Context) error {
	// check if package for log exists and if error can be fixed by rebuild
	files, err := logFiles(nil)
	if err != nil {
		return err
	}

	for _, file := range files {
		pkg := ProtoPackage{
			Pkgbase: file.pkgbase,
			March:   file.march,
		}

		if exists, err := pkg.exists(ctx); err != nil {
			return err
		} else if !exists {
			_ = os.Remove(file.path)
			continue
		}

		pkgSkipped, err := db.DBPackage.Query().Where(
			dbpackage.Pkgbase(pkg.Pkgbase),
			dbpackage.March(pkg.March),
			dbpackage.StatusEQ(dbpackage.StatusSkipped),
		).Exist(ctx)
		if err != nil {
			return err
		}

		if pkgSkipped {
			_ = os.Remove(file.path)
			continue
		}

		logContent, err := os.ReadFile(file.path)
		if err != nil {
			return err
		}
		sLogContent := string(logContent)

		if rePortError.MatchString(sLogContent) || reSigError.MatchString(sLogContent) || reDownloadError.MatchString(sLogContent) ||
			reDownloadError2.MatchString(sLogContent) {
			rows, err := db.DBPackage.Update().Where(dbpackage.Pkgbase(pkg.Pkgbase), dbpackage.March(pkg.March),
				dbpackage.StatusEQ(dbpackage.StatusFailed),
				// a build we killed leaves a log truncated mid-stream, which can match
				// one of these patterns by accident; requeueing it just rebuilds the hang
				dbpackage.SkipReasonNotIn(killSkipReasons...),
			).ClearTagRev().SetStatus(dbpackage.StatusQueued).Save(ctx)
			if err != nil {
				return err
			}

			if rows > 0 {
				log.Infof("[HK/%s/%s] fixable build-error detected, requeueing package (%d)", pkg.March, pkg.Pkgbase, rows)
			}
		} else if reLdError.MatchString(sLogContent) || reRustLTOError.MatchString(sLogContent) {
			rows, err := db.DBPackage.Update().Where(
				dbpackage.Pkgbase(pkg.Pkgbase),
				dbpackage.March(pkg.March),
				dbpackage.StatusEQ(dbpackage.StatusFailed),
				dbpackage.LtoNotIn(dbpackage.LtoAutoDisabled, dbpackage.LtoDisabled),
				dbpackage.SkipReasonNotIn(killSkipReasons...),
			).ClearTagRev().SetStatus(dbpackage.StatusQueued).SetLto(dbpackage.LtoAutoDisabled).Save(ctx)
			if err != nil {
				return err
			}

			if rows > 0 {
				log.Infof("[HK/%s/%s] fixable build-error detected (linker-error), requeueing package (%d)", pkg.March, pkg.Pkgbase, rows)
			}
		}
	}
	return nil
}

// keepLevelLog reports whether a level log is still wanted: only a failed build
// explains one.
func keepLevelLog(rows []*ent.DBPackage) bool {
	return slices.ContainsFunc(rows, func(row *ent.DBPackage) bool { return row.Status == dbpackage.StatusFailed })
}

// levelLogHK deletes l's logs whose build no longer fails there. It has no
// requeue arm: build() already requeues on the errors logHK matches before it
// writes a log, for a pre-build as for stable.
func levelLogHK(ctx context.Context, l *level) error {
	files, err := logFiles(l)
	if err != nil {
		return err
	}
	for _, file := range files {
		rows, err := l.client().DBPackage.Query().Where(dbpackage.Pkgbase(file.pkgbase), dbpackage.March(file.march)).All(ctx)
		if err != nil {
			return err
		}
		if keepLevelLog(rows) {
			continue
		}
		log.Debugf("[PB] %s->%s deleting %s log, the build no longer fails", file.march, file.pkgbase, l)
		if err := os.Remove(file.path); err != nil && !os.IsNotExist(err) {
			log.Warningf("[PB] unable to delete %s: %v", file.path, err)
		}
	}
	return nil
}

func debugHK() {
	for _, march := range conf.March {
		if _, err := os.Stat(filepath.Join(conf.Basedir.Debug, march)); err == nil {
			log.Debugf("[DHK/%s] start cleanup debug packages", march)
			cleanCmd := exec.Command("paccache", "-rc", filepath.Join(conf.Basedir.Debug, march), "-k", "1") //nolint:gosec
			res, err := cleanCmd.CombinedOutput()
			if err != nil {
				log.Warningf("[DHK/%s] cleanup debug packages failed: %v (%s)", march, err, string(res))
			}
		}
	}
}

func readState(dir, pkgbase string) (*StateInfo, error) {
	raw, err := os.ReadFile(filepath.Join(conf.Basedir.Work, stateDir, dir, pkgbase))
	if err != nil {
		return nil, err
	}
	return parseState(string(raw))
}

// stateTag is the tag recorded by the state file of pkgbase under dir, ""
// when there is none.
func stateTag(dir, pkgbase string) string {
	state, err := readState(dir, pkgbase)
	if err != nil {
		return ""
	}
	return state.TagRev
}

// stateVersion is the version recorded by the state file of pkgbase under dir;
// ok is false when there is none.
func stateVersion(dir, pkgbase string) (version string, ok bool) {
	state, err := readState(dir, pkgbase)
	if err != nil {
		return "", false
	}
	return state.PkgVer, true
}

// settledStatuses are the level row statuses staleLevelRows may reset; built
// rows belong to heldHK.
var settledStatuses = []dbpackage.Status{dbpackage.StatusFailed, dbpackage.StatusSkipped, dbpackage.StatusDelayed}

// staleLevelRow reports whether a level row is left over from a version its
// level no longer carries. Judged by version, not tag: isEligible writes the
// version on every row it evaluates, while delays, dependency skips and the
// soname escalation leave an old tag and promotion keeps the promoted one.
func staleLevelRow(status dbpackage.Status, rowVersion, stateVer string, stateOK bool) bool {
	return slices.Contains(settledStatuses, status) && (!stateOK || stateVer != rowVersion)
}

// staleLevelRows resets l's settled rows whose version left l to queued, where
// level rows rest after a promotion or drop, so a version Arch released or
// dropped stops counting as a pre-build failure.
func staleLevelRows(ctx context.Context, l *level) error {
	rows, err := l.client().DBPackage.Query().Where(dbpackage.StatusIn(settledStatuses...)).All(ctx)
	if err != nil {
		return fmt.Errorf("error reading %s rows: %w", l, err)
	}
	for _, row := range rows {
		version, ok := stateVersion(l.stateDir(row.Repository.String()), row.Pkgbase)
		if !staleLevelRow(row.Status, row.Version, version, ok) {
			continue
		}
		if err := row.Update().SetStatus(dbpackage.StatusQueued).ClearTagRev().ClearSkipReason().Exec(ctx); err != nil {
			return err
		}
		if err := removeLevelLog(l.logDir(row.March), row.Pkgbase); err != nil {
			log.Warningf("[PB] unable to delete the %s log of %s: %v", l, row.Pkgbase, err)
		}
		log.Infof("[PB] %s-%s->%s %s row reset, its version left the level", row.Repository, row.March, row.Pkgbase, l)
	}
	return nil
}

// removeLevelLog deletes pkgbase's log in dir. The pkgbase comes from the
// database, so the delete goes through a root that cannot leave dir.
func removeLevelLog(dir, pkgbase string) error {
	root, err := os.OpenRoot(dir)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(pkgbase + ".log"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// heldHK deletes held builds no repo wants any more and files no held build
// accounts for, and resets a built row whose files are not all there so its
// level can build it again.
func heldHK(ctx context.Context) error {
	for _, l := range levels {
		rows, err := l.entClient.DBPackage.Query().Where(dbpackage.StatusEQ(dbpackage.StatusBuilt)).All(ctx)
		if err != nil {
			return fmt.Errorf("error reading %s rows: %w", l, err)
		}
		for _, march := range conf.March {
			for _, repo := range conf.Repos {
				fullRepo := repo + "-" + march
				dirRows := slices.DeleteFunc(slices.Clone(rows), func(row *ent.DBPackage) bool {
					return row.Repository.String() != repo || row.March != march
				})
				if err := heldDirHK(ctx, l, fullRepo, dirRows); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// heldDirHK is heldHK for one held directory and the built rows staged in it.
func heldDirHK(ctx context.Context, l *level, fullRepo string, rows []*ent.DBPackage) error {
	files, _, err := heldDirFiles(l, fullRepo)
	if err != nil {
		return err
	}
	// one read per file: ownFiles per row would decompress every file once per row
	byBase := make(map[string][]string)
	for _, file := range files {
		if strings.HasSuffix(file, ".sig") {
			continue
		}
		if base, err := Package(file).Pkgbase(); err == nil {
			byBase[base] = append(byBase[base], file)
		}
	}

	var kept []*ent.DBPackage
	for _, row := range rows {
		h := heldState{
			stableStateTag: stateTag(row.Repository.String()+"-"+conf.Arch, row.Pkgbase),
			stableRowTag:   stableRowTag(ctx, row),
		}
		if row.TagRev != nil {
			h.tag = *row.TagRev
		}
		for _, other := range levels {
			h.levelTags = append(h.levelTags, stateTag(other.stateDir(row.Repository.String()), row.Pkgbase))
		}
		if row.SkipReason == skipReasonLeft {
			h.missingSince = row.Updated
		}

		fate, reason := h.fate(time.Now(), prebuildKeep())
		switch {
		case fate == fateDrop:
			log.Infof("[PB] %s->%s dropping %s build of %s (%s)", fullRepo, row.Pkgbase, l, h.tag, reason)
			buildManager.dropHeld(ctx, heldRow{level: l, row: row}, byBase[row.Pkgbase], reason)
			continue
		case fate == fateMark:
			if err := row.Update().SetSkipReason(skipReasonLeft).SetUpdated(time.Now()).Exec(ctx); err != nil {
				return err
			}
		case !h.missingSince.IsZero() && h.present():
			if err := row.Update().ClearSkipReason().Exec(ctx); err != nil {
				return err
			}
		}
		kept = append(kept, row)
	}

	// every row's files, also those just dropped: they are gone and no orphans
	owned := make(map[string]struct{})
	for _, row := range rows {
		for _, file := range byBase[row.Pkgbase] {
			owned[file], owned[file+".sig"] = struct{}{}, struct{}{}
		}
	}
	for _, file := range orphanHeld(files, owned) {
		log.Infof("[PB] %s deleting %s, no held build accounts for it", fullRepo, filepath.Base(file))
		if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
			log.Warningf("[PB] unable to delete %s: %v", file, err)
		}
	}

	_, sigs, err := heldDirFiles(l, fullRepo)
	if err != nil {
		return err
	}
	for _, row := range kept {
		if !heldComplete(byBase[row.Pkgbase], sigs, row.Packages) {
			log.Infof("[PB] %s->%s %s build incomplete, dropping it", fullRepo, row.Pkgbase, l)
			buildManager.dropHeld(ctx, heldRow{level: l, row: row}, byBase[row.Pkgbase], dropReasonUnusable)
		}
	}
	return nil
}

// stableRowTag is the tag the stable row of a level row's package carries, ""
// when it has none or cannot be read.
func stableRowTag(ctx context.Context, row *ent.DBPackage) string {
	stable, err := db.DBPackage.Query().Where(dbpackage.Pkgbase(row.Pkgbase), dbpackage.March(row.March),
		dbpackage.RepositoryEQ(row.Repository)).Only(ctx)
	if err != nil || stable.TagRev == nil {
		return ""
	}
	return *stable.TagRev
}
