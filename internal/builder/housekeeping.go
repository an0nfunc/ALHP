package builder

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Jguer/go-alpm/v2"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/config"
	"somegit.dev/ALHP/ALHP.GO/internal/glob"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgver"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
	"somegit.dev/ALHP/ALHP.GO/internal/versionbound"
)

const defaultSigRecheckInterval = 24 * time.Hour

func sigRecheckInterval() time.Duration {
	return config.Duration(conf.Housekeeping.SignatureRecheckInterval, defaultSigRecheckInterval,
		"housekeeping.signature_recheck_interval")
}

// defaultStuckBuiltTimeout is how long a row may sit at built with nothing staged
// before we treat the build as lost. movePackagesLive runs every cycle, so this
// only has to clear the longest plausible gap between the two.
const defaultStuckBuiltTimeout = time.Hour

func stuckBuiltTimeout() time.Duration {
	return config.Duration(conf.Housekeeping.StuckBuiltTimeout, defaultStuckBuiltTimeout, "housekeeping.stuck_built_timeout")
}

func housekeeping(ctx context.Context, repo, march string, index soname.Index, wg *sync.WaitGroup) error {
	defer wg.Done()
	fullRepo := repo + "-" + march
	log.Debugf("[%s] start housekeeping", fullRepo)
	packages, err := glob.Glob(filepath.Join(conf.Basedir.Repo, fullRepo, "/**/*.pkg.tar.zst"))
	if err != nil {
		return err
	}

	if err := repoDBHK(ctx, fullRepo, packages); err != nil {
		log.Warningf("[HK/%s] repo-db check failed: %v", fullRepo, err)
	}
	// an empty fix only checks the database. It is sent after repoDBHK, so that a
	// restored backup matches the files again before the repo is released
	if buildManager.announcer.isHeld(fullRepo) {
		buildManager.repoFix[fullRepo] <- repoDBFix{}
	}

	// a stale soname is not stale for the users of this repo while we still serve
	// its provider old in this march, together with the rest of its release set
	keepServed := releaseSetsMode() == releaseModeEnforce
	idx := buildManager.depIndex.Load()

	// one snapshot for the whole pass, matching index
	bounds := buildManager.bounds()

	log.Debugf("[HK/%s] removing orphans, signature check", fullRepo)
	backfilled := 0
	sigs := newSigRecheck()
	for _, path := range packages {
		mPackage := pkgfile.Package(path)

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
			dbPkg, err = pkgfile.ResolveOwner(ctx, mPackage, *mPackage.MArch(), mPackage.Repo(), db)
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
			glob.MatchGlobList(pkg.Pkgbase, conf.Blacklist.Packages) {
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
			case glob.MatchGlobList(pkg.Pkgbase, conf.Blacklist.Packages):
				log.Infof("[HK] %s->%s not included in repo (blacklisted pkgbase %s)", pkg.FullRepo, mPackage.Name(), pkg.Pkgbase)
			}

			// last point the version we published for this pkgname still exists
			// anywhere. A package leaving the repos is what a merge upstream looks
			// like from here, and the row is deleted a few lines down, so a bound
			// defeated by our build number has to be reported now or not at all
			if n := versionbound.ReportDefeated(bounds, pkg.FullRepo, mPackage.Name(), mPackage.Version()); n > 0 {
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

		if !sigs.check(pkg, mPackage) {
			continue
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
			stale, backfill := soname.RecordedVerdict(pkg.DBPackage.Sonames, pkg.DBPackage.SonamesFiles, index,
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
				stale = slices.DeleteFunc(stale, func(m soname.Mismatch) bool {
					kept := buildManager.releases.keepsSoname(march, pkg.Pkgbase, m.Providers, idx)
					if kept {
						log.Debugf("[HK] %s->%s keeping despite %s", pkg.FullRepo, pkg.Pkgbase, m)
					}
					return kept
				})
			}

			if len(stale) > 0 {
				log.Infof("[HK] %s->%s soname mismatch (%s), purging+requeue", pkg.FullRepo, pkg.Pkgbase,
					soname.MismatchStrings(stale))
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

	if err := sigs.finish(ctx, fullRepo, len(packages)); err != nil {
		return err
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

			state, err := upstream.ParseState(string(rawState))
			if err != nil {
				log.Warningf("[HK] error parsing state file for %s->%s: %v", fullRepo, dbPkg.Pkgbase, err)
				continue
			}

			// A version upstream has not released, or took back. Purge it and
			// rebuild from the pinned tag; leaving it published ships a package
			// no mirror carries.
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
			if pkg.SyncPkg != nil && pkgver.AheadOfUpstream(pkgver.Upstream(dbPkg.RepoVersion), state.PkgVer, pkg.SyncPkg.Version()) {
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
			// build (from the tag of the mirror's version, ahead of state.git) and
			// we must not bounce it back to queued: that produces a build loop.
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
			!glob.MatchGlobList(pkg.Pkgbase, conf.Blacklist.Packages):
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

// sigRecheck collects the signature checks of one housekeeping pass over a repo.
type sigRecheck struct {
	// due holds whether a row's check is due. Decided at its first file, so the
	// other files of a split package are checked too.
	due map[int]bool
	// passed are the due rows none of whose files failed so far
	passed map[int]struct{}
	// invalid has one entry per package file
	invalid []*ProtoPackage
}

func newSigRecheck() *sigRecheck {
	return &sigRecheck{due: make(map[int]bool), passed: make(map[int]struct{})}
}

// check verifies the signature of file, a package of pkg, if the check is due. It
// returns false when the signature is invalid or could not be checked, and the pass
// has to skip the file.
func (s *sigRecheck) check(pkg *ProtoPackage, file pkgfile.Package) bool {
	row := pkg.DBPackage
	due, seen := s.due[row.ID]
	if !seen {
		due = row.LastVerified.Before(row.BuildTimeStart) || time.Since(row.LastVerified) > sigRecheckInterval()
		s.due[row.ID] = due
		if due {
			s.passed[row.ID] = struct{}{}
		}
	}
	if !due {
		return true
	}

	valid, err := file.HasValidSignature()
	if err == nil && valid {
		return true
	}
	delete(s.passed, row.ID)
	if err != nil {
		log.Warningf("[HK] %s->%s unable to check the signature, skipping: %v", pkg.FullRepo, file.Name(), err)
	} else {
		s.invalid = append(s.invalid, pkg)
	}
	return false
}

// finish stamps the rows whose files all passed, and purges and requeues those
// with an invalid signature. Signatures do not go bad at scale, so many invalid
// ones among the files of the repo point at the key or the keyring, and no row is
// purged.
func (s *sigRecheck) finish(ctx context.Context, fullRepo string, files int) error {
	if len(s.passed) > 0 {
		err := db.DBPackage.Update().Where(dbpackage.IDIn(slices.Sorted(maps.Keys(s.passed))...)).
			SetLastVerified(time.Now().UTC()).Exec(ctx)
		if err != nil {
			return err
		}
	}

	if maxInvalid := max(1, files/maxDBFixFraction); len(s.invalid) > maxInvalid {
		log.Errorf("[HK/%s] %d of %d packages have an invalid signature, purging none of them", fullRepo, len(s.invalid), files)
		return nil
	}
	purged := make(map[int]struct{})
	for _, pkg := range s.invalid {
		if _, done := purged[pkg.DBPackage.ID]; done {
			continue
		}
		purged[pkg.DBPackage.ID] = struct{}{}
		log.Infof("[HK] %s->%s invalid package signature, purging+requeue", pkg.FullRepo, pkg.Pkgbase)
		row, err := pkg.DBPackage.Update().
			SetStatus(dbpackage.StatusQueued).
			ClearTagRev().
			SetLastVerified(time.Now().UTC()).
			Save(ctx)
		if ent.IsNotFound(err) {
			// deleted since its file was checked: the package left the repos, and
			// what is left of its files is an orphan to the next pass
			continue
		}
		if err != nil {
			return err
		}
		pkg.DBPackage = row
		buildManager.repoPurge[pkg.FullRepo] <- []*ProtoPackage{pkg}
	}
	return nil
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
	index soname.Index,
) ([]soname.Mismatch, error) {
	if err := pkg.findPkgFiles(); err != nil {
		return nil, err
	}

	// findPkgFiles matches on pkgname alone, so an artifact paccache has not
	// collected yet would fold its own sonames into the scan. Filtered into a
	// local slice: pkg.PkgFiles is what the caller's purge acts on, and it has
	// to keep covering every version on disk.
	published := make([]string, 0, len(pkg.PkgFiles))
	for _, file := range pkg.runtimePkgFiles() {
		if pkgfile.Package(file).Version() == pkg.DBPackage.RepoVersion {
			published = append(published, file)
		}
	}

	scan, err := soname.ScanPackages(published)
	if err != nil {
		return nil, err
	}

	if len(scan.Needed) > 0 {
		buildManager.alpmMutex.Lock()
		deps := soname.SplitDepends(syncPkg.DB(), append([]string{syncPkg.Name()}, pkg.DBPackage.Packages...))
		stale, sErr := soname.StaleAgainstDeps(scan, deps, alpmHandle, index)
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
	recorded, marked := index.Baseline(scan)
	if err := pkg.DBPackage.Update().SetSonames(recorded).SetSonamesFiles(marked).Exec(ctx); err != nil {
		return nil, fmt.Errorf("error recording sonames: %w", err)
	}
	return nil, nil
}

// sonameBackfillPerRepo bounds how many packages one housekeeping pass
// reads sonames off, since each one decompresses the whole package.
const sonameBackfillPerRepo = 50

func readState(dir, pkgbase string) (*upstream.StateInfo, error) {
	raw, err := os.ReadFile(filepath.Join(conf.Basedir.Work, stateDir, dir, pkgbase))
	if err != nil {
		return nil, err
	}
	return upstream.ParseState(string(raw))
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
