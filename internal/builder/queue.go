package builder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Jguer/go-alpm/v2"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/ent/predicate"
	"somegit.dev/ALHP/ALHP.GO/internal/glob"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgver"
	"somegit.dev/ALHP/ALHP.GO/internal/releaseset"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// stateFilesIn lists the state files under dir, without directories and the
// repo's own files, so queue progress counts only what genQueue works through.
func stateFilesIn(dir string) ([]string, error) {
	paths, err := glob.Glob(filepath.Join(dir, "**/*"))
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(paths, func(path string) bool {
		stat, err := os.Stat(path)
		return err != nil || stat.IsDir() || strings.Contains(path, ".git") || strings.Contains(path, "README.md")
	}), nil
}

func (b *BuildManager) genQueue(ctx context.Context, up *upstream.Client) ([]*ProtoPackage, error) {
	stateFiles, err := stateFilesIn(filepath.Join(conf.Basedir.Work, stateDir))
	if err != nil {
		return nil, fmt.Errorf("error scanning for state-files: %w", err)
	}

	// a member below its target would be dropped at the publish or withdrawn
	// right after it, and without this rebuilt every cycle while the checkout lags
	var sets []releaseset.Set
	if releaseSetsMode() == releaseModeEnforce {
		sets = b.releases.currentSets()
	}

	var pkgbuilds []*ProtoPackage
	// state files whose pkgbase no longer resolves upstream. Reported once per repo
	// at the end rather than per package per cycle: the condition is real and worth
	// tracking, but it is permanent until state.git drops the file
	unresolved := make(map[string]int)
	unknownDirs := make(map[string]struct{})
	for i, stateFile := range stateFiles {
		b.cycle.progress(i+1, len(stateFiles))

		repo, subRepo, arch, err := upstream.StateFileMeta(stateFile)
		if err != nil {
			dir := filepath.Dir(stateFile)
			if _, known := unknownDirs[dir]; !known {
				unknownDirs[dir] = struct{}{}
				log.Warningf("[QG] skipping %s: %v", dir, err)
			}
			continue
		}

		if !Contains(conf.Repos, repo) || (subRepo != nil && Contains(conf.Blacklist.Repo, *subRepo)) {
			continue
		}

		state, err := upstream.ReadState(stateFile)
		if err != nil {
			log.Warningf("[QG] cannot read state file: %v", err)
			continue
		}
		if releaseset.BelowTarget(state.Pkgbase, state.PkgVer, sets) {
			log.Debugf("[QG] %s at %s is below a release target, skipping", state.Pkgbase, state.PkgVer)
			continue
		}

		for _, march := range conf.March {
			if pkg := b.queueEntry(ctx, up, nil, repo, arch, state, march, unresolved); pkg != nil {
				pkgbuilds = append(pkgbuilds, pkg)
			}
		}
	}

	for fullRepo, n := range unresolved {
		b.metrics.staleStateFiles.WithLabelValues(fullRepo).Set(float64(n))
		if n > 0 {
			log.Infof("[QG] %s: %d pkgbases in state.git not resolvable upstream", fullRepo, n)
		}
	}

	return pkgbuilds, nil
}

// queueEntry runs the queue checks for one state file and march at level l, nil
// for stable, and returns the package to queue or nil. The any-arch purge and
// the drift build are stable's alone.
func (b *BuildManager) queueEntry(ctx context.Context, up *upstream.Client, l *level, repo, arch string, state *upstream.StateInfo,
	march string, unresolved map[string]int,
) *ProtoPackage {
	pkg := &ProtoPackage{
		Pkgbase:  state.Pkgbase,
		Repo:     dbpackage.Repository(repo),
		March:    march,
		FullRepo: repo + "-" + march,
		State:    state,
		Version:  state.PkgVer,
		Arch:     arch,
		level:    l,
	}

	// seed the key so a repo that has no stale state files still reports a
	// zero below. A gauge child persists once set, so leaving it absent
	// would pin the last non-zero reading forever once upstream prunes them
	if _, seen := unresolved[pkg.FullRepo]; !seen {
		unresolved[pkg.FullRepo] = 0
	}

	if !l.stable() {
		if reason, skip := b.prebuildFilter(ctx, pkg); skip {
			log.Debugf("[PB] %s->%s not pre-built: %s", pkg.metricRepo(), pkg.Pkgbase, reason)
			return nil
		}
	}

	err := pkg.toDBPackage(ctx, false)
	if err != nil {
		log.Warningf("[QG] error getting/creating dbpackage %s: %v", state.Pkgbase, err)
		return nil
	}

	available, err := pkg.isAvailable(ctx, l.handle())
	if err != nil {
		if ctx.Err() == nil {
			log.Warningf("[QG] %s->%s skipping build, unable to tell whether the mirror has it: %v", pkg.FullRepo, pkg.Pkgbase, err)
		}
		return nil
	}
	if !available {
		// mirrors the condition isAvailable takes its pacsift branch on
		// (Srcinfo is nil until further down), so this counts stale state
		// files only. Rows with a known package list also fail here whenever
		// the mirror lags, and folding those in would ruin the trend
		if pkg.DBPackage == nil || len(pkg.DBPackage.Packages) == 0 {
			unresolved[pkg.FullRepo]++
		}
		log.Debugf("[QG] %s->%s not available on mirror, skipping build", pkg.FullRepo, pkg.Pkgbase)
		return nil
	}

	aBuild, err := pkg.IsBuilt()
	if err != nil {
		// a second build next to a staged one would have both refused
		log.Warningf("[QG] %s->%s skipping build, unable to tell whether it is staged: %v", pkg.FullRepo, pkg.Pkgbase, err)
		return nil
	}
	if aBuild {
		log.Infof("[QG] %s->%s already built, skipping build", pkg.FullRepo, pkg.Pkgbase)
		return nil
	}

	if pkg.DBPackage == nil {
		err = pkg.toDBPackage(ctx, true)
		if err != nil {
			log.Warningf("[QG] error getting/creating dbpackage %s: %v", state.Pkgbase, err)
			return nil
		}
	}

	// an x86_64 state file can outlive a move to any-arch; a pre-build of it
	// could never be published
	if !l.stable() && pkg.SyncPkg != nil && pkg.SyncPkg.Architecture() == archAny {
		return nil
	}

	// Cross-check against the live pacman DB: state.git lags
	// reality for pkgrel-only rebuilds and arch-any moves leave
	// stale x86_64 state files behind. SyncPkg was resolved by
	// isAvailable above; reuse it.
	if l.stable() && pkg.SyncPkg != nil {
		// Stale extra-any state file (upstream moved from any-arch to
		// a concrete arch and state.git left the old any file behind).
		// Skip this iteration without writing to the DB so the sibling
		// concrete-arch state file is authoritative.
		if pkg.SyncPkg.Architecture() != archAny && pkg.Arch == archAny {
			log.Debugf("[QG] %s->%s ignoring stale extra-any state file (upstream arch: %s)",
				pkg.FullRepo, pkg.Pkgbase, pkg.SyncPkg.Architecture())
			return nil
		}
		if pkg.SyncPkg.Architecture() == archAny && pkg.Arch == "x86_64" {
			// Already marked from a prior cycle: nothing to redo.
			// Accept SkipReasonAnyArch too: when both extra-any and
			// extra-x86_64 state files exist, isEligible's any-path
			// overwrites our SkipReason on alternate iterations, and
			// without this we'd re-push the no-op purge every cycle.
			if pkg.DBPackage.Status == dbpackage.StatusSkipped &&
				(pkg.DBPackage.SkipReason == SkipReasonAnyArchMoved ||
					pkg.DBPackage.SkipReason == SkipReasonAnyArch) {
				return nil
			}
			log.Infof("[QG] %s->%s upstream moved to any-arch, dropping", pkg.FullRepo, pkg.Pkgbase)
			pkg.DBPackage, err = pkg.DBPackage.Update().
				SetStatus(dbpackage.StatusSkipped).
				SetSkipReason(SkipReasonAnyArchMoved).
				SetTagRev(state.TagRev).
				SetVersion(state.PkgVer).
				Save(ctx)
			if err != nil {
				log.Warningf("[QG] error updating dbpackage %s: %v", state.Pkgbase, err)
				return nil
			}
			buildManager.repoPurge[pkg.FullRepo] <- []*ProtoPackage{pkg}
			return nil
		}
		if pkgver.Drifted(pkg.SyncPkg.Version(), state.PkgVer, pkg.DBPackage.RepoVersion) {
			pkg.DriftVersion = pkg.SyncPkg.Version()
			pkg.Version = pkg.DriftVersion
			log.Infof("[QG] %s->%s upstream version drift detected (state: %s < upstream: %s, repo: %q), building from tag %s",
				pkg.FullRepo, pkg.Pkgbase, state.PkgVer, pkg.DriftVersion, pkg.DBPackage.RepoVersion, pkgver.Tag(pkg.DriftVersion))
		}
	}

	if pkg.DriftVersion == "" && pkg.DBPackage.TagRev != nil && *pkg.DBPackage.TagRev == state.TagRev {
		return nil
	}

	// A GHC rebuild retags over a thousand packages, none of which is built here,
	// and their paced .SRCINFO fetches would hold up the queue. The sync package
	// speaks for its own version only, so a newer tag waits for the mirror.
	if pkg.isHaskell() {
		if alpm.VerCmp(pkg.SyncPkg.Version(), state.PkgVer) < 0 {
			return nil
		}
		pkg.Version = pkg.SyncPkg.Version()
	} else if srcInfo, err := up.FetchSrcinfo(ctx, pkg.DBPackage.Pkgbase, pkg.srcinfoRef()); err == nil {
		pkg.takeSrcinfo(srcInfo)
	} else if errors.Is(err, upstream.ErrInvalidMeta) {
		log.Warningf("[QG] %s->%s ignoring its .SRCINFO: %v", pkg.FullRepo, pkg.Pkgbase, err)
	}

	if !pkg.isEligible(ctx) {
		return nil
	}

	// after isEligible, which stops a package whose published version is ahead
	if l.stable() && len(levels) > 0 && pkg.DriftVersion == "" && pkg.DBPackage.Status != dbpackage.StatusSkipped &&
		b.takeHeld(ctx, pkg) {
		return nil
	}

	pkg.DBPackage, err = pkg.DBPackage.Update().SetStatus(dbpackage.StatusQueued).Save(ctx)
	if err != nil {
		log.Warningf("[QG] error updating dbpackage %s: %v", state.Pkgbase, err)
	}
	b.metrics.queueSize.WithLabelValues(pkg.metricRepo(), "queued").Inc()
	return pkg
}

// prebuildFilter leaves out what is not worth pre-building, and keeps the
// stable row, which the pre-build's build number and memory budget start from.
func (b *BuildManager) prebuildFilter(ctx context.Context, pkg *ProtoPackage) (reason string, skip bool) {
	keys := []predicate.DBPackage{dbpackage.Pkgbase(pkg.Pkgbase), dbpackage.March(pkg.March), dbpackage.RepositoryEQ(pkg.Repo)}
	stableRow, err := db.DBPackage.Query().Where(keys...).Only(ctx)
	if err != nil && !ent.IsNotFound(err) {
		return fmt.Sprintf("error reading stable row: %v", err), true
	}

	c := prebuildCandidate{limit: prebuildMaxBuildTime()}
	if stableRow != nil {
		pkg.stableRow = stableRow
		c.stableStatus, c.stableDuration = stableRow.Status, stableRow.BuildDuration
	}
	for _, other := range levels {
		if other == pkg.level {
			continue
		}
		held, err := other.entClient.DBPackage.Query().Where(append(slices.Clone(keys),
			dbpackage.StatusEQ(dbpackage.StatusBuilt), dbpackage.TagRevEQ(pkg.State.TagRev))...).Exist(ctx)
		if err != nil {
			return fmt.Sprintf("error reading %s rows: %v", other, err), true
		}
		c.heldElsewhere = c.heldElsewhere || held
	}
	return c.skip()
}

// genLevelQueue is one pre-build queue over all levels, testing first. It reads
// the state files of each level's own repos and nothing else, and stops at
// until: what it did not reach waits for the next slice.
func (b *BuildManager) genLevelQueue(ctx context.Context, up *upstream.Client, until time.Time) ([]*ProtoPackage, error) {
	var queue []*ProtoPackage
	// stale state files are reported for stable only
	unresolved := make(map[string]int)
	for _, l := range levels {
		if !l.available() {
			log.Infof("[PB] %s has no sync databases this cycle, not pre-building it", l)
			continue
		}
		for _, repo := range conf.Repos {
			stateFiles, err := stateFilesIn(filepath.Join(conf.Basedir.Work, stateDir, l.stateDir(repo)))
			if err != nil {
				return nil, fmt.Errorf("error scanning for %s state-files: %w", l, err)
			}
			for _, stateFile := range stateFiles {
				if !admit(time.Now(), until) {
					log.Infof("[PB] pre-build queue cut off at %d items, the rest waits for the next slice", len(queue))
					return queue, nil
				}
				state, err := upstream.ReadState(stateFile)
				if err != nil {
					log.Warningf("[PB] cannot read state file: %v", err)
					continue
				}
				for _, march := range conf.March {
					if pkg := b.queueEntry(ctx, up, l, repo, conf.Arch, state, march, unresolved); pkg != nil {
						queue = append(queue, pkg)
					}
				}
			}
		}
	}
	return queue, nil
}
