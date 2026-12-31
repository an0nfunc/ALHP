package builder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Jguer/go-alpm/v2"
	"github.com/c2h5oh/datasize"
	"github.com/google/uuid"
	treecopy "github.com/otiai10/copy"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/buildlog"
	"somegit.dev/ALHP/ALHP.GO/internal/kernelrelease"
	"somegit.dev/ALHP/ALHP.GO/internal/makepkgconf"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgver"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// killSkipReasons is every skip reason killReason can persist. Housekeeping's
// requeue paths exclude the whole set, so a new kill cause must be added here or
// the build it kills gets rebuilt into the same hang.
var killSkipReasons = []string{SkipReasonStalled, SkipReasonSilent, SkipReasonTimeout}

func (p *ProtoPackage) build(ctx context.Context, up *upstream.Client) (time.Duration, error) {
	start := time.Now().UTC()
	// one id per build, rendered as the chroot copy name and the network namespace
	// name; neither is derived from the other
	buildID := uuid.New().String()
	chroot := sandbox.ChrootName(buildID)

	buildFolder, err := p.setupBuildDir(ctx, up)
	if err != nil {
		switch classifySetupErr(ctx, err) {
		case setupInvalidMeta:
			// reachable before build()'s own check below, because genQueue assigns
			// Version from the sync database for drift builds
			log.Warningf("[P] skipping %s->%s: %v", p.FullRepo, p.Pkgbase, err)
			p.DBPackage = p.DBPackage.Update().SetStatus(dbpackage.StatusSkipped).
				SetSkipReason(SkipReasonInvalidVersion).SetTagRev(p.State.TagRev).SaveX(ctx)

			return time.Since(start), ErrorNotEligible
		case setupSourceDelayed:
			// TagRev left alone like the other delays, so the next cycle queues the
			// package again
			log.Infof("[P] delayed %s->%s: %v", p.FullRepo, p.Pkgbase, err)
			p.DBPackage = p.DBPackage.Update().SetStatus(dbpackage.StatusDelayed).
				SetSkipReason(SkipReasonSourceUnavailable).SaveX(ctx)

			return time.Since(start), ErrorNotEligible
		case setupNotEligible:
			return time.Since(start), fmt.Errorf("%w: error setting up build folder: %w", ErrorNotEligible, err)
		case setupFailed:
		}

		return time.Since(start), fmt.Errorf("error setting up build folder: %w", err)
	}
	defer func() {
		log.Debugf("removing chroot %s", chroot)
		err := cleanBuildDir(buildFolder, filepath.Join(conf.Basedir.Work, p.level.chrootBase(), chroot))
		if err != nil {
			log.Errorf("error removing builddir %s and chroot %s: %v", buildFolder, chroot, err)
		}
	}()

	if err := p.readVersion(ctx); err != nil {
		return time.Since(start), err
	}
	// the .SRCINFO this came from is upstream's text and is not linted by makepkg;
	// the version becomes a directory name that helpers running as root are handed
	if err := upstream.CheckMetaName("version", p.Version); err != nil {
		// ErrorNotEligible so a bad new upstream version does not delete the good
		// published build. TagRev is pinned like every other terminal skip, though
		// note genQueue's re-pick guard is skipped for drift builds.
		log.Warningf("[P] skipping %s->%s: %v", p.FullRepo, p.Pkgbase, err)
		p.DBPackage = p.DBPackage.Update().SetStatus(dbpackage.StatusSkipped).
			SetSkipReason(SkipReasonInvalidVersion).SetTagRev(p.State.TagRev).SaveX(ctx)

		return time.Since(start), ErrorNotEligible
	}

	// Refuse to publish what upstream has not released. Without a recorded revision
	// the version is all that ties a drift build's tag to the package in upstream's
	// repo. A pinned build may differ from the mirror, which is just state.git
	// having moved before the mirror synced.
	if p.unreleased() {
		log.Infof("[P] skipping %s->%s->%s: tag %s is not the released version (upstream repo: %s)",
			p.FullRepo, p.Pkgbase, p.Version, pkgver.Tag(p.DriftVersion), p.DriftVersion)
		// Delayed, not skipped: this resolves itself once state.git or the mirror
		// catches up, and housekeeping purges the published build of any package left
		// skipped. Purging here would take down the good older build over a
		// version upstream has not released.
		// TagRev is left alone because terminal outcomes pin it and delays do
		// not; the other delays below do the same. Nothing published, so
		// nothing to re-pin to.
		p.DBPackage = p.DBPackage.Update().SetStatus(dbpackage.StatusDelayed).
			SetSkipReason(SkipReasonUnreleased).SaveX(ctx)

		return time.Since(start), ErrorNotEligible
	}

	p.DBPackage = p.DBPackage.Update().SetPackages(packages2slice(p.Srcinfo.Packages)).SaveX(ctx)

	if p.isHaskell() {
		p.DBPackage = p.DBPackage.Update().SetStatus(dbpackage.StatusSkipped).SetSkipReason("haskell").SetTagRev(p.State.TagRev).SaveX(ctx)
		if p.level.stable() {
			buildManager.repoPurge[p.FullRepo] <- []*ProtoPackage{p}
		}
		return time.Since(start), ErrorNotEligible
	}

	isLatest, local, syncVersion, err := p.isMirrorLatest(p.level.handle())
	if err != nil {
		var multipleStateFilesError MultipleStateFilesError
		var unableToSatisfyError UnableToSatisfyError
		switch {
		default:
			return time.Since(start), fmt.Errorf("error solving deps: %w", err)
		case errors.As(err, &multipleStateFilesError):
			log.Infof("skipped %s: multiple PKGBUILDs for dependency found: %v", p.Srcinfo.Pkgbase, err)
			p.DBPackage = p.DBPackage.Update().SetStatus(dbpackage.StatusSkipped).SetSkipReason("multiple PKGBUILD for dep. found").SaveX(ctx)
			return time.Since(start), err
		case errors.As(err, &unableToSatisfyError):
			log.Infof("skipped %s: unable to resolve dependencies: %v", p.Srcinfo.Pkgbase, err)
			p.DBPackage = p.DBPackage.Update().SetStatus(dbpackage.StatusSkipped).SetSkipReason("unable to resolve dependencies").SaveX(ctx)
			return time.Since(start), ErrorNotEligible
		}
	}

	if !isLatest {
		if local != nil {
			log.Infof("delayed %s: not all dependencies are up to date (local: %s==%s, sync: %s==%s)",
				p.Srcinfo.Pkgbase, local.Name(), local.Version(), local.Name(), syncVersion)
			p.DBPackage.Update().SetStatus(dbpackage.StatusDelayed).
				SetSkipReason(fmt.Sprintf("waiting for %s==%s", local.Name(), syncVersion)).ExecX(ctx)

			// Returning an error here causes the package to be purged.
			// Purge delayed packages in case delay is caused by inconsistencies in state.
			// Worst case would be clients downloading a package update twice, once from their official mirror,
			// and then after build from ALHP. Best case we prevent a not buildable package from staying in the repos
			// in an outdated version.
			if time.Since(local.BuildDate()).Hours() >= 48 && p.DBPackage.RepoVersion != "" {
				return time.Since(start), errors.New("overdue package waiting")
			}
		} else {
			log.Infof("delayed %s: not all dependencies are up to date or resolvable", p.Srcinfo.Pkgbase)
			p.DBPackage.Update().SetStatus(dbpackage.StatusDelayed).SetSkipReason("waiting for mirror").ExecX(ctx)
		}

		return time.Since(start), ErrorNotEligible
	}

	log.Infof("[P] build starting: %s->%s->%s", p.metricRepo(), p.Pkgbase, p.Version)

	// kept across the build: SetStatus(Building) clears it, and the soname check
	// below needs to know whether this package was already rejected once
	priorSkipReason := p.DBPackage.SkipReason
	p.DBPackage = p.DBPackage.Update().SetStatus(dbpackage.StatusBuilding).ClearSkipReason().SaveX(ctx)

	// not fatal: makepkg verifies the sources itself and fails the build with its
	// own message, which names the key but not why it is absent. This line carries
	// what it cannot, the declared keys no keyserver supplied and whatever any
	// server that failed reported.
	if err := p.importKeys(ctx); err != nil {
		log.Warningf("[P] %s->%s->%s source verification will fail: %v", p.FullRepo, p.Pkgbase, p.Version, err)
	}

	// before nextBuildNo: a rewrite we cannot prove is abandoned, and abandoning
	// it must not consume a build number. Also before increasePkgRel, so the bound
	// edit is the only change in flight and p.Srcinfo is still upstream's
	if err := p.prepareBoundRewrite(ctx); err != nil {
		// a shutdown killing makepkg mid-reparse is not the package's fault, and
		// counting it would both dirty the metric and consume a build number for
		// every package in flight at the time
		if ctx.Err() != nil {
			return time.Since(start), ctx.Err()
		}
		// counted before the branch below, so the attempt that most conclusively
		// could not be verified is not the one the counter misses
		buildManager.metrics.boundRewritesRefused.WithLabelValues(p.metricRepo()).Inc()
		if errors.Is(err, errPkgbuildDirty) {
			// Neither the original nor a proven rewrite, so building it would
			// publish something nothing has vetted. Wrapped in ErrorNotEligible so
			// the published version survives: the only way to get here is a failed
			// write, which is a host fault (ENOSPC, EIO, a read-only mount) that
			// says nothing about the package and would otherwise walk the repo
			// deleting every build in turn.
			return time.Since(start), fmt.Errorf("%w: %w", ErrorNotEligible, err)
		}
		// otherwise today's behavior, minus the fix: the package still carries the
		// bug and checkArtifactBounds reports it, which beats not publishing it
		log.Warningf("[P] %s->%s building without bound rewrite: %v", p.FullRepo, p.Pkgbase, err)
	}

	buildNo, maxVersionBase, err := p.nextBuildNo()
	if err != nil {
		return time.Since(start), err
	}
	// before the build, not after: a build that fails or gets discarded must
	// still consume its number, because by the time we know it published
	// nothing the artifact may already have been moved live
	p.DBPackage = p.DBPackage.Update().SetBuildNo(buildNo).SetMaxVersionBase(maxVersionBase).SaveX(ctx)

	err = p.increasePkgRel(ctx, buildNo)
	if err != nil {
		return time.Since(start), p.requeueAfter(ctx, fmt.Errorf("error while increasing pkgrel: %w", err))
	}

	p.PkgFiles = []string{}

	// default to LTO
	makepkgFile := makepkgconf.File
	if p.DBPackage.Lto == dbpackage.LtoDisabled || p.DBPackage.Lto == dbpackage.LtoAutoDisabled {
		// use non-lto makepkg.conf if LTO is blacklisted for this package
		makepkgFile = makepkgconf.FileNoLTO
	}
	// buildCtx carries the per-build deadlines; canceling it kills the build without
	// disturbing the process-wide ctx, and the cause tells the two deadlines apart.
	buildCtx, cancelBuild := context.WithCancelCause(ctx)
	defer cancelBuild(nil)
	// read for pre-builds only: a stable build must not depend on the prebuild config
	var limit time.Duration
	if !p.level.stable() {
		limit = prebuildMaxBuildTime()
	}
	if timeout, cause := buildCap(p.level, buildTimeout(), limit); timeout > 0 {
		var stopTimeout context.CancelFunc
		buildCtx, stopTimeout = context.WithTimeoutCause(buildCtx, timeout, cause)
		defer stopTimeout()
	}

	cmd, releaseCmd, err := sandbox.Command(buildCtx, &sandbox.Spec{
		ID:       buildID,
		Pkgbuild: p.Pkgbuild,
		Chroot:   filepath.Join(conf.Basedir.Work, p.level.chrootBase()),
		ConfDir:  filepath.Join(conf.Basedir.Work, makepkgconf.Dir),
		ConfFile: fmt.Sprintf(makepkgFile, p.March),
		Isolated: networkIsolationEnabled(),
	})
	if err != nil {
		return time.Since(start), err
	}
	defer releaseCmd()
	buildManager.addresses.AddInterfaces()
	out := &buildlog.Output{Hide: buildManager.addresses.Hide}
	progress := sandbox.NewProgressWriter(out)
	cmd.Stdout = progress
	cmd.Stderr = progress

	if err = cmd.Start(); err != nil {
		return time.Since(start), fmt.Errorf("error starting build: %w", err)
	}

	p.disk.Start(buildFolder, filepath.Join(conf.Basedir.Work, p.level.chrootBase(), chroot))

	finishLog := buildManager.logs.Follow(
		buildlog.Key{Level: p.level.String(), Repo: p.FullRepo, Pkgbase: p.Pkgbase}, out, progress)

	limits := sandbox.NewStallLimits(conf.Build.StallTimeout, conf.Build.SilenceTimeout)
	monitor := sandbox.StartMonitor(cmd.Process.Pid, progress, limits, func(cause error) {
		log.Warningf("[P] %s->%s->%s: %s, killing build", p.FullRepo, p.Pkgbase, p.Version, limits.Reason(cause))
		cancelBuild(cause)
	})

	err = cmd.Wait()
	peakMem, outOfMemory := monitor.Stop()
	peakDisk, minFree := p.disk.Stop()
	// what a failed isolation setup prints is about the host, not the build
	finishLog(!networkIsolationEnabled() || cmd.ProcessState.ExitCode() != sandbox.ExitSetupFailed)

	// a child that outlived a successful build and held the output pipe open trips
	// WaitDelay. os/exec closes the pipes and drains its copy goroutines before
	// returning this, so the log and the artifacts are complete and only the pipe was
	// late; without this the build would be recorded as "failed: exit code 0".
	// Gated on ctx so a shutdown landing in this window still takes the early return
	// below instead of publishing against a canceled context.
	if ctx.Err() == nil && errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		// not redundant with the ctx gate above, which only sees the process-wide
		// context: our own stall can set the cause during Wait's pipe drain, after
		// the cancel handshake, so nothing was killed but the build still exited 0
		if _, _, killed := killReason(context.Cause(buildCtx)); !killed {
			log.Warningf("[P] %s->%s->%s exited successfully but left a child holding the output pipe",
				p.FullRepo, p.Pkgbase, p.Version)
			err = nil
		}
	}

	if err != nil {
		if ctx.Err() != nil {
			return time.Since(start), ctx.Err()
		}

		// Isolation never came up, so no build ran and this says nothing about the
		// package. Checked before everything below because the alternative is the
		// generic failure path, which records a failed build pinned to the current
		// TagRev and purges the published package: one bad /etc/resolv.conf would
		// walk the whole repo and delete it, with no requeue until upstream moves.
		if networkIsolationEnabled() && cmd.ProcessState.ExitCode() == sandbox.ExitSetupFailed {
			p.DBPackage.Update().SetStatus(dbpackage.StatusQueued).ExecX(ctx)
			// ErrorNotEligible, so buildQueue's error branch does not purge: the
			// published package is still good, and 121 is a host-wide fault that would
			// otherwise delete one package per build until someone noticed.
			log.Errorf("[P] %s->%s network isolation setup failed: %s", p.FullRepo, p.Pkgbase,
				strings.TrimSpace(sandbox.LastLine(out.String())))
			buildManager.isolationFailures.Add(1)

			return time.Since(start), ErrorNotEligible
		}

		// checked before the log heuristics below: a killed build's log is truncated
		// mid-stream and could incidentally match one of them, which would requeue the
		// package and hang it again on the next pass
		cause := context.Cause(buildCtx)
		if errors.Is(cause, errPrebuildLimit) {
			log.Infof("[PB] %s->%s->%s ran past %s, leaving it to the build at release",
				p.metricRepo(), p.Pkgbase, p.Version, prebuildMaxBuildTime())
			p.DBPackage.Update().SetStatus(dbpackage.StatusSkipped).SetSkipReason(SkipReasonPrebuildLimit).
				SetTagRev(p.State.TagRev).ExecX(ctx)
			return time.Since(start), fmt.Errorf("build killed: %w", cause)
		}
		if metric, skipReason, killed := killReason(cause); killed {
			buildManager.metrics.buildsKilled.WithLabelValues(p.metricRepo(), metric).Inc()
			if fErr := p.recordFailedBuild(ctx, start, out.String(), skipReason); fErr != nil {
				return time.Since(start), fErr
			}
			return time.Since(start), fmt.Errorf("build killed: %w", cause)
		}

		// A full disk is usually not the package's fault: ErrorNotEligible keeps the
		// published build, and the version is tried again. Comes before the LTO check,
		// because a link that runs out of space matches that too.
		if minFree < diskFull && buildManager.diskRetries.again(p.sourceKey(), maxDiskRetries) {
			p.DBPackage.Update().SetStatus(dbpackage.StatusQueued).
				SetMaxDisk(diskKB(max(peakDisk, diskSize(p.recordedDisk())))).ExecX(ctx)
			log.Warningf("[P] %s->%s->%s will be built again: the disk was full (%s free, the build used %s)",
				p.metricRepo(), p.Pkgbase, p.Version, minFree.HumanReadable(), peakDisk.HumanReadable())
			return time.Since(start), ErrorNotEligible
		}

		// before the LTO check, because the output of a killed linker matches it
		if outOfMemory && p.retryOutOfMemory(ctx, peakMem) {
			return time.Since(start), ErrorNotEligible
		}

		if p.DBPackage.Lto != dbpackage.LtoAutoDisabled && p.DBPackage.Lto != dbpackage.LtoDisabled &&
			(reLdError.MatchString(out.String()) || reRustLTOError.MatchString(out.String())) {
			p.DBPackage.Update().SetStatus(dbpackage.StatusQueued).SetSkipReason("non-LTO rebuild").SetLto(dbpackage.LtoAutoDisabled).ExecX(ctx)
			return time.Since(start), errors.New("ld/lto-incompatibility error detected, LTO disabled")
		}

		if reDownloadError.MatchString(out.String()) || reDownloadError2.MatchString(out.String()) ||
			rePortError.MatchString(out.String()) || reSigError.MatchString(out.String()) {
			p.DBPackage.Update().SetStatus(dbpackage.StatusQueued).ExecX(ctx)
			return time.Since(start), errors.New("known build error detected")
		}

		// makepkg could not fetch a source, which says nothing about the package:
		// ErrorNotEligible keeps the published build, and the version is tried
		// again. Bounded, because a source that is gone fails this way every time.
		if failure := reSourceError.FindString(out.String()); failure != "" &&
			buildManager.sourceRetries.again(p.sourceKey(), maxSourceRetries) {
			p.DBPackage.Update().SetStatus(dbpackage.StatusQueued).ExecX(ctx)
			log.Warningf("[P] %s->%s->%s will be built again: %s", p.metricRepo(), p.Pkgbase, p.Version,
				strings.TrimPrefix(failure, "==> ERROR: "))
			return time.Since(start), ErrorNotEligible
		}

		if fErr := p.recordFailedBuild(ctx, start, out.String(), noSkipReason); fErr != nil {
			return time.Since(start), fErr
		}
		return time.Since(start), fmt.Errorf("build failed: exit code %d", cmd.ProcessState.ExitCode())
	}

	buildManager.isolationFailures.Store(0)
	buildManager.sourceRetries.forget(p.sourceKey())
	buildManager.diskRetries.forget(p.sourceKey())
	buildManager.memoryRetries.forget(p.sourceKey())

	Rusage, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok {
		log.Panicf("rusage is not of type *syscall.Rusage, are we running on unix-like?")
	}

	artifactDir := filepath.Dir(p.Pkgbuild)
	pkgFiles, err := p.builtPackages(artifactDir)
	if noVerdict(err) {
		return time.Since(start), p.requeueAfter(ctx, err)
	}
	if err != nil {
		log.Warningf("[P] discarding %s->%s->%s: %v", p.FullRepo, p.Pkgbase, p.Version, err)
		// Only the reason is stored as the log, like for a kernel release below. The
		// log is public, so our paths are cut from it.
		reason := strings.ReplaceAll(err.Error(), artifactDir+string(filepath.Separator), "")
		if fErr := p.recordFailedBuild(ctx, start, reason+"\n", SkipReasonArtifacts); fErr != nil {
			return time.Since(start), fErr
		}
		return time.Since(start), err
	}

	p.PkgFiles = pkgFiles
	sonames, sonamesFiles, err := p.checkArtifacts(ctx, start, priorSkipReason)
	if err != nil {
		return time.Since(start), err
	}

	updatePkg := p.DBPackage.Update().
		SetSonames(sonames).
		SetSonamesFiles(sonamesFiles).
		SetStatus(dbpackage.StatusBuilt).
		SetLto(dbpackage.LtoEnabled).
		SetBuildTimeStart(start).
		SetLastVersionBuild(p.Version).
		SetTagRev(p.State.TagRev).
		SetMaxRss(peakMem).
		SetMaxDisk(diskKB(peakDisk)).
		SetIoOut(Rusage.Oublock).
		SetIoIn(Rusage.Inblock).
		SetUTime(Rusage.Utime.Sec).
		SetSTime(Rusage.Stime.Sec).
		SetBuildDuration(int64(time.Since(start).Seconds()))

	if p.DBPackage.Lto != dbpackage.LtoDisabled && p.DBPackage.Lto != dbpackage.LtoAutoDisabled {
		updatePkg.SetLto(dbpackage.LtoEnabled)
	}

	err = p.stageBuild(ctx, updatePkg)
	return time.Since(start), err
}

// stageBuild signs PkgFiles, writes row and stages the packages, in that order: the
// publish refuses a staged build whose row does not say built, while housekeeping
// queues a row again that has none. A shutdown does not stop it, as the build is done.
func (p *ProtoPackage) stageBuild(ctx context.Context, row *ent.DBPackageUpdateOne) error {
	copyFiles := make([]string, 0, 2*len(p.PkgFiles))
	for _, file := range p.PkgFiles {
		if err := pkgfile.Sign(file, file+".sig"); err != nil {
			return p.requeueAfter(ctx, err)
		}
		copyFiles = append(copyFiles, file, file+".sig")
	}
	if err := row.Exec(context.WithoutCancel(ctx)); err != nil {
		return p.requeueAfter(ctx, fmt.Errorf("error recording the build: %w", err))
	}
	staged, err := stageArtifacts(copyFiles, p.level.targetDir(p.FullRepo))
	if err != nil {
		return p.requeueAfter(ctx, err)
	}
	p.PkgFiles = staged
	return nil
}

// checkArtifacts decides whether PkgFiles, the packages in the build directory, may be
// published, and returns the sonames to record for them. Nothing is staged before it
// is through, or a shutdown in between would leave an unchecked build to publish.
func (p *ProtoPackage) checkArtifacts(ctx context.Context, start time.Time, priorSkipReason string,
) (sonames []string, sonamesFiles bool, err error) {
	// the build itself succeeded, so any log from an earlier failure is stale. Left
	// behind, it lets logHK requeue the package and undo the escalation of the soname
	// check below.
	if err := os.Remove(filepath.Join(p.level.logDir(p.March), p.Pkgbase+".log")); err != nil && !os.IsNotExist(err) {
		return nil, false, p.requeueAfter(ctx, fmt.Errorf("error removing log: %w", err))
	}

	// Never publish an artifact that links a soname the repos no longer carry.
	// The mirror's own dependency closure can be transiently unsatisfiable at
	// the ABI level, and version comparison cannot see it: depends carry plain
	// pkgnames, so nothing upstream says which soname a build needs.
	//
	// The previous baseline is kept unless a new one is computed, so a transient
	// read error cannot disarm the housekeeping check for this package. Its
	// marker stays with it, or a marked baseline would be relabelled.
	sonames, sonamesFiles = p.DBPackage.Sonames, p.DBPackage.SonamesFiles
	if scan, sErr := soname.ScanPackages(p.runtimePkgFiles()); sErr != nil {
		log.Warningf("[P] %s->%s error reading sonames: %v", p.FullRepo, p.Pkgbase, sErr)
	} else {
		// A plain error, so the queue purges the published kernel and users fall
		// back to Arch's. Only the reason is stored as the log, since logHK
		// requeues a failed build whose log matches a transient-error pattern.
		if drift := kernelrelease.Unpinned(scan.KernelReleases, pkgver.PkgRel(p.Version)); len(drift) > 0 {
			reason := fmt.Sprintf("kernel release %s carries our build number, prebuilt modules cannot load on it",
				strings.Join(drift, ", "))
			log.Warningf("[P] discarding %s->%s->%s: %s", p.FullRepo, p.Pkgbase, p.Version, reason)
			if err := p.recordFailedBuild(ctx, start, reason+"\n", SkipReasonKernelRelease); err != nil {
				return nil, false, err
			}
			return nil, false, errors.New(reason)
		}

		buildManager.alpmMutex.Lock()
		index := p.level.provided()
		stale, staleErr := soname.StaleAgainstDeps(scan, p.srcinfoDepends(), p.level.handle(), index)
		buildManager.alpmMutex.Unlock()

		switch {
		case staleErr != nil:
			log.Warningf("[P] %s->%s error resolving sonames: %v", p.FullRepo, p.Pkgbase, staleErr)
		case len(stale) > 0:
			reason := SkipReasonSonameMismatch + soname.MismatchStrings(stale)
			log.Warningf("[P] discarding %s->%s->%s: %s", p.FullRepo, p.Pkgbase, p.Version, reason)
			// normally the library is mid-transition and the next cycle's chroot
			// refresh resolves it, so delay and retry. If a rebuild already
			// failed to resolve it, stop: retrying costs a full compile per
			// cycle, and failed both surfaces it and lets housekeeping purge
			// whatever stale version is still published.
			status := dbpackage.StatusDelayed
			if strings.HasPrefix(priorSkipReason, SkipReasonSonameMismatch) {
				log.Warningf("[P] %s->%s rebuild did not resolve soname mismatch, marking failed",
					p.FullRepo, p.Pkgbase)
				status = dbpackage.StatusFailed
			}
			p.DBPackage.Update().SetStatus(status).SetSkipReason(reason).ExecX(ctx)
			return nil, false, ErrorNotEligible
		default:
			sonames, sonamesFiles = index.Baseline(scan)
		}
	}

	// after the soname gate, so a discarded artifact is not inspected, and before
	// the row is marked built. Reports without discarding: a surviving bound means
	// the artifact is what ALHP ships today, so withholding it would cost users a
	// package to fix nothing
	if n := p.checkArtifactBounds(); n > 0 {
		buildManager.metrics.defeatedBoundEntries.WithLabelValues(p.metricRepo(), "artifact").Add(float64(n))
	}

	return sonames, sonamesFiles, nil
}

// requeueAfter queues the package again after a step that only fails because of the
// server, such as a full disk. ErrorNotEligible keeps the published build. The tag is
// cleared because stageBuild may have stored it, and the queue passes over a package
// whose tag is that of the state.
func (p *ProtoPackage) requeueAfter(ctx context.Context, cause error) error {
	log.Errorf("[P] %s->%s->%s will be built again: %v", p.metricRepo(), p.Pkgbase, p.Version, cause)
	if err := p.DBPackage.Update().SetStatus(dbpackage.StatusQueued).ClearTagRev().Exec(context.WithoutCancel(ctx)); err != nil {
		log.Errorf("[P] %s->%s error queueing it again: %v", p.metricRepo(), p.Pkgbase, err)
	}
	return fmt.Errorf("%w: %w", ErrorNotEligible, cause)
}

// retryOutOfMemory queues a build again that failed while the server was out of memory.
// It returns false once the version has used up its retries. The memory is recorded to
// make the next try wait until there is room for it.
func (p *ProtoPackage) retryOutOfMemory(ctx context.Context, peakMem int64) bool {
	if !buildManager.memoryRetries.again(p.sourceKey(), maxMemoryRetries) {
		return false
	}

	needed := peakMem
	if recorded := p.DBPackage.MaxRss; recorded != nil {
		needed = max(needed, *recorded)
	}
	// above maxBuildMemory the package would be skipped and its published build withdrawn
	needed = min(needed, int64(maxBuildMemory()/datasize.KB)) //nolint:gosec
	p.DBPackage.Update().SetStatus(dbpackage.StatusQueued).SetMaxRss(needed).ExecX(ctx)
	log.Warningf("[P] %s->%s->%s will be built again: the server ran out of memory (the build used %s)",
		p.metricRepo(), p.Pkgbase, p.Version, (datasize.ByteSize(peakMem) * datasize.KB).HumanReadable()) //nolint:gosec
	return true
}

// recordFailedBuild writes the build log to the log directory and marks the package
// as failed. skipReason is kept for operator visibility; an empty value clears it.
func (p *ProtoPackage) recordFailedBuild(ctx context.Context, start time.Time, buildLog, skipReason string) error {
	if err := os.MkdirAll(p.level.logDir(p.March), 0o755); err != nil {
		return fmt.Errorf("error creating logdir: %w", err)
	}
	// once more, for an address the server only got while the build was running
	text := buildManager.addresses.Hide([]byte(strings.ToValidUTF8(buildLog, "")))
	if err := os.WriteFile(filepath.Join(p.level.logDir(p.March), p.Pkgbase+".log"), text, 0o644); err != nil { //nolint:gosec
		return fmt.Errorf("error writing to logdir: %w", err)
	}

	// LastVersionBuild is not cleared here, unlike the resource stats below: it
	// records the last version that published, not anything about this build,
	// and seedBuildNo recovers a purged row from it
	updatePkg := p.DBPackage.Update().
		SetStatus(dbpackage.StatusFailed).
		SetBuildTimeStart(start).
		ClearMaxRss().
		ClearIoOut().
		ClearIoIn().
		ClearUTime().
		ClearSTime().
		SetTagRev(p.State.TagRev)

	if skipReason == "" {
		updatePkg.ClearSkipReason()
	} else {
		updatePkg.SetSkipReason(skipReason)
	}

	updatePkg.ExecX(ctx)
	return nil
}

// stageArtifacts copies files into holdingDir and returns the staged package
// paths, signatures left out. A failure removes everything it copied, since a
// failed build reaches the purge of the published version and a partial staging
// would then be published in its place.
func stageArtifacts(files []string, holdingDir string) (pkgFiles []string, err error) {
	if err = os.MkdirAll(holdingDir, 0o755); err != nil {
		return nil, fmt.Errorf("error creating %s: %w", holdingDir, err)
	}

	created := make([]string, 0, len(files))
	defer func() {
		if err == nil {
			return
		}
		for _, file := range created {
			if rErr := os.Remove(file); rErr != nil && !os.IsNotExist(rErr) {
				log.Errorf("unable to remove partially staged %s: %v", file, rErr)
			}
		}
	}()

	for _, file := range files {
		dest := filepath.Join(holdingDir, filepath.Base(file))
		created = append(created, dest)
		if err = treecopy.Copy(file, dest); err != nil {
			return nil, fmt.Errorf("error while copying file to %s: %w", dest, err)
		}
		if filepath.Ext(file) != ".sig" {
			pkgFiles = append(pkgFiles, dest)
		}
	}
	return pkgFiles, nil
}

type setupOutcome int

const (
	// setupFailed is left for an error nothing below anticipates, so a new
	// failure mode surfaces as a failed build rather than as a quiet delay
	setupFailed setupOutcome = iota
	setupInvalidMeta
	setupSourceDelayed
	// setupNotEligible is a host fault or a shutdown, neither of which says
	// anything about the package
	setupNotEligible
)

// classifySetupErr decides what a setupBuildDir error means for the package.
// Only setupFailed reaches buildQueue's purge. A delay is recorded only while ctx
// is live, since build() records it with SaveX on that same ctx.
func classifySetupErr(ctx context.Context, err error) setupOutcome {
	switch {
	case errors.Is(err, upstream.ErrInvalidMeta):
		return setupInvalidMeta
	case errors.Is(err, upstream.ErrSourceUnavailable) && ctx.Err() == nil:
		return setupSourceDelayed
	case errors.Is(err, upstream.ErrSourceUnavailable), errors.Is(err, ErrorNotEligible):
		return setupNotEligible
	default:
		return setupFailed
	}
}

// nextBuildNo picks the build number p.Version gets published under, and the
// high-water version base that follows from it.
//
// A published filename must never be reused: mirrors and pacman caches treat it
// as immutable, so different content under a name someone already fetched fails
// signature verification for them with nothing to explain why. Two builds of one
// upstream version are otherwise identical, so the build number is all that
// keeps the name unique.
//
// Restarting at 1 is safe only above everything this row ever built, where no
// filename can exist yet, and the mark only rises, so a base can trip the reset
// at most once. Everything else continues a counter that only moves forward,
// which is what covers upstream walking a version back and then forward again: a
// build publishes 1.0-2.1, housekeeping purges it because upstream no longer
// has -2, and upstream then releases -2 for real.
//
// Bases rather than versions, because increasePkgRel replaces the trailing
// pkgrel component instead of appending to it, so upstream pkgrel 1 and 1.1 both
// publish into 1.N. Comparing full versions lets upstream's own fractional bump
// trip the reset and land the counter back inside numbers 1.N already used.
//
// The bump past upstream's own build number keeps a package built from pkgrel
// 1.4 outranking upstream's 1.4 rather than tying with it.
//
// p.Version still carries upstream's pkgrel here, increasePkgRel has not run.
func (p *ProtoPackage) nextBuildNo() (buildNo int, maxVersionBase string, err error) {
	_, upstreamBuildNo, err := pkgver.SplitPkgRel(p.Srcinfo.Pkgrel)
	if err != nil {
		return 0, "", err
	}

	var stable buildCounter
	if p.stableRow != nil {
		stable = buildCounter{base: p.stableRow.MaxVersionBase, no: p.stableRow.BuildNo}
	}
	buildNo, maxVersionBase = levelBuildNo(pkgver.Upstream(p.Version), upstreamBuildNo,
		buildCounter{base: p.DBPackage.MaxVersionBase, no: p.DBPackage.BuildNo}, stable)
	return buildNo, maxVersionBase, nil
}

// buildCounter is a row's build-number bookkeeping: max_version_base and build_no.
type buildCounter struct {
	base string
	no   int
}

// levelBuildNo is nextBuildNo's arithmetic on the row's own counter, raised
// above stable's counter on the same base. A held build is published under the
// stable row's name, so its file must not carry a number stable has used; for a
// stable build stable is the zero value and changes nothing.
func levelBuildNo(versionBase string, upstreamBuildNo int, own, stable buildCounter) (buildNo int, maxVersionBase string) {
	maxVersionBase = own.base
	buildNo = own.no + 1
	if maxVersionBase == "" || alpm.VerCmp(versionBase, maxVersionBase) > 0 {
		maxVersionBase = versionBase
		buildNo = 1
	}
	if stable.base != "" && stable.base == maxVersionBase && buildNo <= stable.no {
		buildNo = stable.no + 1
	}
	if buildNo <= upstreamBuildNo {
		buildNo = upstreamBuildNo + 1
	}

	return buildNo, maxVersionBase
}

var (
	reLdError        = regexp.MustCompile(`(?mi).*collect2: error: ld returned (\d+) exit status.*`)
	reDownloadError  = regexp.MustCompile(`(?m)^error: could not rename .+$`)
	reDownloadError2 = regexp.MustCompile(`(?m)^error: failed retrieving file '.+' from .*: The requested URL returned error: .+$`)
	reSourceError    = regexp.MustCompile(`(?m)^==> ERROR: Failure while downloading .+$`)
	rePortError      = regexp.MustCompile(`(?m)^OSError: \x5bErrno 98\x5d Address already in use$`)
	reSigError       = regexp.MustCompile(`(?m)^error: .*: signature from .* is invalid$`)
	reRustLTOError   = regexp.MustCompile(`(?m)^error: options \x60-C (.+)\x60 and \x60-C lto\x60 are incompatible$`)
)

// killReason classifies a build's cancel cause, reporting the Prometheus label and
// the skip reason to persist, with ok false when the build was not killed by one of
// our own deadlines. Both values are kept out of the error text so that rewording an
// error cannot silently rename a metric label or a stored skip reason.
//
// Every skip reason returned here must also appear in killSkipReasons.
func killReason(cause error) (metric, skipReason string, ok bool) {
	switch {
	case errors.Is(cause, sandbox.ErrBuildStalled):
		return "stalled", SkipReasonStalled, true
	case errors.Is(cause, sandbox.ErrBuildSilent):
		return "silent", SkipReasonSilent, true
	case errors.Is(cause, sandbox.ErrBuildTimeout):
		return "timeout", SkipReasonTimeout, true
	default:
		return "", "", false
	}
}
