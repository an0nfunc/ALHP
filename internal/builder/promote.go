package builder

import (
	"context"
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
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// A held build is a pre-build kept unpublished until Arch releases its tag.
// Why one was deleted, as the prebuild_dropped_total reason label.
const (
	dropReasonSuperseded   = "superseded"
	dropReasonSoname       = "soname"
	dropReasonAlreadyBuilt = "already_built"
	dropReasonUnusable     = "unusable"
	dropReasonDependency   = "dependency"
)

var dropReasons = []string{
	dropReasonSuperseded, dropReasonSoname, dropReasonAlreadyBuilt, dropReasonUnusable, dropReasonDependency,
}

type heldOutcome int

const (
	heldPromote heldOutcome = iota
	// heldWait leaves the held build for the next cycle, as a fresh build waits
	// while the stable repos cannot be judged yet
	heldWait
	heldDrop
)

// heldJudgement is what decides a held build's fate at its release.
type heldJudgement struct {
	// every file and signature there and readable
	filesOK bool
	// the build number is above everything the stable row used on its base
	numberClear bool
	// the stable sync DBs could not answer
	syncErr error
	// <dep>==<version> of a dependency whose stable state is ahead of the mirror
	depBehind string
	// sonames the stable repos no longer provide although the mirror is in step
	stale []soname.Mismatch
	// <dep> <version> of a dependency the build was made with that stable does not
	// have yet
	newer string
	// the files could not be checked, which says nothing about them
	checkErr error
}

// outcome returns what to do, with the drop reason or the stable row's wait
// reason. A mirror that is behind is waited for, never taken for a mismatch.
func (j *heldJudgement) outcome() (what heldOutcome, reason string) {
	switch {
	case j.checkErr != nil:
		return heldWait, "waiting for a check of its files"
	case !j.filesOK, !j.numberClear:
		return heldDrop, dropReasonUnusable
	case j.syncErr != nil:
		return heldWait, "waiting for mirror"
	case j.depBehind != "":
		return heldWait, "waiting for " + j.depBehind
	case len(j.stale) > 0:
		return heldDrop, dropReasonSoname
	case j.newer != "":
		return heldDrop, dropReasonDependency
	default:
		return heldPromote, ""
	}
}

// heldRow is a level's row of a package.
type heldRow struct {
	level *level
	row   *ent.DBPackage
}

// pickHeld returns the first row that holds a build of exactly tag.
func pickHeld(rows []heldRow, tag string) (heldRow, bool) {
	for _, r := range rows {
		if r.row.Status == dbpackage.StatusBuilt && r.row.TagRev != nil && *r.row.TagRev == tag {
			return r, true
		}
	}
	return heldRow{}, false
}

// heldFiles splits the package files of a held directory by the pkgbase their
// .PKGINFO records, as ownFiles does. Signatures are left out.
func heldFiles(dirFiles []string, pkgbase string) (own, unreadable []string) {
	pkgs := slices.DeleteFunc(slices.Clone(dirFiles), func(file string) bool {
		return strings.HasSuffix(file, ".sig")
	})
	return ownFiles(pkgs, pkgbase)
}

// heldComplete reports whether own has a file for every pkgname in names and a
// signature in sigs for every file, the debug package included.
func heldComplete(own, sigs, names []string) bool {
	if len(names) == 0 || len(missingNames(own, names)) > 0 {
		return false
	}
	for _, file := range own {
		if !slices.Contains(sigs, file+".sig") {
			return false
		}
	}
	return true
}

// heldDepends lists the depend and makedepend entries the runtime packages in
// files declare, by name. makepkg records a library with its soname version
// (libfoo.so=2-64), which the stable repos would not resolve while they still
// carry version 1, and the library would then drop out of the soname check
// instead of failing it.
func heldDepends(files []string) ([]string, error) {
	var deps []string
	for _, file := range files {
		pkg := pkgfile.Package(file)
		isDebug, err := pkg.IsDebug()
		if err != nil {
			return nil, err
		}
		if isDebug {
			continue
		}
		values, err := pkg.PkginfoValues("depend", "makedepend")
		if err != nil {
			return nil, err
		}
		for _, dep := range append(values["depend"], values["makedepend"]...) {
			if i := strings.IndexAny(dep, "<>="); i >= 0 {
				dep = dep[:i]
			}
			deps = append(deps, dep)
		}
	}
	slices.Sort(deps)
	return slices.Compact(deps), nil
}

// takeover is what the stable row receives from a held build.
type takeover struct {
	packages         []string
	counter          buildCounter
	version          string
	tagRev           string
	sonames          []string
	sonamesFiles     bool
	lto              dbpackage.Lto
	lastVersionBuild string
	buildTimeStart   time.Time
	maxRSS           *int64
	maxDisk          *int64
	ioIn             *int64
	ioOut            *int64
	uTime            *int64
	sTime            *int64
	buildDuration    *int64
}

// newTakeover is what a successful build() would have written. version is the
// state's, as isEligible writes it; sonames and sonamesFiles the baseline
// build() would store.
func newTakeover(held *ent.DBPackage, state *upstream.StateInfo, sonames []string, sonamesFiles bool) takeover {
	return takeover{
		packages:         held.Packages,
		counter:          buildCounter{base: held.MaxVersionBase, no: held.BuildNo},
		version:          state.PkgVer,
		tagRev:           state.TagRev,
		sonames:          sonames,
		sonamesFiles:     sonamesFiles,
		lto:              held.Lto,
		lastVersionBuild: held.LastVersionBuild,
		buildTimeStart:   held.BuildTimeStart,
		maxRSS:           held.MaxRss,
		maxDisk:          held.MaxDisk,
		ioIn:             held.IoIn,
		ioOut:            held.IoOut,
		uTime:            held.UTime,
		sTime:            held.STime,
		buildDuration:    held.BuildDuration,
	}
}

// takeoverCounter refuses a held build whose file name the stable row may
// already have published: a number not above stable's on the same base, or any
// number on a base older than stable's.
func takeoverCounter(stable, held buildCounter) (buildCounter, bool) {
	if stable.base == held.base && stable.no >= held.no {
		return buildCounter{}, false
	}
	if stable.base != "" && alpm.VerCmp(stable.base, held.base) > 0 {
		return buildCounter{}, false
	}
	return held, true
}

// heldDirFiles lists the files of a level's held directory for fullRepo, and the
// signatures among them.
func heldDirFiles(l *level, fullRepo string) (files, sigs []string, err error) {
	dir := l.targetDir(fullRepo)
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		files = append(files, path)
		if strings.HasSuffix(path, ".sig") {
			sigs = append(sigs, path)
		}
	}
	return files, sigs, nil
}

// dropHeld deletes a held build and resets its row so the level can build the
// package again.
func (b *BuildManager) dropHeld(ctx context.Context, held heldRow, own []string, reason string) {
	for _, file := range own {
		discardPackage(file)
	}
	if err := held.row.Update().SetStatus(dbpackage.StatusQueued).ClearTagRev().Exec(ctx); err != nil {
		log.Errorf("[PB] %s->%s error resetting %s row: %v", held.row.Repository, held.row.Pkgbase, held.level, err)
	}
	b.metrics.prebuildDropped.WithLabelValues(held.level.name, reason).Inc()
}

// judgeHeld judges a held build against the stable repos as build() judges a
// fresh one. It stops at the first finding that decides the outcome, so a
// build waiting for the mirror is not decompressed every cycle.
func judgeHeld(pkg *ProtoPackage, held heldRow, own, sigs []string) (j heldJudgement, sonames []string, sonamesFiles bool) {
	runtime := slices.DeleteFunc(slices.Clone(own), func(file string) bool {
		isDebug, err := pkgfile.Package(file).IsDebug()
		return err == nil && isDebug
	})
	deps, err := heldDepends(runtime)
	if ioFault(err) {
		log.Errorf("[PB] %s->%s cannot read the %s build: %v", pkg.FullRepo, pkg.Pkgbase, held.level, err)
		j.checkErr = err
		return j, nil, false
	}
	j.filesOK = err == nil && heldComplete(own, sigs, held.row.Packages)
	_, j.numberClear = takeoverCounter(buildCounter{base: pkg.DBPackage.MaxVersionBase, no: pkg.DBPackage.BuildNo},
		buildCounter{base: held.row.MaxVersionBase, no: held.row.BuildNo})
	if !j.filesOK || !j.numberClear {
		return j, nil, false
	}

	// a package declaring no dependency has nothing to wait for
	if len(deps) > 0 {
		latest, local, version, err := mirrorLatest(alpmHandle, deps, pkg.March, nil)
		switch {
		case err != nil:
			j.syncErr = err
			return j, nil, false
		case !latest && local != nil:
			j.depBehind = local.Name() + "==" + version
			return j, nil, false
		case !latest:
			j.syncErr = fmt.Errorf("%s: mirror behind", pkg.Pkgbase)
			return j, nil, false
		}
	}

	scan, err := soname.ScanPackages(runtime)
	if ioFault(err) {
		log.Errorf("[PB] %s->%s cannot read the %s build: %v", pkg.FullRepo, pkg.Pkgbase, held.level, err)
		j.checkErr = err
		return j, nil, false
	}
	if err != nil {
		j.filesOK = false
		return j, nil, false
	}
	buildManager.alpmMutex.Lock()
	index := buildManager.sonameIndex
	j.stale, err = soname.StaleAgainstDeps(scan, deps, alpmHandle, index)
	buildManager.alpmMutex.Unlock()
	if err != nil {
		j.syncErr = err
		return j, nil, false
	}
	if len(j.stale) > 0 {
		return j, nil, false
	}

	installed, err := pkgfile.Package(own[0]).Installed()
	if ioFault(err) {
		log.Errorf("[PB] %s->%s cannot check the %s build: %v", pkg.FullRepo, pkg.Pkgbase, held.level, err)
		j.checkErr = err
		return j, nil, false
	}
	if err != nil {
		log.Errorf("[PB] %s->%s refusing the %s build: %v", pkg.FullRepo, pkg.Pkgbase, held.level, err)
		j.filesOK = false
		return j, nil, false
	}
	buildManager.alpmMutex.Lock()
	name, err := newerThanStable(installed, deps, index.Providers(scan), alpmHandle)
	buildManager.alpmMutex.Unlock()
	if err != nil {
		j.syncErr = err
		return j, nil, false
	}
	if name != "" {
		// a library that is not declared has not been compared with the state yet, and
		// Arch may have released it together with the package
		if latest, local, version, err := mirrorLatest(alpmHandle, []string{name}, pkg.March, nil); err == nil && !latest && local != nil {
			j.depBehind = local.Name() + "==" + version
			return j, nil, false
		}
		j.newer = name + " " + installed[name]
		return j, nil, false
	}

	// last, since it reads every file in full
	refusal, err := checkHeld(own, held.row.Pkgbase, held.row.LastVersionBuild, pkg.March)
	if err != nil {
		log.Errorf("[PB] %s->%s cannot check the %s build: %v", pkg.FullRepo, pkg.Pkgbase, held.level, err)
		j.checkErr = err
		return j, nil, false
	}
	if refusal != "" {
		log.Errorf("[PB] %s->%s refusing the %s build: %s", pkg.FullRepo, pkg.Pkgbase, held.level, refusal)
		j.filesOK = false
		return j, nil, false
	}
	sonames, sonamesFiles = index.Baseline(scan)
	return j, sonames, sonamesFiles
}

// newerThanStable returns a dependency of a held build that was installed in its
// chroot at a newer version than h's sync DBs have, or that they do not have at all,
// "" for none. deps are the declared ones, libs the packages it is linked against. The
// chroots install from Arch's repos only, so the versions compare as they are.
// Callers hold alpmMutex.
func newerThanStable(installed map[string]string, deps, libs []string, h *alpm.Handle) (string, error) {
	dbs, err := h.SyncDBs()
	if err != nil {
		return "", err
	}
	names := slices.Concat(deps, libs)
	for _, dep := range deps {
		if pkg, err := dbs.FindSatisfier(dep); err == nil {
			names = append(names, pkg.Name())
		}
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		version, ok := installed[name]
		if !ok {
			continue
		}
		stable := ""
		for _, syncDB := range dbs.Slice() {
			if pkg := syncDB.Pkg(name); pkg != nil {
				stable = pkg.Version()
				break
			}
		}
		if stable == "" || alpm.VerCmp(version, stable) > 0 {
			return name, nil
		}
	}
	return "", nil
}

// checkHeld is checkSigned for every file of a held build, which also have to
// be of the version the row recorded for it.
func checkHeld(files []string, pkgbase, version, march string) (refusal string, err error) {
	for _, file := range files {
		pkg := pkgfile.Package(file)
		if pkg.Version() != version {
			return fmt.Sprintf("%s is not version %s", filepath.Base(file), version), nil
		}
		refusal, err := checkSigned(pkg, pkgbase, march)
		if err != nil {
			return "", err
		}
		if refusal != "" {
			return filepath.Base(file) + ": " + refusal, nil
		}
	}
	return "", nil
}

// takeHeld publishes a build a level holds for pkg's tag instead of building
// it, or makes pkg wait while the stable repos cannot judge it. It reports
// whether pkg is taken care of; false leaves it to be queued for a build.
func (b *BuildManager) takeHeld(ctx context.Context, pkg *ProtoPackage) bool {
	var rows []heldRow
	for _, l := range levels {
		found, err := l.entClient.DBPackage.Query().Where(dbpackage.Pkgbase(pkg.Pkgbase), dbpackage.March(pkg.March),
			dbpackage.RepositoryEQ(pkg.Repo)).All(ctx)
		if err != nil {
			log.Warningf("[PB] %s->%s error reading %s rows: %v", pkg.FullRepo, pkg.Pkgbase, l, err)
			return false
		}
		for _, row := range found {
			rows = append(rows, heldRow{level: l, row: row})
		}
	}
	held, ok := pickHeld(rows, pkg.State.TagRev)
	if !ok {
		return false
	}

	files, sigs, err := heldDirFiles(held.level, pkg.FullRepo)
	if err != nil {
		log.Warningf("[PB] %s->%s cannot read the %s build: %v", pkg.FullRepo, pkg.Pkgbase, held.level, err)
		return false
	}
	own, _ := heldFiles(files, pkg.Pkgbase)
	j, sonames, sonamesFiles := judgeHeld(pkg, held, own, sigs)

	outcome, reason := j.outcome()
	switch outcome {
	case heldWait:
		log.Infof("[PB] %s->%s %s build %s", pkg.FullRepo, pkg.Pkgbase, held.level, reason)
		if err := pkg.DBPackage.Update().SetStatus(dbpackage.StatusDelayed).SetSkipReason(reason).Exec(ctx); err != nil {
			log.Errorf("[PB] %s->%s error delaying: %v", pkg.FullRepo, pkg.Pkgbase, err)
		}
		return true
	case heldDrop:
		detail := reason
		if len(j.stale) > 0 {
			detail += ": " + soname.MismatchStrings(j.stale)
		}
		if reason == dropReasonDependency {
			detail += ": built with " + j.newer
		}
		log.Infof("[PB] %s->%s dropping %s build (%s)", pkg.FullRepo, pkg.Pkgbase, held.level, detail)
		b.dropHeld(ctx, held, own, reason)
		return false
	case heldPromote:
	}

	t := newTakeover(held.row, pkg.State, sonames, sonamesFiles)
	return b.promote(ctx, pkg, held, own, &t)
}

// promote records a held build on pkg's row and then stages it. The row comes first
// because the publish refuses a staged build its row does not vouch for. If the
// process dies in between, the row is built with nothing staged, which housekeeping
// queues again. It reports whether pkg is taken care of; false leaves it to be built.
func (b *BuildManager) promote(ctx context.Context, pkg *ProtoPackage, held heldRow, own []string, t *takeover) bool {
	err := pkg.DBPackage.Update().
		SetPackages(t.packages).
		SetBuildNo(t.counter.no).
		SetMaxVersionBase(t.counter.base).
		SetStatus(dbpackage.StatusBuilt).
		ClearSkipReason().
		SetVersion(t.version).
		SetTagRev(t.tagRev).
		SetSonames(t.sonames).
		SetSonamesFiles(t.sonamesFiles).
		SetLto(t.lto).
		SetLastVersionBuild(t.lastVersionBuild).
		SetBuildTimeStart(t.buildTimeStart).
		SetNillableMaxRss(t.maxRSS).
		SetNillableMaxDisk(t.maxDisk).
		SetNillableIoIn(t.ioIn).
		SetNillableIoOut(t.ioOut).
		SetNillableUTime(t.uTime).
		SetNillableSTime(t.sTime).
		SetNillableBuildDuration(t.buildDuration).
		ClearLastVerified().
		Exec(ctx)
	if err != nil {
		log.Errorf("[PB] %s->%s error taking over the %s build: %v", pkg.FullRepo, pkg.Pkgbase, held.level, err)
		return !pkg.undoTakeover(ctx)
	}
	if err := moveHeld(own, pkg.level.targetDir(pkg.FullRepo)); err != nil {
		log.Errorf("[PB] %s->%s error staging the %s build, dropping it: %v", pkg.FullRepo, pkg.Pkgbase, held.level, err)
		b.dropHeld(ctx, held, own, dropReasonUnusable)
		return !pkg.undoTakeover(ctx)
	}
	// the tag stays on the level row, so the level does not build it again
	if err := held.row.Update().SetStatus(dbpackage.StatusQueued).ClearSkipReason().Exec(ctx); err != nil {
		log.Errorf("[PB] %s->%s error resetting %s row: %v", pkg.FullRepo, pkg.Pkgbase, held.level, err)
	}

	log.Infof("[PB] %s->%s->%s promoted from %s", pkg.FullRepo, pkg.Pkgbase, t.lastVersionBuild, held.level)
	b.metrics.prebuildPromoted.WithLabelValues(pkg.FullRepo).Inc()
	return true
}

// undoTakeover makes the row ready for a build after a promotion that failed, and
// reports whether it is. pkg.DBPackage still holds the values from before. The tag
// goes, since with it a build that is delayed would never be tried again, and so do
// the sonames, which are not those of the published files. The build number stays
// used. A row that cannot be written is left to housekeeping.
func (p *ProtoPackage) undoTakeover(ctx context.Context) bool {
	undo := p.DBPackage.Update().
		SetStatus(dbpackage.StatusQueued).
		SetLastVersionBuild(p.DBPackage.LastVersionBuild).
		SetLto(p.DBPackage.Lto).
		ClearTagRev().
		ClearSonames().
		SetSonamesFiles(false)
	// build() tells a second soname mismatch by it
	if p.DBPackage.SkipReason != "" {
		undo.SetSkipReason(p.DBPackage.SkipReason)
	}
	err := undo.Exec(context.WithoutCancel(ctx))
	if err != nil {
		log.Errorf("[PB] %s->%s error undoing the takeover, not building it in this cycle: %v", p.FullRepo, p.Pkgbase, err)
	}
	return err == nil
}

// moveHeld renames files and their signatures into dir. A rename that fails
// takes back the ones already done, so the build is either staged in full or
// not at all.
func moveHeld(files []string, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var done []string
	for _, file := range files {
		for _, src := range []string{file, file + ".sig"} {
			dest := filepath.Join(dir, filepath.Base(src))
			if err := os.Rename(src, dest); err != nil {
				for _, back := range slices.Backward(done) {
					moved := filepath.Join(dir, filepath.Base(back))
					if bErr := os.Rename(moved, back); bErr != nil {
						log.Errorf("[PB] unable to move %s back, deleting it: %v", back, bErr)
						// next to it the publish would refuse the build made instead
						_ = os.Remove(moved)
					}
				}
				return err
			}
			done = append(done, src)
		}
	}
	return nil
}

// skipReasonLeft marks a held build whose tag is in no repo; the row's updated
// time is when that was first seen.
const skipReasonLeft = "left its repo"

type heldFate int

const (
	fateKeep heldFate = iota
	// fateMark records that the tag is in no repo, which starts prebuild.keep
	fateMark
	fateDrop
)

// heldState is what decides whether a held build is still wanted.
type heldState struct {
	tag string
	// the pkgbase's current state tag in each configured level
	levelTags []string
	// the pkgbase's state tag in stable, and the tag its stable row carries
	stableStateTag, stableRowTag string
	// zero while the row carries no mark
	missingSince time.Time
}

// fate keeps a held build while its tag is in a level or in stable. A tag in no
// repo is kept for keep after it was first seen missing, which covers the
// commits between Arch taking a package out of one repo and putting it into the
// next. Once stable built the tag itself, the held build is dropped at once.
func (h *heldState) fate(now time.Time, keep time.Duration) (what heldFate, reason string) {
	switch {
	case h.stableRowTag == h.tag:
		return fateDrop, dropReasonAlreadyBuilt
	case h.present():
		return fateKeep, ""
	case h.missingSince.IsZero():
		return fateMark, ""
	case now.Sub(h.missingSince) > keep:
		return fateDrop, dropReasonSuperseded
	default:
		return fateKeep, ""
	}
}

// present reports whether the tag is in a level or in stable's state.
func (h *heldState) present() bool {
	return slices.Contains(h.levelTags, h.tag) || h.stableStateTag == h.tag
}

// orphanHeld returns the files of a held directory that no built row owns,
// signatures included. A file whose package information cannot be read is
// owned by nobody: nothing can publish it.
func orphanHeld(files []string, owned map[string]struct{}) []string {
	var orphans []string
	for _, file := range files {
		if _, ok := owned[file]; !ok {
			orphans = append(orphans, file)
		}
	}
	return orphans
}
