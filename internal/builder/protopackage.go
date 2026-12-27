package builder

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Jguer/go-alpm/v2"
	"github.com/Morganamilo/go-srcinfo"
	"github.com/c2h5oh/datasize"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/diskspace"
	"somegit.dev/ALHP/ALHP.GO/internal/glob"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgver"
	"somegit.dev/ALHP/ALHP.GO/internal/releaseset"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// Skip reasons surfaced from the build pipeline. Hoisted so the same string
// is used wherever a package is skipped for that reason.
const (
	SkipReasonAnyArch      = "arch = any"
	SkipReasonAnyArchMoved = "arch = any (moved upstream)"
	// archAny is the arch of packages that are not architecture specific.
	archAny = "any"
	// SkipReasonSonameMismatch prefixes the reason of a build we refused to
	// publish because it links a soname the repos no longer carry.
	SkipReasonSonameMismatch = "soname mismatch: "
	// SkipReasonInvalidVersion marks a version we refuse to build. That says nothing
	// about the published one, so housekeeping keeps it.
	SkipReasonInvalidVersion = "invalid version"
	// noSkipReason clears any skip reason when recording a failed build.
	noSkipReason = ""
	// SkipReasonUnreleased marks a drift build whose PKGBUILD has another version
	// than the upstream repo. Publishing it would ship a package Arch has not
	// released, with dependencies no released package satisfies.
	SkipReasonUnreleased = "ahead of upstream repo"
	// SkipReasonStalled, SkipReasonSilent and SkipReasonTimeout mark builds ALHP
	// killed itself. These values are load-bearing: housekeeping keys on them via
	// killSkipReasons to keep a killed build out of its requeue path, since a
	// truncated kill log can match a fixable-error pattern by accident and would
	// otherwise be rebuilt into the same hang forever.
	SkipReasonStalled = "build stalled"
	SkipReasonSilent  = "build silent"
	SkipReasonTimeout = "build timeout"
	// SkipReasonSourceUnavailable marks a package delayed because gitlab did not
	// hand over its sources.
	SkipReasonSourceUnavailable = "unable to fetch sources"
	// SkipReasonKernelRelease marks a kernel build refused because its release
	// still carries our pkgrel, which prebuilt module packages cannot load on.
	SkipReasonKernelRelease = "kernel release carries build number"
	// SkipReasonArtifacts marks a build refused because builtPackages would not
	// accept what it left behind.
	SkipReasonArtifacts = "unexpected build artifacts"
	// SkipReasonSteppedAside marks a package withdrawn because Arch released it
	// together with packages we do not serve at the new version yet.
	SkipReasonSteppedAside = "stepped aside for a release"
	// SkipReasonPrebuildLimit marks a pre-build killed at prebuild.max_build_time,
	// pinned to its tag so the version is left to the build at release.
	SkipReasonPrebuildLimit = "exceeds pre-build time limit"
)

type ProtoPackage struct {
	Pkgbase   string
	Srcinfo   *srcinfo.Srcinfo
	Arch      string
	PkgFiles  []string
	Repo      dbpackage.Repository
	March     string
	FullRepo  string
	Version   string
	DBPackage *ent.DBPackage
	Pkgbuild  string
	State     *upstream.StateInfo
	// SyncPkg is the alpm package resolved by isAvailable; cached so
	// later checks (drift, arch-any-move) don't re-do FindSatisfier.
	SyncPkg alpm.IPackage
	// sifted are the pkgnames isAvailable looked up because no row had them. A new row
	// is created with them, or isEligible would not find what is already published.
	sifted []string
	// DriftVersion is the version upstream Arch ships when state.git did not
	// record it, empty otherwise. SRCINFO/PKGBUILD then come from the tag of that
	// version instead of state.TagVer/state.TagRev.
	DriftVersion string
	// maxRSS is DBPackage.MaxRss snapshotted when the package was admitted to
	// BuildManager.building, written and read under buildingLock. The scheduler
	// needs the peak of every in-flight build, but build() reassigns DBPackage as
	// it goes, so reading it there would race.
	maxRSS *int64
	// maxDisk is recordedDisk, snapshotted together with maxRSS.
	maxDisk *int64
	// disk measures the running build. Set when the package was admitted.
	disk *diskspace.Meter
	// stagedFile is the waiting dir file PkgFiles was copied from. Set only on
	// what movePackagesLive queues, one file per package.
	stagedFile string
	// level is where the build runs and where its results go; nil is stable.
	level *level
	// stableRow is the stable row of a pre-build's package, read when it was
	// queued; nil for a stable build or a package stable has no row for.
	stableRow *ent.DBPackage
}

var ErrorNotEligible = errors.New("package is not eligible")

// isHaskell reports whether the package builds with GHC. Those are skipped, since
// GHC ignores our flags. Without a .SRCINFO the sync package's make dependencies
// decide.
func (p *ProtoPackage) isHaskell() bool {
	if p.Srcinfo != nil {
		return Contains(p.Srcinfo.MakeDepends, "ghc") || Contains(p.Srcinfo.MakeDepends, "haskell-ghc") ||
			Contains(p.Srcinfo.Depends, "ghc") || Contains(p.Srcinfo.Depends, "haskell-ghc")
	}
	if p.SyncPkg == nil {
		return false
	}
	makeDepends := releaseset.DepNames(p.SyncPkg.MakeDepends())
	return Contains(makeDepends, "ghc") || Contains(makeDepends, "haskell-ghc")
}

func (p *ProtoPackage) isEligible(ctx context.Context) bool {
	skipping := false
	switch {
	case p.Arch == archAny:
		log.Debugf("skipped %s: any-package", p.Pkgbase)
		p.DBPackage.SkipReason = SkipReasonAnyArch
		p.DBPackage.Status = dbpackage.StatusSkipped
		skipping = true
	case glob.MatchGlobList(p.Pkgbase, conf.Blacklist.Packages):
		log.Debugf("skipped %s: package on no-build list", p.Pkgbase)
		p.DBPackage.SkipReason = "blacklisted"
		p.DBPackage.Status = dbpackage.StatusSkipped
		skipping = true
	case p.DBPackage.MaxRss != nil && datasize.ByteSize(*p.DBPackage.MaxRss)*datasize.KB > maxBuildMemory(): //nolint:gosec
		log.Debugf("skipped %s: memory limit exceeded (%s)", p.Pkgbase, datasize.ByteSize(*p.DBPackage.MaxRss)*datasize.KB) //nolint:gosec
		p.DBPackage.SkipReason = "memory limit exceeded"
		p.DBPackage.Status = dbpackage.StatusSkipped
		skipping = true
	case p.isPkgFailed():
		log.Debugf("skipped %s: failed build", p.Pkgbase)
		skipping = true
	case p.isHaskell():
		log.Debugf("skipped %s: haskell", p.Pkgbase)
		p.DBPackage.SkipReason = "haskell"
		p.DBPackage.Status = dbpackage.StatusSkipped
		skipping = true
	}

	if skipping {
		p.DBPackage = p.DBPackage.Update().SetUpdated(time.Now()).SetVersion(p.Version).SetStatus(p.DBPackage.Status).
			SetSkipReason(p.DBPackage.SkipReason).SetTagRev(p.State.TagRev).SaveX(ctx)
		return false
	}
	p.DBPackage = p.DBPackage.Update().SetUpdated(time.Now()).SetVersion(p.Version).SaveX(ctx)

	if Contains(conf.Blacklist.LTO, p.Pkgbase) && p.DBPackage.Lto != dbpackage.LtoDisabled {
		p.DBPackage = p.DBPackage.Update().SetLto(dbpackage.LtoDisabled).SaveX(ctx)
	}

	repoVer, err := p.repoVersion()
	if err != nil {
		p.DBPackage = p.DBPackage.Update().ClearRepoVersion().SaveX(ctx)
	} else if alpm.VerCmp(repoVer, p.Version) > 0 {
		log.Debugf("skipped %s: version in repo higher than in PKGBUILD (%s < %s)", p.Pkgbase, p.Version, repoVer)
		p.DBPackage = p.DBPackage.Update().SetStatus(dbpackage.StatusLatest).ClearSkipReason().SetTagRev(p.State.TagRev).SaveX(ctx)
		return false
	}

	return true
}

// runtimePkgFiles are the built packages whose linkage matters. Debug packages
// carry separate debug objects with no dynamic section, so scanning them only
// buffers hundreds of MB for nothing.
func (p *ProtoPackage) runtimePkgFiles() []string {
	files := make([]string, 0, len(p.PkgFiles))
	for _, file := range p.PkgFiles {
		// an unreadable archive stays in, so the scan reports it instead of
		// this loop hiding it
		if isDebug, err := pkgfile.Package(file).IsDebug(); err == nil && isDebug {
			continue
		}
		files = append(files, file)
	}
	return files
}

// repoVersion is the newest version among the package's files in the repo. The one it
// replaced stays there until paccache runs. The files are found by pkgname, so one that
// moved to another pkgbase is left out, unless it is at the recorded version, which
// saves reading a file of every package.
func (p *ProtoPackage) repoVersion() (string, error) {
	if err := p.findPkgFiles(); err != nil {
		return "", err
	}

	newestFirst := slices.SortedFunc(slices.Values(p.PkgFiles), func(a, b string) int {
		return alpm.VerCmp(pkgfile.Package(b).Version(), pkgfile.Package(a).Version())
	})
	for _, file := range newestFirst {
		pkg := pkgfile.Package(file)
		if p.DBPackage == nil || pkg.Version() != p.DBPackage.RepoVersion {
			// one that can't be read counts, as nothing says it moved
			if base, err := pkg.Pkgbase(); err == nil && base != p.Pkgbase {
				continue
			}
		}
		return pkg.Version(), nil
	}
	return "", errors.New("not found")
}

func (p *ProtoPackage) isPkgFailed() bool {
	if p.DBPackage.Version == "" {
		return false
	}

	if alpm.VerCmp(p.DBPackage.Version, p.Version) < 0 {
		return false
	}
	return p.DBPackage.Status == dbpackage.StatusFailed
}

func (p *ProtoPackage) findPkgFiles() error {
	dir := p.level.filesDir(p.FullRepo)
	pkgs, err := os.ReadDir(dir)
	if err != nil {
		return err
	}

	if p.DBPackage == nil && p.Srcinfo == nil {
		return errors.New("unable to find pkgfiles without dbpkg or srcinfo present")
	}

	var realPkgs []string
	if p.DBPackage != nil {
		realPkgs = append(realPkgs, p.DBPackage.Packages...)
	} else {
		for i := range p.Srcinfo.Packages {
			realPkgs = append(realPkgs, p.Srcinfo.Packages[i].Pkgname)
		}
	}

	var fPkg []string
	for _, file := range pkgs {
		if !file.IsDir() && !strings.HasSuffix(file.Name(), ".sig") {
			matches := pkgfile.FileName.FindStringSubmatch(file.Name())

			if len(matches) > 1 && Contains(realPkgs, matches[1]) {
				fPkg = append(fPkg, filepath.Join(dir, file.Name()))
			}
		}
	}

	p.PkgFiles = fPkg
	return nil
}

func (p *ProtoPackage) toDBPackage(ctx context.Context, create bool) error {
	if p.DBPackage != nil {
		return nil
	}

	client := p.level.client()
	dbPkg, err := client.DBPackage.Query().Where(
		dbpackage.Pkgbase(p.Pkgbase),
		dbpackage.March(p.March),
		dbpackage.RepositoryEQ(p.Repo),
	).Only(ctx)
	if err != nil && ent.IsNotFound(err) && create {
		newRow := client.DBPackage.Create().
			SetPkgbase(p.Pkgbase).
			SetMarch(p.March).
			SetRepository(p.Repo)
		if len(p.sifted) > 0 {
			newRow.SetPackages(p.sifted)
		}
		// a new level row inherits the peaks stable recorded, so the scheduler can
		// budget it
		if p.stableRow != nil {
			newRow.SetNillableMaxRss(p.stableRow.MaxRss).SetNillableMaxDisk(p.stableRow.MaxDisk)
		}
		dbPkg, err = newRow.Save(ctx)
		if err != nil {
			return err
		}
	} else if err != nil && !ent.IsNotFound(err) {
		return err
	}

	p.DBPackage = dbPkg
	return nil
}

func (p *ProtoPackage) exists(ctx context.Context) (bool, error) {
	dbPkg, err := db.DBPackage.Query().Where(dbpackage.And(dbpackage.Pkgbase(p.Pkgbase), dbpackage.March(p.March))).Exist(ctx)
	if err != nil {
		return false, err
	}

	return dbPkg, nil
}

// PkgbaseEquals compares queue entries. The sensitive form tells levels apart,
// since one pkgbase is often in a testing and a staging repo at once.
func (p *ProtoPackage) PkgbaseEquals(p2 *ProtoPackage, marchSensitive bool) bool {
	return (marchSensitive && (p.Pkgbase == p2.Pkgbase && p.FullRepo == p2.FullRepo && p.level.String() == p2.level.String())) ||
		(!marchSensitive && p.Pkgbase == p2.Pkgbase)
}

// metricRepo is the repo label of the build's metrics: FullRepo for stable, so
// those series do not change, <repo>-<level>-<march> otherwise.
func (p *ProtoPackage) metricRepo() string {
	if p.level.stable() {
		return p.FullRepo
	}
	return p.Repo.String() + "-" + p.level.name + "-" + p.March
}

// sourceKey names one upstream version of the package in one repo for the count
// of its retries. From the srcinfo, because p.Version carries a new build number
// on every attempt and would never reach the limit.
func (p *ProtoPackage) sourceKey() string {
	return p.metricRepo() + "/" + p.Pkgbase + "/" + pkgver.Construct(p.Srcinfo.Pkgver, p.Srcinfo.Pkgrel, p.Srcinfo.Epoch)
}

func (p *ProtoPackage) IsBuilt() (bool, error) {
	if p.DBPackage == nil {
		return false, nil
	}

	files, err := packageFiles(p.level.targetDir(p.FullRepo))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return waitingMatches(files, p.DBPackage.Packages), nil
}

type MultipleStateFilesError struct {
	error
}
type UnableToSatisfyError struct {
	error
}

func packages2slice(pkgs any) []string {
	switch v := pkgs.(type) {
	case []srcinfo.Package:
		sPkgs := make([]string, 0, len(v))
		for i := range v {
			sPkgs = append(sPkgs, v[i].Pkgname)
		}

		return sPkgs
	case []srcinfo.ArchString:
		sPkgs := make([]string, 0, len(v))
		for _, p := range v {
			sPkgs = append(sPkgs, p.Value)
		}

		return sPkgs
	default:
		return []string{}
	}
}

func ContainsPkg(pkgs []*ProtoPackage, pkg *ProtoPackage, repoSensitive bool) bool {
	for _, tPkg := range pkgs {
		if tPkg.PkgbaseEquals(pkg, repoSensitive) {
			return true
		}
	}

	return false
}

func Contains(s any, str string) bool {
	switch v := s.(type) {
	case []string:
		if i := slices.Index(v, str); i != -1 {
			return true
		}
	case []srcinfo.ArchString:
		var n []string
		for _, as := range v {
			n = append(n, as.Value)
		}

		if i := slices.Index(n, str); i != -1 {
			return true
		}
	default:
		return false
	}

	return false
}
