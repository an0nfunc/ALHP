package builder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Jguer/go-alpm/v2"
	paconf "github.com/Morganamilo/go-pacmanconf"
	"github.com/Morganamilo/go-srcinfo"
	"github.com/c2h5oh/datasize"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v2"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/makepkgconf"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/sandbox"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

const (
	pacmanConf     = "/usr/share/devtools/pacman.conf.d/multilib.conf"
	logDir         = "logs"
	pristineChroot = "root"
	buildDir       = "build"
	sourceCacheDir = "srccache"
	lastUpdate     = "lastupdate"
	repoLock       = "repo.lck"
	stateDir       = "state"
	chrootDir      = "chroot"
	waitingDir     = "to_be_moved"
	rmChrootBin    = "/usr/local/bin/rm_chroot.py"
)

var (
	rePkgRel         = regexp.MustCompile(`(?m)^pkgrel\s*=\s*(.+)$`)
	reLdError        = regexp.MustCompile(`(?mi).*collect2: error: ld returned (\d+) exit status.*`)
	reDownloadError  = regexp.MustCompile(`(?m)^error: could not rename .+$`)
	reDownloadError2 = regexp.MustCompile(`(?m)^error: failed retrieving file '.+' from .*: The requested URL returned error: .+$`)
	reSourceError    = regexp.MustCompile(`(?m)^==> ERROR: Failure while downloading .+$`)
	rePortError      = regexp.MustCompile(`(?m)^OSError: \x5bErrno 98\x5d Address already in use$`)
	reSigError       = regexp.MustCompile(`(?m)^error: .*: signature from .* is invalid$`)
	reRustLTOError   = regexp.MustCompile(`(?m)^error: options \x60-C (.+)\x60 and \x60-C lto\x60 are incompatible$`)
)

type MultipleStateFilesError struct {
	error
}
type UnableToSatisfyError struct {
	error
}

// lockRepoShared keeps the mirror push from snapshotting the repo mid-mutation.
//
// repo-add lands the db and its detached signature as two separate renames and
// unlinks the .db/.db.sig symlinks in between, so an rsync reading across that
// window copies a db and a signature from different generations. The pair then
// fails verification for everyone pulling it, and because nothing vanished rsync
// exits 0, leaving nothing downstream able to detect it.
//
// Held shared on purpose: mutations for different repos touch different db files
// and never conflict with each other, they only need excluding while the mirror
// holds this file exclusively for the few milliseconds it reflink-copies the db
// set aside. A lock that cannot be taken is logged and ignored rather than
// stalling builds, which leaves the pre-existing race as the worst case.
//
// The Flock call is not ctx-interruptible and runs after repoWG.Add, so an
// exclusive holder that never releases would stall shutdown until the unit's
// TimeoutStopSec. That is bounded in practice because the mirror only holds it
// across a local reflink copy, never across its network transfer.
func lockRepoShared() *os.File {
	path := filepath.Join(conf.Basedir.Work, repoLock)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o644)
	if err != nil {
		log.Warningf("unable to open repo lock %s: %v", path, err)
		return nil
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		log.Warningf("unable to lock repo lock %s: %v", path, err)
		_ = f.Close()
		return nil
	}
	return f
}

// unlockRepo releases a lock taken by lockRepoShared. Closing the descriptor drops
// the flock, so a nil file (lock never acquired) is a no-op.
func unlockRepo(f *os.File) {
	if f == nil {
		return
	}
	_ = f.Close()
}

func updateLastUpdated() error {
	err := os.WriteFile(filepath.Join(conf.Basedir.Repo, lastUpdate), []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o644) //nolint:gosec
	if err != nil {
		return err
	}
	return nil
}

// cleanBuildDir removes a build tree and a makechrootpkg working copy, the latter
// together with its lock. Both paths are root-owned, hence the helper.
//
// Either may be empty, which skips that half, so a caller holding only one of the
// two passes "" for the other.
func cleanBuildDir(dir, chroot string) error {
	if dir != "" {
		if stat, err := os.Stat(dir); err == nil && stat.IsDir() {
			rmCmd := exec.Command(sandbox.SudoBin, rmChrootBin, dir)
			// the helper's own output, not just "exit status 1": callers that only
			// log this (the sweep) would otherwise report nothing actionable, and the
			// failures worth seeing here are a busy mount or a bad sudoers rule
			if out, err := rmCmd.CombinedOutput(); err != nil {
				return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
			}
		}
	}

	if chroot != "" {
		if stat, err := os.Stat(chroot); err == nil && stat.IsDir() {
			rmCmd := exec.Command(sandbox.SudoBin, rmChrootBin, chroot)
			if out, err := rmCmd.CombinedOutput(); err != nil {
				return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
			}
			_ = os.Remove(chroot + ".lock")
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("chroot dir was not an directory or failed to stat: %w", err)
		}
	}

	return nil
}

// sweepTargets splits a chroot directory listing into the working copies to hand
// to cleanBuildDir and every matching lock to unlink. The lock half exists for
// the ones whose working copy is already gone, which nothing else would ever
// remove, since cleanBuildDir only drops a lock alongside the directory it
// belongs to; taking the rest with them is harmless because their copy is about
// to go anyway.
//
// Split out from sweepBuildDirs so the decision can be tested without root, sudo
// or a workspace: everything it selects is deleted, and the pristine chroot lives
// in the same directory.
func sweepTargets(entries []os.DirEntry) (copies, locks []string) {
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), sandbox.ChrootPrefix) {
			continue
		}
		if entry.IsDir() {
			copies = append(copies, entry.Name())
		} else {
			locks = append(locks, entry.Name())
		}
	}

	return copies, locks
}

// sweepBuildDirs reclaims makechrootpkg working copies and build trees left by
// builds that never ran their own cleanup: a SIGKILL at the end of a stop job, a
// crash, or a power loss. waitForBuilds covers the graceful path, nothing covers
// those, so the invariant is restored here instead.
//
// Startup only, and it has to stay that way. A build_* copy belongs to a live
// build for as long as that build runs, so sweeping mid-cycle would delete a
// chroot out from under makechrootpkg. At startup none can be live, which rests
// on the same one-instance-per-workspace assumption the shared repo db already
// makes.
func sweepBuildDirs() {
	swept := 0

	for _, l := range append([]*level{nil}, levels...) {
		chroots := filepath.Join(conf.Basedir.Work, l.chrootBase())
		// the two halves are independent, so a failed listing warns and the sweep goes
		// on with whatever ReadDir still returned, rather than giving up on the rest. a
		// missing directory is a workspace nothing has built in yet, not a fault.
		entries, err := os.ReadDir(chroots)
		if err != nil && !os.IsNotExist(err) {
			log.Warningf("[SWEEP] cannot read %s: %v", chroots, err)
		}
		copies, locks := sweepTargets(entries)
		for _, name := range locks {
			_ = os.Remove(filepath.Join(chroots, name))
		}
		for _, name := range copies {
			path := filepath.Join(chroots, name)
			if err := cleanBuildDir("", path); err != nil {
				log.Warningf("[SWEEP] cannot remove chroot %s: %v", path, err)
				continue
			}
			swept++
		}
	}

	builds := filepath.Join(conf.Basedir.Work, buildDir)
	marches, err := os.ReadDir(builds)
	if err != nil && !os.IsNotExist(err) {
		log.Warningf("[SWEEP] cannot read %s: %v", builds, err)
	}
	for _, march := range marches {
		if !march.IsDir() {
			continue
		}
		marchDir := filepath.Join(builds, march.Name())
		trees, err := os.ReadDir(marchDir)
		if err != nil {
			log.Warningf("[SWEEP] cannot read %s: %v", marchDir, err)
			continue
		}
		for _, tree := range trees {
			if !tree.IsDir() {
				continue
			}
			path := filepath.Join(marchDir, tree.Name())
			if err := cleanBuildDir(path, ""); err != nil {
				log.Warningf("[SWEEP] cannot remove builddir %s: %v", path, err)
				continue
			}
			swept++
		}
	}

	if swept > 0 {
		log.Infof("[SWEEP] reclaimed %d orphaned build directories", swept)
	}
}

// pkgList2MaxMem sums the recorded peak memory of the given builds. Callers must hold
// buildingLock: it reads the maxRSS snapshot taken at admission, not DBPackage,
// which the build goroutines reassign as they run.
func pkgList2MaxMem(pkgList []*ProtoPackage) datasize.ByteSize {
	var sum uint64
	for _, pkg := range pkgList {
		if pkg.maxRSS != nil {
			sum += uint64(*pkg.maxRSS) //nolint:gosec
		}
	}

	// the build monitor records peaks in kB
	return datasize.ByteSize(sum) * datasize.KB
}

// maxBuildMemory is the recorded peak above which a package is skipped.
func maxBuildMemory() datasize.ByteSize {
	return max(conf.Build.MemoryLimit, conf.Build.SoloMemoryLimit)
}

// canAdmit reports whether any other build may start next to this many running
// ones, whose recorded peaks add up to load. Unknown builds have no recorded peak
// to sum, so their number is bounded, and memory holds them back only while a
// build over the limit runs alone.
func canAdmit(load datasize.ByteSize, building int, unknownBuilds bool) bool {
	if unknownBuilds {
		return building < MaxUnknownBuilder && load <= conf.Build.MemoryLimit
	}
	return load < conf.Build.MemoryLimit
}

// fitsMemory reports whether a build with this peak may start next to the running
// ones. With nothing running every peak fits, which is how one over the limit
// builds.
func fitsMemory(load datasize.ByteSize, building int, peak datasize.ByteSize) bool {
	return building == 0 || load+peak <= conf.Build.MemoryLimit
}

// disposition is what to do with an artifact sitting in the waiting dir whose db
// row could not be resolved.
type disposition int

const (
	// dispKeep leaves the artifact in place for the next cycle to retry. The default
	// for anything unclassified: the waiting dir is re-read every cycle, so keeping
	// costs a retry while deleting costs a build that already succeeded.
	dispKeep disposition = iota
	// dispResolve re-resolves an ambiguous pkgname via the archive's own pkgbase.
	dispResolve
	// dispDelete drops the artifact. Only for a package nothing claims.
	dispDelete
	// dispPublish means the row resolved and the artifact can go to the repo.
	// Only reachable with a nil error, which the sole caller filters out today;
	// it exists so that lifting the switch out of that guard cannot silently turn
	// every published package into a kept one.
	dispPublish
)

// moveDisposition classifies a failure to resolve an artifact to its db row.
// Deliberately separate from stateDisposition even though both end in a
// keep-or-delete: they sort different error families, so a shared classifier would
// have to test a filesystem predicate against ent errors and the reverse.
func moveDisposition(err error) disposition {
	switch {
	case err == nil:
		return dispPublish
	case ent.IsNotSingular(err):
		return dispResolve
	case ent.IsNotFound(err):
		return dispDelete
	default:
		return dispKeep
	}
}

// stateDisposition classifies a failure to read a package's state file. Only a
// state file that is genuinely gone means the package was dropped upstream; EIO,
// EACCES and the rest are transient and must not cost us the build.
//
// Keep the os.IsNotExist spelling. errors.Is(err, fs.ErrNotExist) unwraps the whole
// chain, so once this predicate is reachable for a db error it would read a pgx dial
// failure over a unix socket as "dropped upstream" and delete every waiting artifact.
func stateDisposition(err error) disposition {
	if os.IsNotExist(err) {
		return dispDelete
	}
	return dispKeep
}

// Why an artifact could not be published, as the waitingUnmovable metric's reason
// label. A pkgname no row can be attributed to and an unreadable state file need
// different responses, so the gauge has to tell them apart.
const (
	keptReasonUnresolved = "unresolved"
	keptReasonState      = "state"
)

// discardPackage removes an artifact and its detached signature.
func discardPackage(file string) {
	_ = os.Remove(file)
	_ = os.Remove(file + ".sig")
}

// storeDebugPackage copies a debug artifact into the debug store, which is keyed by
// march alone and holds packages that never get a db row of their own.
func storeDebugPackage(pkg pkgfile.Package, march string) error {
	if err := os.MkdirAll(filepath.Join(conf.Basedir.Debug, march), 0o755); err != nil {
		return fmt.Errorf("unable to create folder for debug-packages: %w", err)
	}

	forPackage := strings.TrimSuffix(pkg.Name(), pkgfile.DebugSuffix)
	log.Debugf("[MOVE] found debug package for package %s: %s", forPackage, pkg.Name())

	dest := filepath.Join(conf.Basedir.Debug, march, filepath.Base(string(pkg)))
	if _, err := os.Stat(dest); err == nil {
		log.Warningf("[MOVE] overwrite existing debug infos for %s: %s", forPackage, dest)
	}
	return Copy(string(pkg), dest)
}

// addable reports why repo-add would reject pkg on its own, nil when it would
// not: no readable .PKGINFO, or one without pkgname or pkgver.
func addable(pkg pkgfile.Package) error {
	keys := []string{"pkgname", "pkgver"}
	values, err := pkg.PkginfoValues(keys...)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if len(values[key]) == 0 {
			return fmt.Errorf("%s: no %s in %s", string(pkg), key, pkgfile.PkginfoName)
		}
	}
	return nil
}

// ioFault reports whether err comes from the filesystem and not from what the
// file holds, in which case it says nothing about the package.
func ioFault(err error) bool {
	var pathErr *fs.PathError
	return errors.As(err, &pathErr)
}

// nothingApplied is the applied channel of a call that queued nothing.
func nothingApplied() <-chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}

// movePackagesLive copies fullRepo's staged builds into the repo and queues their
// repo-add. applied is closed once the repo worker wrote them, at once when
// nothing was queued.
func movePackagesLive(ctx context.Context, fullRepo string) (applied <-chan struct{}, err error) {
	if _, err := os.Stat(filepath.Join(conf.Basedir.Work, waitingDir, fullRepo)); os.IsNotExist(err) {
		return nothingApplied(), nil
	} else if err != nil {
		return nil, err
	}

	march := strings.Join(strings.Split(fullRepo, "-")[1:], "-")
	repo := dbpackage.Repository(strings.Split(fullRepo, "-")[0])

	pkgFiles, err := filepath.Glob(filepath.Join(conf.Basedir.Work, waitingDir, fullRepo, "*.pkg.tar.zst"))
	if err != nil {
		return nil, err
	}

	toAdd := make([]*ProtoPackage, 0)
	debugPkgs := 0
	// kept artifacts by why we could not publish them, so the gauge distinguishes a
	// pkgname collision from a filesystem problem instead of pointing at the wrong one
	kept := map[string]int{keptReasonUnresolved: 0, keptReasonState: 0}

	// deferred so the copy errors below cannot skip it: a partial count on an
	// aborted cycle beats a stale full one, and the point of the gauge is that it
	// keeps moving. Every reason is written every cycle, zero included, so a
	// cleared condition reads as cleared rather than staying at its last value
	defer func() {
		for reason, n := range kept {
			buildManager.metrics.waitingUnmovable.WithLabelValues(fullRepo, reason).Set(float64(n))
		}
	}()

	for _, file := range pkgFiles {
		pkg := pkgfile.Package(file)

		// before resolving, not on failing to: debug packages never have a row of
		// their own, and one named like another pkgbase's package (ruby's
		// ruby-debug next to the ruby-debug gem) resolves cleanly to that row and
		// would be published as it
		isDebug, err := pkg.IsDebug()
		if err != nil {
			log.Warningf("[MOVE] cannot read %s, leaving in %s: %v", pkg.Name(), waitingDir, err)
			kept[keptReasonUnresolved]++
			continue
		}
		if isDebug {
			if err := storeDebugPackage(pkg, march); err != nil {
				return nil, err
			}
			debugPkgs++
			discardPackage(file)
			continue
		}

		// repo-add adds nothing when one file fails, and a staged file stays until
		// the database lists it, so one it rejects would fail every publish of
		// this repo.
		if err := addable(pkg); err != nil {
			if ioFault(err) {
				log.Warningf("[MOVE] cannot read %s, leaving in %s: %v", filepath.Base(file), waitingDir, err)
				kept[keptReasonUnresolved]++
				continue
			}
			log.Warningf("[MOVE] deleting %s, repo-add would reject it and its row is rebuilt once it counts as stuck: %v",
				filepath.Base(file), err)
			discardPackage(file)
			continue
		}

		dbPkg, err := pkg.DBPackageIsolated(ctx, march, repo, db)
		if err != nil {
			switch moveDisposition(err) {
			case dispResolve:
				// a stale row still claims this pkgname; ask the archive who owns it
				dbPkg, err = pkgfile.ResolveOwner(ctx, pkg, march, repo, db)
				if err != nil {
					log.Warningf("[MOVE] cannot attribute %s, leaving in %s: %v", pkg.Name(), waitingDir, err)
					kept[keptReasonUnresolved]++
					continue
				}
			case dispDelete:
				// nothing claims this pkgname: a genuine orphan
				log.Warningf("[MOVE] deleting orphan package %s: %v", pkg.Name(), err)
				discardPackage(file)
				continue
			case dispKeep:
				// a db error or anything else we cannot classify
				log.Warningf("[MOVE] cannot resolve %s, leaving in %s: %v", pkg.Name(), waitingDir, err)
				kept[keptReasonUnresolved]++
				continue
			case dispPublish:
				// unreachable: this arm only runs when err != nil
			}
		}

		rawState, err := os.ReadFile(filepath.Join(conf.Basedir.Work, stateDir, dbPkg.Repository.String()+"-"+conf.Arch, dbPkg.Pkgbase))
		if err != nil {
			if stateDisposition(err) == dispDelete {
				log.Warningf("[MOVE] state not found for %s->%s, dropping package: %v", fullRepo, dbPkg.Pkgbase, err)
				discardPackage(file)
				continue
			}
			log.Warningf("[MOVE] state unreadable for %s->%s, leaving in %s: %v",
				fullRepo, dbPkg.Pkgbase, waitingDir, err)
			kept[keptReasonState]++
			continue
		}

		state, err := upstream.ParseState(string(rawState))
		if err != nil {
			// unlike a missing state file, an unparsable one says nothing about
			// whether the package still exists upstream, so it never deletes
			log.Warningf("[MOVE] error parsing state file for %s->%s, leaving in %s: %v",
				fullRepo, dbPkg.Pkgbase, waitingDir, err)
			kept[keptReasonState]++
			continue
		}

		// a package published without its signature fails verification for
		// everyone pulling it. The staged files stay until the repo worker finds
		// the package listed.
		dest := filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch, filepath.Base(file))
		if err := Copy(file, dest); err != nil {
			return nil, err
		}
		if err := Copy(file+".sig", dest+".sig"); err != nil {
			// roll the package back out of the repo dir. repoDBHK re-adds anything
			// on disk the db does not list, and runs before the signature recheck
			// that would catch it, so leaving it here publishes it unsigned
			if rErr := os.Remove(dest); rErr != nil {
				log.Errorf("[MOVE] unable to roll back unsigned %s, it will be published: %v", dest, rErr)
			}
			// a copy that failed mid-write leaves a truncated signature behind
			_ = os.Remove(dest + ".sig")
			return nil, err
		}

		toAdd = append(toAdd, &ProtoPackage{
			DBPackage:  dbPkg,
			PkgFiles:   []string{dest},
			Version:    pkg.Version(),
			March:      march,
			State:      state,
			stagedFile: file,
		})
	}

	if len(toAdd) == 0 {
		return nothingApplied(), nil
	}
	log.Infof("[%s] adding %d (%d with debug) packages", fullRepo, len(toAdd), debugPkgs)
	done := make(chan struct{})
	buildManager.repoAdd[fullRepo] <- repoAddRequest{pkgs: toAdd, done: done}
	return done, nil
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

func initALPM(root, dbpath, confFile string) (*alpm.Handle, error) {
	h, err := alpm.Initialize(root, dbpath)
	if err != nil {
		return nil, err
	}

	pacmanConfig, _, err := paconf.ParseFile(confFile)
	if err != nil {
		return nil, err
	}

	for _, repo := range pacmanConfig.Repos {
		db, err := h.RegisterSyncDB(repo.Name, 0)
		if err != nil {
			return nil, err
		}
		db.SetServers(repo.Servers)

		if len(repo.Usage) == 0 {
			db.SetUsage(alpm.UsageAll)
		}
		for _, usage := range repo.Usage {
			switch usage {
			case "Sync":
				db.SetUsage(alpm.UsageSync)
			case "Search":
				db.SetUsage(alpm.UsageSearch)
			case "Install":
				db.SetUsage(alpm.UsageInstall)
			case "Upgrade":
				db.SetUsage(alpm.UsageUpgrade)
			case "All":
				db.SetUsage(alpm.UsageAll)
			}
		}
	}

	return h, nil
}

func setupChroot(ctx context.Context, l *level) error {
	base := filepath.Join(conf.Basedir.Work, l.chrootBase())
	_, err := os.Stat(filepath.Join(base, pristineChroot))
	switch {
	case err == nil:
		fetchFileLists(ctx, l)
		cmd := exec.CommandContext(ctx, "arch-nspawn", "-C", l.pacmanConf(), //nolint:gosec
			filepath.Join(base, pristineChroot), "pacman", "-Syuu", "--noconfirm")
		res, err := cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			return fmt.Errorf("error updating chroot: %w: %s", err, string(res))
		}
	case os.IsNotExist(err):
		err = os.MkdirAll(base, 0o755)
		if err != nil {
			return err
		}
		cmd := exec.CommandContext(ctx, "mkarchroot", "-C", l.pacmanConf(), "-M", makepkgconf.DevtoolsConf, //nolint:gosec
			filepath.Join(base, pristineChroot), "base-devel", "multilib-devel")
		res, err := cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			return fmt.Errorf("error creating chroot: %w: %s", err, string(res))
		}

		// copy pacman.conf into pristine chroot to enable multilib
		cmd = exec.CommandContext(ctx, sandbox.SudoBin, "/usr/bin/cp", l.pacmanConf(), //nolint:gosec
			filepath.Join(base, pristineChroot, "etc/pacman.conf"))
		res, err = cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			return fmt.Errorf("error copying pacman.conf to chroot: %w: %s", err, string(res))
		}

		// remove makepkg conf extension, they are covered by our custom makepkg
		cmd = exec.CommandContext(ctx, sandbox.SudoBin, rmChrootBin, //nolint:gosec
			filepath.Join(base, pristineChroot, "etc/makepkg.conf.d"))
		res, err = cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			return fmt.Errorf("error removing makepkg.conf.d from chroot: %w: %s", err, string(res))
		}
		fetchFileLists(ctx, l)
	default:
		return err
	}
	return nil
}

// fetchFileLists downloads the sync file lists the soname index reads, as close
// to the sync DB download as possible. Not fatal: the index checks that both
// describe the same snapshot and goes without the file lists otherwise.
func fetchFileLists(ctx context.Context, l *level) {
	cmd := exec.CommandContext(ctx, "arch-nspawn", "-C", l.pacmanConf(), //nolint:gosec
		filepath.Join(conf.Basedir.Work, l.chrootBase(), pristineChroot), "pacman", "-Fy")
	res, err := cmd.CombinedOutput()
	log.Debug(string(res))
	if err != nil {
		log.Warningf("error fetching file lists for %s chroot: %v: %s", l.chrootBase(), err, string(res))
	}
}

func syncMarchs(ctx context.Context) error {
	files, err := os.ReadDir(conf.Basedir.Repo)
	if err != nil {
		return err
	}

	var eRepos []string
	for _, file := range files {
		if file.Name() != "." && file.Name() != logDir && file.Name() != makepkgconf.Dir && file.IsDir() {
			eRepos = append(eRepos, file.Name())
		}
	}

	flagConfigRaw, err := os.ReadFile(makepkgconf.FlagsFile)
	if err != nil {
		return err
	}
	var flagCfg map[string]any
	err = yaml.Unmarshal(flagConfigRaw, &flagCfg)
	if err != nil {
		return err
	}

	var startWorkers []string
	for _, march := range conf.March {
		err := makepkgconf.Write(conf.Basedir.Work, march, conf.Build.Makej, flagCfg)
		if err != nil {
			log.Fatalf("error generating makepkg for %s: %v", march, err)
		}

		for _, repo := range conf.Repos {
			fRepo := fmt.Sprintf("%s-%s", repo, march)
			repos = append(repos, fRepo)
			buildManager.repoAdd[fRepo] = make(chan repoAddRequest, repoChanBuffer)
			buildManager.repoPurge[fRepo] = make(chan []*ProtoPackage, repoChanBuffer)
			buildManager.repoFix[fRepo] = make(chan repoDBFix, repoChanBuffer)
			buildManager.repoWithdraw[fRepo] = make(chan withdrawRequest, repoChanBuffer)
			// workers are started once every channel exists: repoWorker selects
			// on all four maps, and writing them while one runs races it
			startWorkers = append(startWorkers, fRepo)

			if _, err := os.Stat(filepath.Join(conf.Basedir.Repo, fRepo, "os", conf.Arch)); os.IsNotExist(err) {
				log.Debugf("creating path %s", filepath.Join(conf.Basedir.Repo, fRepo, "os", conf.Arch))
				err = os.MkdirAll(filepath.Join(conf.Basedir.Repo, fRepo, "os", conf.Arch), 0o755)
				if err != nil {
					return err
				}
			}

			if i := slices.Index(eRepos, fRepo); i != -1 {
				eRepos = append(eRepos[:i], eRepos[i+1:]...)
			}
		}
	}

	for _, fRepo := range startWorkers {
		go buildManager.repoWorker(ctx, fRepo)
	}

	log.Infof("repos: %s", repos)

	for _, repo := range eRepos {
		log.Infof("removing old repo %s", repo)
		err = os.RemoveAll(filepath.Join(conf.Basedir.Repo, repo))
		if err != nil {
			return err
		}
	}
	return nil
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

func Copy(srcPath, dstPath string) (err error) {
	r, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func(r *os.File) {
		_ = r.Close()
	}(r)

	w, err := os.Create(dstPath)
	if err != nil {
		return err
	}

	defer func() {
		if c := w.Close(); err == nil {
			err = c
		}
	}()

	_, err = io.Copy(w, r)
	return err
}
