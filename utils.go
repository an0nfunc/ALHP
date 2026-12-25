package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/Jguer/go-alpm/v2"
	paconf "github.com/Morganamilo/go-pacmanconf"
	"github.com/Morganamilo/go-srcinfo"
	"github.com/c2h5oh/datasize"
	"github.com/gobwas/glob"
	"github.com/prometheus/procfs"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v2"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	pacmanConf = "/usr/share/devtools/pacman.conf.d/multilib.conf"
	// makepkgConf and the drop-ins in makepkgConfExt are the devtools defaults ours
	// start from.
	makepkgConf    = "/usr/share/devtools/makepkg.conf.d/x86_64.conf"
	makepkgConfExt = "/usr/share/devtools/makepkg.conf.d/x86_64.conf.d"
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
	// makepkgDir holds the generated files, below the work dir.
	makepkgDir = "makepkg"
	// makepkg is the file name for builds with LTO, to be formatted with the march.
	makepkg = "makepkg-%s.conf"
	// makepkgLTO is the same for builds without LTO.
	makepkgLTO = "makepkg-%s-non-lto.conf"
	// flagConfig says what to change in devtools' defaults.
	flagConfig = "flags.yaml"
)

var (
	// upstream metadata that ends up in filesystem paths and root-run command
	// arguments; see checkMetaName
	reValidMeta = regexp.MustCompile(`^[A-Za-z0-9._+:~@-]+$`)
	reVar       = regexp.MustCompile(`(?mU)^#?[^\S\r\n]*(\w+)[^\S\r\n]*=[^\S\r\n]*([("])([^)"]*)([)"])[^\S\r\n]*$`)
	reEnvClean  = regexp.MustCompile(`(?m) ([\s\\]+) `)
	rePkgRel    = regexp.MustCompile(`(?m)^pkgrel\s*=\s*(.+)$`)
	// rePkgFile matches the name of a package file or its signature and captures the
	// pkgname.
	rePkgFile              = regexp.MustCompile(`^(.+)(?:-.+){2}-(?:x86_64|any)\.pkg\.tar\.zst(?:\.sig)*$`)
	reLdError              = regexp.MustCompile(`(?mi).*collect2: error: ld returned (\d+) exit status.*`)
	reDownloadError        = regexp.MustCompile(`(?m)^error: could not rename .+$`)
	reDownloadError2       = regexp.MustCompile(`(?m)^error: failed retrieving file '.+' from .*: The requested URL returned error: .+$`)
	reSourceError          = regexp.MustCompile(`(?m)^==> ERROR: Failure while downloading .+$`)
	rePortError            = regexp.MustCompile(`(?m)^OSError: \x5bErrno 98\x5d Address already in use$`)
	reSigError             = regexp.MustCompile(`(?m)^error: .*: signature from .* is invalid$`)
	reRustLTOError         = regexp.MustCompile(`(?m)^error: options \x60-C (.+)\x60 and \x60-C lto\x60 are incompatible$`)
	reReplaceSinglePlus    = regexp.MustCompile(`(?m)([a-zA-Z0-9]+)\+([a-zA-Z]+)`)
	reReplaceRemainingPlus = regexp.MustCompile(`(?m)\+`)
	reReplaceSpecialChars  = regexp.MustCompile(`(?m)[^a-zA-Z0-9_\-.]`)
	reReplaceUnderscore    = regexp.MustCompile(`(?m)[_\-]{2,}`)
	reReplaceTree          = regexp.MustCompile(`(?m)^tree$`)
)

// Conf mirrors config.yaml.
type Conf struct {
	Arch         string
	Repos, March []string
	StateRepo    string `yaml:"state_repo"`
	Basedir      struct {
		Repo, Work, Debug string
	}
	DB struct {
		Driver    string
		ConnectTo string `yaml:"connect_to"`
	} `yaml:"db"`
	Build struct {
		Makej       int
		MemoryLimit datasize.ByteSize `yaml:"memory_limit"`
		// SoloMemoryLimit lets a package over MemoryLimit build, with nothing next to
		// it, up to this peak. Below MemoryLimit, or unset, it has no effect.
		SoloMemoryLimit datasize.ByteSize `yaml:"solo_memory_limit"`
		// StallTimeout is how long a build may produce neither output nor CPU work
		// before it is killed. time.ParseDuration string, "0" disables.
		StallTimeout string `yaml:"stall_timeout"`
		// SilenceTimeout is how long a build may produce no output at all, however
		// much CPU it burns, before it is killed. time.ParseDuration string, "0"
		// disables.
		SilenceTimeout string `yaml:"silence_timeout"`
		// Timeout is an absolute wall-clock cap per build, a backstop for hangs that
		// keep burning CPU. time.ParseDuration string, "0" (the default) disables.
		Timeout string `yaml:"timeout"`
		// NetworkIsolation runs each build in its own network namespace via the
		// alhp-netns helper. A pointer because nil must mean enabled: config is
		// unmarshaled into a nil *Conf at startup, where an absent key would leave a
		// plain bool false, but into the existing non-nil one on SIGUSR1 reload,
		// where yaml merges rather than zeroes. The two sites would disagree.
		NetworkIsolation *bool `yaml:"network_isolation"`
	}
	Logging struct {
		Level string
	}
	Blacklist struct {
		Packages, Repo []string
		LTO            []string `yaml:"lto"`
	}
	Housekeeping struct {
		Interval                 string
		SignatureRecheckInterval string `yaml:"signature_recheck_interval"`
		StuckBuiltTimeout        string `yaml:"stuck_built_timeout"`
	}
	ReleaseSets struct {
		Mode     string
		Interval string
		BurstGap string `yaml:"burst_gap"`
		Lookback string
	} `yaml:"release_sets"`
	Prebuild struct {
		Levels       []string
		Slice        string
		MaxBuildTime string `yaml:"max_build_time"`
		Keep         string
	} `yaml:"prebuild"`
	MaxCloneRetries uint64 `yaml:"max_clone_retries"`
	Metrics         struct {
		Port uint32
	}
}

// Globs are shell patterns, where ** matches any number of directories.
type Globs []string

type MultipleStateFilesError struct {
	error
}
type UnableToSatisfyError struct {
	error
}

// StateInfo is a state file: what Arch's state repository says about a pkgbase.
type StateInfo struct {
	Pkgbase string
	PkgVer  string
	TagVer  string
	TagRev  string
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
			rmCmd := exec.Command(sudoBin, rmChrootBin, dir)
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
			rmCmd := exec.Command(sudoBin, rmChrootBin, chroot)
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
		if !strings.HasPrefix(entry.Name(), chrootPrefix) {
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

// stateFileMeta reads repo, sub-repo and arch from the directory a state file is
// in, like extra-testing-x86_64.
func stateFileMeta(stateFile string) (repo string, subRepo *string, arch string, err error) {
	nameSplit := strings.Split(filepath.Base(filepath.Dir(stateFile)), "-")
	if len(nameSplit) < 2 {
		err = errors.New("error getting metainfo")
		return
	}

	repo = nameSplit[0]
	if len(nameSplit) == 3 {
		subRepo = &nameSplit[1]
		arch = nameSplit[2]
	} else {
		arch = nameSplit[1]
	}
	return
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
func storeDebugPackage(pkg Package, march string) error {
	if err := os.MkdirAll(filepath.Join(conf.Basedir.Debug, march), 0o755); err != nil {
		return fmt.Errorf("unable to create folder for debug-packages: %w", err)
	}

	forPackage := strings.TrimSuffix(pkg.Name(), debugSuffix)
	log.Debugf("[MOVE] found debug package for package %s: %s", forPackage, pkg.Name())

	dest := filepath.Join(conf.Basedir.Debug, march, filepath.Base(string(pkg)))
	if _, err := os.Stat(dest); err == nil {
		log.Warningf("[MOVE] overwrite existing debug infos for %s: %s", forPackage, dest)
	}
	return Copy(string(pkg), dest)
}

// addable reports why repo-add would reject pkg on its own, nil when it would
// not: no readable .PKGINFO, or one without pkgname or pkgver.
func addable(pkg Package) error {
	keys := []string{"pkgname", "pkgver"}
	values, err := pkg.pkginfoValues(keys...)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if len(values[key]) == 0 {
			return fmt.Errorf("%s: no %s in %s", string(pkg), key, pkginfoName)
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
		pkg := Package(file)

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
				dbPkg, err = resolveOwner(ctx, pkg, march, repo, db)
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

		state, err := parseState(string(rawState))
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

// constructVersion joins the parts of a version the way pacman writes it.
func constructVersion(pkgver, pkgrel, epoch string) string {
	if epoch == "" {
		return pkgver + "-" + pkgrel
	}
	return epoch + ":" + pkgver + "-" + pkgrel
}

// driftToMain reports whether a package must be built from the packaging repo's
// main branch instead of the ref state.git pins.
//
// syncVer is what upstream actually publishes, stateVer what state.git records,
// repoVer what we published ourselves (empty when we never built it). Drift is
// state.git lagging upstream, so only syncVer against stateVer decides it:
// comparing against repoVer instead would call every ordinary update drift, since
// we are behind upstream by definition until we build it, and main carries tags
// upstream staged for testing or staging but never released.
//
// repoVer gates the rebuild rather than defining drift. Once we have caught up
// with upstream there is nothing left to chase, which is what stops a stale state
// file from re-triggering a build every cycle.
func driftToMain(syncVer, stateVer, repoVer string) bool {
	if alpm.VerCmp(syncVer, stateVer) <= 0 {
		return false
	}
	return repoVer == "" || alpm.VerCmp(syncVer, repoVer) > 0
}

// aheadOfUpstream reports whether ver is a version no upstream repo carries,
// which is what a build from main looks like when it picked up a tag staged for
// testing or staging.
//
// Being ahead of stateVer alone is a legitimate drift rebuild, and being ahead of
// syncVer alone is just building before the mirror synced. Both together mean
// nothing upstream has this version, and its dependencies may not be installable.
func aheadOfUpstream(ver, stateVer, syncVer string) bool {
	return alpm.VerCmp(ver, stateVer) > 0 && alpm.VerCmp(ver, syncVer) > 0
}

// upstreamVersion strips the build number increasePkgRel appends to pkgrel,
// recovering the upstream version a published artifact was built from.
//
// RepoVersion is the only durable record of what we published, but it carries
// that build number, and "1.0-1.1" outranks its own upstream "1.0-1": fed to
// aheadOfUpstream unstripped it would match every package we ever built.
//
// The build number is always the last dot-separated component of pkgrel, so the
// search is anchored after the last dash; stripping the last dot of the whole
// string would turn a plain "1.2.3-1" into "1.2". When upstream's own pkgrel
// carries a dot, the result lands below the real version rather than above it,
// which misses a purge rather than causing a wrong one.
func upstreamVersion(repoVer string) string {
	dash := strings.LastIndex(repoVer, "-")
	if dash < 0 {
		return repoVer
	}
	pkgrel := repoVer[dash+1:]
	dot := strings.LastIndex(pkgrel, ".")
	if dot < 0 {
		return repoVer
	}
	return repoVer[:dash+1] + pkgrel[:dot]
}

// pkgRel returns the pkgrel component of a full version. A version carrying no
// dash yields the whole string, which splitPkgRel reads as having no build
// number.
func pkgRel(version string) string {
	return version[strings.LastIndex(version, "-")+1:]
}

// splitPkgRel reads the build number off a pkgrel using the same rule as
// upstreamVersion, the last dot-separated component. Upstream pkgrels carry a
// dot of their own often enough that the trailing component cannot be assumed to
// be ours. A pkgrel without one reports 0, below every number increasePkgRel
// hands out.
func splitPkgRel(pkgrel string) (base string, buildNo int, err error) {
	dot := strings.LastIndex(pkgrel, ".")
	if dot < 0 {
		return pkgrel, 0, nil
	}

	buildNo, err = strconv.Atoi(pkgrel[dot+1:])
	if err != nil {
		return "", 0, fmt.Errorf("error while reading buildNo from pkgrel %q: %w", pkgrel, err)
	}

	return pkgrel[:dot], buildNo, nil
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
		cmd := exec.CommandContext(ctx, "mkarchroot", "-C", l.pacmanConf(), "-M", makepkgConf, //nolint:gosec
			filepath.Join(base, pristineChroot), "base-devel", "multilib-devel")
		res, err := cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			return fmt.Errorf("error creating chroot: %w: %s", err, string(res))
		}

		// copy pacman.conf into pristine chroot to enable multilib
		cmd = exec.CommandContext(ctx, sudoBin, "/usr/bin/cp", l.pacmanConf(), //nolint:gosec
			filepath.Join(base, pristineChroot, "etc/pacman.conf"))
		res, err = cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			return fmt.Errorf("error copying pacman.conf to chroot: %w: %s", err, string(res))
		}

		// remove makepkg conf extension, they are covered by our custom makepkg
		cmd = exec.CommandContext(ctx, sudoBin, rmChrootBin, //nolint:gosec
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
		if file.Name() != "." && file.Name() != logDir && file.Name() != makepkgDir && file.IsDir() {
			eRepos = append(eRepos, file.Name())
		}
	}

	flagConfigRaw, err := os.ReadFile(flagConfig)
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
		err := setupMakepkg(conf.Basedir.Work, march, conf.Build.Makej, flagCfg)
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

func replaceStringsFromMap(str string, replace map[string]string) string {
	for k, v := range replace {
		str = strings.ReplaceAll(str, k, v)
	}

	return str
}

// parseFlagSubSection applies one flag list to the flags parsed from makepkg.conf.
// A flag to remove or replace that is not there is an error rather than a no-op:
// devtools rewording a default would otherwise drop a replacement like -march
// without a trace, and every build after it would ship without its level.
func parseFlagSubSection(list any, res []string, replaceMap map[string]string) ([]string, error) {
	for _, cEntry := range list.([]any) {
		switch ce := cEntry.(type) {
		case map[any]any:
			for k, v := range ce {
				flag := k.(string)
				i := slices.Index(res, flag)
				if i == -1 {
					return nil, fmt.Errorf("flag %q not found in %v", flag, res)
				}
				if v == nil {
					res = append(res[:i], res[i+1:]...)
				} else if s, ok := v.(string); ok {
					Replace(res, flag, replaceStringsFromMap(s, replaceMap))
				} else {
					log.Warningf("malformated flag-config: unable to handle %v:%v", replaceStringsFromMap(flag, replaceMap), v)
				}
			}
		case string:
			res = append(res, replaceStringsFromMap(ce, replaceMap))
		default:
			log.Warningf("malformated flag-config: unable to handle %v (%T)", cEntry, cEntry)
		}
	}

	return res, nil
}

// parseFlagSection applies one section of the flag config to the text of a
// makepkg.conf.
func parseFlagSection(section any, makepkgConf, march string, makej int) (string, error) {
	replaceMap := map[string]string{"$level$": march[len(march)-2:], "$march$": march, "$buildproc$": strconv.Itoa(makej)}

	if ct, ok := section.(map[any]any); ok {
		for subSec, subMap := range ct {
			varsReg := reVar.FindAllStringSubmatch(makepkgConf, -1)
			if varsReg == nil {
				return "", errors.New("no match in config found")
			}

			var flags []string
			var orgMatch []string
			for _, match := range varsReg {
				if strings.ToLower(match[1]) == subSec.(string) {
					if subSec.(string) == "ldflags" {
						flags = strings.Split(reEnvClean.ReplaceAllString(match[3], ","), ",")
					} else {
						flags = strings.Split(reEnvClean.ReplaceAllString(match[3], " "), " ")
					}
					orgMatch = match
				}
			}

			if _, ok := subMap.(string); ok && len(orgMatch) > 0 {
				log.Debugf("replace %s with %s", orgMatch[0], fmt.Sprintf("\n%s=%s%s%s",
					strings.ToUpper(subSec.(string)), orgMatch[2], replaceStringsFromMap(subMap.(string), replaceMap), orgMatch[4]))
				makepkgConf = strings.ReplaceAll(makepkgConf, orgMatch[0], fmt.Sprintf("\n%s=%s%s%s",
					strings.ToUpper(subSec.(string)), orgMatch[2], replaceStringsFromMap(subMap.(string), replaceMap), orgMatch[4]))
				continue
			}

			if len(orgMatch) == 0 {
				// no match found, assume env var and append it
				log.Debugf("no match found for %s:%v, appending", subSec, subMap)
				switch sm := subMap.(type) {
				case string:
					if strings.Contains(sm, " ") {
						makepkgConf += fmt.Sprintf("\nexport %s=%q", strings.ToUpper(subSec.(string)), replaceStringsFromMap(sm, replaceMap))
						continue
					}
					makepkgConf += fmt.Sprintf("\nexport %s=%s", strings.ToUpper(subSec.(string)), replaceStringsFromMap(sm, replaceMap))
					continue
				case []string:
					makepkgConf += fmt.Sprintf("\nexport %s=%q", strings.ToUpper(subSec.(string)), replaceStringsFromMap(strings.Join(sm, " "), replaceMap)) //nolint:lll
					continue
				}
			}

			log.Debugf("original %s: %v (%d)", subSec, flags, len(flags))
			flags, err := parseFlagSubSection(subMap, flags, replaceMap)
			if err != nil {
				return "", fmt.Errorf("%s: %w", subSec, err)
			}
			log.Debugf("new %s: %v (%d)", subSec, flags, len(flags))

			if subSec.(string) == "ldflags" {
				makepkgConf = strings.ReplaceAll(makepkgConf, orgMatch[0], fmt.Sprintf(`%s=%s%s%s`, orgMatch[1],
					orgMatch[2], strings.Join(flags, ","), orgMatch[4]))
			} else {
				makepkgConf = strings.ReplaceAll(makepkgConf, orgMatch[0], fmt.Sprintf(`%s=%s%s%s`, orgMatch[1],
					orgMatch[2], strings.Join(flags, " "), orgMatch[4]))
			}
		}
	}

	return makepkgConf, nil
}

// setupMakepkg writes the makepkg.conf files march is built with, one with LTO
// and one without, to makepkgDir in workDir.
//
//goland:noinspection SpellCheckingInspection
func setupMakepkg(workDir, march string, makej int, flags map[string]any) error {
	lMakepkg := filepath.Join(workDir, makepkgDir, fmt.Sprintf(makepkg, march))
	lMakepkgLTO := filepath.Join(workDir, makepkgDir, fmt.Sprintf(makepkgLTO, march))

	err := os.MkdirAll(filepath.Join(workDir, makepkgDir), 0o755)
	if err != nil {
		return err
	}
	t, err := os.ReadFile(makepkgConf)
	if err != nil {
		return err
	}
	makepkgStrBuilder := new(strings.Builder)
	makepkgStrBuilder.Write(t)

	// read makepkg conf.d: the drop-ins devtools pairs with makepkgConf, not the
	// host's pacman-owned /etc/makepkg.conf.d, which can differ (e.g. rust.conf)
	makepkgConfExt, err := Glob(filepath.Join(makepkgConfExt, "*.conf"))
	if err != nil {
		return err
	}

	for _, makepkgExt := range makepkgConfExt {
		ext, err := os.ReadFile(makepkgExt)
		if err != nil {
			return err
		}
		makepkgStrBuilder.Write(ext)
	}

	// makechrootpkg sets BUILDDIR=/build in the chroot's /etc/makepkg.conf, which
	// --config bypasses, and some PKGBUILDs hardcode paths under /build (#305).
	// makechrootpkg's PKGDEST is left out: artifacts are collected from the
	// PKGBUILD's directory.
	makepkgStrBuilder.WriteString("\nBUILDDIR=/build\n")

	makepkgStr := makepkgStrBuilder.String()

	makepkgStr, err = parseFlagSection(flags["common"], makepkgStr, march, makej)
	if err != nil {
		return err
	}

	// per-march section, applied on top of common so it lands in both the lto and
	// the non-lto conf. Carries flags that are only valid from a given feature
	// level up, which is why they cannot live in common. A march with no section
	// of its own is a no-op.
	makepkgStr, err = parseFlagSection(flags[march], makepkgStr, march, makej)
	if err != nil {
		return err
	}

	// write non-lto makepkg
	err = os.WriteFile(lMakepkgLTO, []byte(makepkgStr), 0o644) //nolint:gosec
	if err != nil {
		return err
	}

	makepkgStr, err = parseFlagSection(flags["lto"], makepkgStr, march, makej)
	if err != nil {
		return err
	}

	// write makepkg
	err = os.WriteFile(lMakepkg, []byte(makepkgStr), 0o644) //nolint:gosec
	if err != nil {
		return err
	}

	return nil
}

// checkMetaName rejects package metadata that must never reach a filesystem path
// or a command argument. Everything here is upstream-controlled: state files come
// from state.git and versions from a .SRCINFO fetched over HTTP, neither of which
// ALHP can vouch for. The build directory is named after these, and that name is
// passed to helpers that run as root, so the character set has to be constrained
// here rather than trusted downstream.
//
// The allowlist is deliberately narrower than makepkg's own lint, which rejects
// only whitespace, "/", ":", "-" and non-ASCII in pkgver.
func checkMetaName(kind, value string) error {
	if value == "" {
		return fmt.Errorf("empty %s: %w", kind, ErrInvalidMeta)
	}
	if !reValidMeta.MatchString(value) {
		return fmt.Errorf("refusing %s %q: contains characters outside [A-Za-z0-9._+:~@-]: %w",
			kind, value, ErrInvalidMeta)
	}
	// "." and ".." would escape or alias the directory they name
	if strings.Trim(value, ".") == "" {
		return fmt.Errorf("refusing %s %q: %w", kind, value, ErrInvalidMeta)
	}

	return nil
}

// parseState reads the content of a state file.
func parseState(state string) (*StateInfo, error) {
	ss := strings.Split(state, " ")
	if len(ss) != 4 {
		return nil, errors.New("invalid state file")
	}

	si := &StateInfo{
		Pkgbase: ss[0],
		PkgVer:  ss[1],
		TagVer:  ss[2],
		TagRev:  strings.Trim(ss[3], "\n"),
	}

	for kind, value := range map[string]string{
		"pkgbase": si.Pkgbase, "pkgver": si.PkgVer, "tagver": si.TagVer, "tagrev": si.TagRev,
	} {
		if err := checkMetaName(kind, value); err != nil {
			return nil, err
		}
	}

	return si, nil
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

func Replace[T comparable](arr []T, replace, with T) []T {
	for i, v := range arr {
		if v == replace {
			arr[i] = with
		}
	}

	return arr
}

// Glob is filepath.Glob with ** for any number of directories.
func Glob(pattern string) ([]string, error) {
	if !strings.Contains(pattern, "**") {
		return filepath.Glob(pattern)
	}
	return Globs(strings.Split(pattern, "**")).Expand()
}

func (globs Globs) Expand() ([]string, error) {
	var matches = []string{""}
	for _, g := range globs {
		var hits []string
		var hitMap = map[string]bool{}
		for _, match := range matches {
			paths, err := filepath.Glob(match + g)
			if err != nil {
				return nil, err
			}
			for _, path := range paths {
				err = filepath.WalkDir(path, func(path string, _ os.DirEntry, err error) error {
					if err != nil {
						return fs.SkipDir
					}
					if _, ok := hitMap[path]; !ok {
						hits = append(hits, path)
						hitMap[path] = true
					}
					return nil
				})
				if err != nil {
					return nil, err
				}
			}
		}
		matches = hits
	}

	if globs == nil && len(matches) > 0 && matches[0] == "" {
		matches = matches[1:]
	}

	return matches, nil
}

// MatchGlobList reports whether target matches one of the patterns.
func MatchGlobList(target string, globs []string) bool {
	for _, lGlob := range globs {
		tGlob, err := glob.Compile(lGlob)
		if err != nil {
			log.Warningf("failed to compile glob %s: %v", lGlob, err)
			return false
		}
		if tGlob.Match(target) {
			return true
		}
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

func getDescendantPIDs(rootPID int) ([]int, error) {
	// children is keyed by parent so the walk below is O(processes) instead of
	// re-scanning every process once per descendant found
	children := map[int][]int{}
	var descendants []int

	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}

	for _, entry := range procEntries {
		if !entry.IsDir() || entry.Name()[0] < '0' || entry.Name()[0] > '9' {
			continue
		}
		pidStr := entry.Name()
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			continue
		}

		statusPath := filepath.Join("/proc", pidStr, "status")
		data, err := os.ReadFile(statusPath)
		if err != nil {
			continue
		}

		for line := range strings.SplitSeq(string(data), "\n") {
			if strings.HasPrefix(line, "PPid:") {
				fields := strings.Fields(line)
				if len(fields) == 2 {
					ppid, _ := strconv.Atoi(fields[1])
					children[ppid] = append(children[ppid], pid)
				}
			}
		}
	}

	// copied rather than aliased: the walk appends to queue, which would otherwise
	// write into the map's own backing array
	queue := append([]int(nil), children[rootPID]...)
	for len(queue) > 0 {
		pid := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		descendants = append(descendants, pid)
		queue = append(queue, children[pid]...)
	}

	return descendants, nil
}

type MemStats struct {
	RSS  int64
	Swap int64
}

func getMemoryStats(pid int) (MemStats, error) {
	statusPath := fmt.Sprintf("/proc/%d/status", pid)
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return MemStats{}, err
	}

	stats := MemStats{}
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseInt(fields[1], 10, 64)
				stats.RSS = kb
			}
		}
		if strings.HasPrefix(line, "VmSwap:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseInt(fields[1], 10, 64)
				stats.Swap = kb
			}
		}
	}

	return stats, nil
}

// clockTick is the kernel's USER_HZ, the unit of the CPU times in /proc/<pid>/stat.
// Linux hardcodes this to 100 on every supported architecture. procfs knows the same
// value but only exposes it for a process' own time, not for its reaped children.
const clockTick = 100

// getCPUTime returns the CPU time consumed by pid, including the time of the children
// it has already reaped. Counting reaped children is what keeps the sum over a process
// tree non-decreasing as build steps come and go: when a process is reaped its time
// moves into its parent's cutime/cstime rather than disappearing.
func getCPUTime(pid int) (time.Duration, error) {
	proc, err := procfs.NewProc(pid)
	if err != nil {
		return 0, err
	}

	stat, err := proc.Stat()
	if err != nil {
		return 0, err
	}

	ticks := int64(stat.UTime) + int64(stat.STime) + int64(stat.CUTime) + int64(stat.CSTime) //nolint:gosec
	return time.Duration(ticks) * time.Second / clockTick, nil
}

// cgroupRoot is where the unified cgroup hierarchy is mounted.
const cgroupRoot = "/sys/fs/cgroup"

// getCgroup returns the unified cgroup pid is in, or "" on a host without one.
func getCgroup(pid int) (string, error) {
	proc, err := procfs.NewProc(pid)
	if err != nil {
		return "", err
	}

	cgroups, err := proc.Cgroups()
	if err != nil {
		return "", err
	}

	for _, cgroup := range cgroups {
		if cgroup.HierarchyID == 0 {
			return cgroup.Path, nil
		}
	}

	return "", nil
}

// getCgroupMemory returns the memory charged to a cgroup (anonymous, tmpfs and swap,
// in kB). Page cache is left out, since the kernel drops it under pressure.
func getCgroupMemory(root, cgroup string) (int64, error) {
	dir := filepath.Join(root, cgroup)
	stat, err := os.ReadFile(filepath.Join(dir, "memory.stat"))
	if err != nil {
		return 0, err
	}

	swap, err := os.ReadFile(filepath.Join(dir, "memory.swap.current"))
	if err != nil {
		return 0, err
	}

	total, err := strconv.ParseInt(strings.TrimSpace(string(swap)), 10, 64)
	if err != nil {
		return 0, err
	}

	for line := range strings.SplitSeq(string(stat), "\n") {
		key, value, _ := strings.Cut(line, " ")
		if key != "anon" && key != "shmem" {
			continue
		}

		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return 0, err
		}
		total += n
	}

	return total / int64(datasize.KB), nil
}

// treeMemory returns the memory of a process tree, given the summed RSS+swap of its
// processes per cgroup and the cgroup ALHP itself runs in.
//
// The sum counts a shared page once per process, so it can exceed what the host has.
// The cgroup systemd-nspawn creates for a build counts it once and replaces the sum.
// ALHP's cgroup and the root hold more than the build, so processes in those (sudo,
// makechrootpkg) keep the sum, as does a cgroup whose memory can't be read.
func treeMemory(resident map[string]int64, own string, charged func(cgroup string) (int64, error)) int64 {
	var memory int64
	for cgroup, sum := range resident {
		if cgroup != own && cgroup != "" && cgroup != "/" {
			if m, err := charged(cgroup); err == nil {
				sum = m
			}
		}
		memory += sum
	}

	return memory
}

// sampleProcessTree returns the memory (swap included, in kB) and CPU time of rootPID
// and all its descendants. A process that vanished mid-sample contributes nothing.
func sampleProcessTree(rootPID int) (memory int64, cpu time.Duration) {
	descendants, err := getDescendantPIDs(rootPID)
	if err != nil {
		log.Errorf("failed to get descendants: %v", err)
	}

	resident := make(map[string]int64)
	for _, pid := range append(descendants, rootPID) {
		// cgroup before memory: a process that exits between the two reads adds nothing
		if cgroup, err := getCgroup(pid); err == nil {
			if stats, err := getMemoryStats(pid); err == nil {
				resident[cgroup] += stats.RSS + stats.Swap
			}
		}

		if t, err := getCPUTime(pid); err == nil {
			cpu += t
		}
	}

	own, err := getCgroup(os.Getpid())
	if err != nil {
		log.Errorf("failed to get own cgroup: %v", err)
	}

	return treeMemory(resident, own, func(cgroup string) (int64, error) {
		return getCgroupMemory(cgroupRoot, cgroup)
	}), cpu
}
