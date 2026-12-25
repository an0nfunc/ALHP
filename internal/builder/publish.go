package builder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/releaseset"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// publish moves the staged builds of every repo live and then applies the
// release rules to what the repos list, so a member that was not ready is
// withdrawn before the mirror push can ship it next to the rest of its set. The
// mode is read once, so a reload in between cannot run a pass without the lock.
func (b *BuildManager) publish(ctx context.Context) {
	mode := releaseSetsMode()
	if mode != releaseModeOff {
		release := b.releases.hold()
		defer release()
	}

	if mode != releaseModeOff {
		sets := b.releases.currentSets()
		for _, repo := range repos {
			dropSuperseded(ctx, repo, sets, mode == releaseModeEnforce)
		}
	}

	applied := make([]<-chan struct{}, 0, len(repos))
	for _, repo := range repos {
		done, err := movePackagesLive(ctx, repo)
		if err != nil {
			log.Errorf("[%s] error moving packages live: %v", repo, err)
		}
		applied = append(applied, done)
	}
	if !waitAll(ctx, applied...) {
		return
	}

	if mode != releaseModeOff {
		b.releases.passLocked(ctx, mode)
	}
}

// dropSuperseded deletes the staged builds of fullRepo that were built for a
// release Arch has since replaced, and requeues their rows. Without enforce it
// only logs them.
func dropSuperseded(ctx context.Context, fullRepo string, sets []releaseset.Set, enforce bool) {
	files, err := filepath.Glob(filepath.Join(conf.Basedir.Work, waitingDir, fullRepo, "*.pkg.tar.zst"))
	if err != nil {
		log.Warningf("[RS/%s] unable to read %s: %v", fullRepo, waitingDir, err)
		return
	}
	drop, pkgbases := releaseset.SupersededStaged(files, sets)
	if !enforce {
		for _, base := range pkgbases {
			log.Infof("[RS] %s->%s staged build would be dropped, Arch released past it: %s", fullRepo, base, releaseset.SetsOf(base, sets))
		}
		return
	}
	for _, file := range drop {
		discardPackage(file)
	}

	repo, march := repodb.SplitRepo(fullRepo)
	for _, base := range pkgbases {
		log.Infof("[RS] %s->%s dropping staged build, Arch released past it: %s", fullRepo, base, releaseset.SetsOf(base, sets))
		err := db.DBPackage.Update().Where(
			dbpackage.Pkgbase(base), dbpackage.RepositoryEQ(repo), dbpackage.March(march),
			dbpackage.StatusEQ(dbpackage.StatusBuilt),
		).SetStatus(dbpackage.StatusQueued).ClearTagRev().Exec(ctx)
		if err != nil {
			log.Errorf("[RS] %s->%s error requeueing a dropped build: %v", fullRepo, base, err)
		}
	}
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
