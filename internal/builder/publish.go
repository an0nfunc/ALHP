package builder

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/releaseset"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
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

	for _, base := range pkgbases {
		log.Infof("[RS] %s->%s dropping staged build, Arch released past it: %s", fullRepo, base, releaseset.SetsOf(base, sets))
		if err := requeueStaged(ctx, fullRepo, base); err != nil {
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
	keptReasonUnchecked  = "unchecked"
)

// discardPackage removes an artifact and its detached signature.
func discardPackage(file string) {
	_ = os.Remove(file)
	_ = os.Remove(file + ".sig")
}

// partSuffix marks a copy that is not checked yet. It goes last, since every scan
// of a repo matches *.pkg.tar.zst.
const partSuffix = ".part"

// removeParts removes the copies an interrupted publish left in dir.
func removeParts(dir string) error {
	parts, err := filepath.Glob(filepath.Join(dir, "*.pkg.tar.zst"+partSuffix+"*"))
	if err != nil {
		return err
	}
	for _, part := range parts {
		if err := os.Remove(part); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// stagedRow is what is staged of one row. It is published as a whole or not at
// all.
type stagedRow struct {
	dbPkg *ent.DBPackage
	files []string
	// refusal is why nothing of it may be published, "" for none
	refusal string
}

// unvouched returns why the row does not vouch for the staged files, "" when it does.
// The database is the only record of what was built, so files that are signed but
// belong to no build of ours, or only a part of one, are not published. The debug
// package is optional and enters no database, so it is not looked at.
func (s *stagedRow) unvouched() string {
	if s.dbPkg.Status != dbpackage.StatusBuilt {
		return fmt.Sprintf("its row is %s, not built", s.dbPkg.Status)
	}
	for _, file := range s.files {
		if version := pkgfile.Package(file).Version(); version != s.dbPkg.LastVersionBuild {
			return fmt.Sprintf("%s is not of the last build, %s", filepath.Base(file), s.dbPkg.LastVersionBuild)
		}
	}
	if missing := missingNames(s.files, s.dbPkg.Packages); len(missing) > 0 {
		return "no package staged for " + strings.Join(missing, ", ")
	}
	return ""
}

// stagedRows collects the staged files by the row they belong to.
type stagedRows struct {
	rows []*stagedRow
	// debug holds the debug packages by pkgbase, after which makepkg names them
	debug map[string][]string
	// kept counts the files left staged by why they could not be published, so the
	// gauge tells a pkgname collision from a filesystem problem
	kept map[string]int
	// keptNames holds the same reasons by pkgname, for keptBack
	keptNames map[string]string
}

func newStagedRows() *stagedRows {
	return &stagedRows{
		debug:     make(map[string][]string),
		kept:      map[string]int{keptReasonUnresolved: 0, keptReasonState: 0, keptReasonUnchecked: 0},
		keptNames: make(map[string]string),
	}
}

// keep records that pkg stays staged because of reason.
func (s *stagedRows) keep(pkg pkgfile.Package, reason string) {
	s.kept[reason]++
	s.keptNames[pkg.Name()] = reason
}

// keptBack returns a package of dbPkg that was kept, the debug package included,
// and why. The rest of the row has to wait for it, or a split package would be
// published in part.
func (s *stagedRows) keptBack(dbPkg *ent.DBPackage) (name, reason string, ok bool) {
	for _, name := range append(slices.Clone(dbPkg.Packages), dbPkg.Pkgbase+pkgfile.DebugSuffix) {
		if reason, ok := s.keptNames[name]; ok {
			return name, reason, true
		}
	}
	return "", "", false
}

// add records file under the row of dbPkg and returns that row.
func (s *stagedRows) add(dbPkg *ent.DBPackage, file string) *stagedRow {
	i := slices.IndexFunc(s.rows, func(row *stagedRow) bool { return row.dbPkg.ID == dbPkg.ID })
	if i < 0 {
		i = len(s.rows)
		s.rows = append(s.rows, &stagedRow{dbPkg: dbPkg})
	}
	row := s.rows[i]
	row.files = append(row.files, file)
	return row
}

// publishFiles copies staged files and their signatures to dests, which maps each
// file to its destination, and gives them their final names once every copy passed
// the check. The signature goes first, so no package is ever visible without it.
// A package is refused if other content is published under its name, which mirrors
// and clients keep for good. The rebuild gets a name of its own. Debug packages are
// in no database, so they are replaced.
// refusal and err are those of checkSigned; with either set nothing got its final
// name, unless a rename itself failed.
func publishFiles(dests map[string]string, pkgbase, march string) (refusal string, err error) {
	files := slices.Sorted(maps.Keys(dests))
	defer func() {
		for _, file := range files {
			discardPackage(dests[file] + partSuffix)
		}
	}()

	for _, file := range files {
		part := dests[file] + partSuffix
		if err := Copy(file, part); err != nil {
			return "", err
		}
		// a missing signature is left to the check, which refuses the package
		if err := Copy(file+".sig", part+".sig"); err != nil && !os.IsNotExist(err) {
			return "", err
		}
		refusal, err := checkSigned(pkgfile.Package(part), pkgbase, march)
		if err != nil {
			return "", err
		}
		if refusal != "" {
			return filepath.Base(file) + ": " + refusal, nil
		}
		if filepath.Dir(dests[file]) == debugStore(march) {
			continue
		}
		same, err := sameContent(part, dests[file])
		switch {
		case os.IsNotExist(err):
		case err != nil:
			// only this package has to wait for a published file that cannot be read
			return "", fmt.Errorf("comparing %s with the published file: %w: %w", filepath.Base(file), pkgfile.ErrNoVerdict, err)
		case !same:
			return filepath.Base(file) + ": published with other content", nil
		}
	}

	for _, file := range files {
		dest := dests[file]
		if err := os.Rename(dest+partSuffix+".sig", dest+".sig"); err != nil {
			return "", err
		}
		if err := os.Rename(dest+partSuffix, dest); err != nil {
			return "", err
		}
	}
	return "", nil
}

// debugStore is where the debug packages of march go, of every repo.
func debugStore(march string) string {
	return filepath.Join(conf.Basedir.Debug, march)
}

// sameContent reports whether the files a and b hold the same bytes.
func sameContent(a, b string) (bool, error) {
	fa, err := os.Open(a)
	if err != nil {
		return false, err
	}
	defer func() { _ = fa.Close() }()
	fb, err := os.Open(b)
	if err != nil {
		return false, err
	}
	defer func() { _ = fb.Close() }()

	statA, err := fa.Stat()
	if err != nil {
		return false, err
	}
	statB, err := fb.Stat()
	if err != nil {
		return false, err
	}
	if statA.Size() != statB.Size() {
		return false, nil
	}

	const chunk = 1 << 20
	bufA, bufB := make([]byte, chunk), make([]byte, chunk)
	for left := statA.Size(); left > 0; {
		n := min(left, chunk)
		if _, err := io.ReadFull(fa, bufA[:n]); err != nil {
			return false, err
		}
		if _, err := io.ReadFull(fb, bufB[:n]); err != nil {
			return false, err
		}
		if !bytes.Equal(bufA[:n], bufB[:n]) {
			return false, nil
		}
		left -= n
	}
	return true, nil
}

// destinations maps files to their place in dir.
func destinations(files []string, dir string) map[string]string {
	dests := make(map[string]string, len(files))
	for _, file := range files {
		dests[file] = filepath.Join(dir, filepath.Base(file))
	}
	return dests
}

// requeueStaged queues the rows of pkgbase whose staged build was discarded.
func requeueStaged(ctx context.Context, fullRepo, pkgbase string) error {
	repo, march := repodb.SplitRepo(fullRepo)
	return db.DBPackage.Update().Where(
		dbpackage.Pkgbase(pkgbase), dbpackage.RepositoryEQ(repo), dbpackage.March(march),
		dbpackage.StatusEQ(dbpackage.StatusBuilt),
	).SetStatus(dbpackage.StatusQueued).ClearTagRev().Exec(ctx)
}

// refuseStaged discards the staged files of pkgbase and queues it again.
func refuseStaged(ctx context.Context, fullRepo, pkgbase, refusal string, files []string) {
	log.Errorf("[MOVE] %s->%s not publishing the build, queueing it again: %s", fullRepo, pkgbase, refusal)
	for _, file := range files {
		discardPackage(file)
	}
	if err := requeueStaged(ctx, fullRepo, pkgbase); err != nil {
		log.Errorf("[MOVE] %s->%s error requeueing a refused build: %v", fullRepo, pkgbase, err)
	}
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

// noVerdict reports whether err leaves open if the package is good.
func noVerdict(err error) bool {
	return ioFault(err) || errors.Is(err, pkgfile.ErrNoVerdict)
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

	repoDir := filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch)
	debugDir := debugStore(march)
	// the debug store is shared between repos, which are published one after another
	for _, dir := range []string{repoDir, debugDir} {
		if err := removeParts(dir); err != nil {
			return nil, err
		}
	}

	staged := newStagedRows()

	// deferred so the copy errors below cannot skip it: a partial count on an
	// aborted cycle beats a stale full one, and the point of the gauge is that it
	// keeps moving. Every reason is written every cycle, zero included, so a
	// cleared condition reads as cleared rather than staying at its last value
	defer func() {
		for reason, n := range staged.kept {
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
		if ioFault(err) {
			log.Warningf("[MOVE] cannot read %s, leaving in %s: %v", pkg.Name(), waitingDir, err)
			staged.keep(pkg, keptReasonUnresolved)
			continue
		}
		if isDebug {
			base := strings.TrimSuffix(pkg.Name(), pkgfile.DebugSuffix)
			if _, err := os.Stat(filepath.Join(debugDir, filepath.Base(file))); err == nil {
				log.Warningf("[MOVE] overwrite existing debug infos for %s: %s", base, filepath.Base(file))
			}
			staged.debug[base] = append(staged.debug[base], file)
			continue
		}

		// repo-add adds nothing when one file fails, and a staged file stays until
		// the database lists it, so one it rejects would fail every publish of
		// this repo.
		if err := addable(pkg); err != nil {
			if ioFault(err) {
				log.Warningf("[MOVE] cannot read %s, leaving in %s: %v", filepath.Base(file), waitingDir, err)
				staged.keep(pkg, keptReasonUnresolved)
				continue
			}
			dbPkg, dbErr := pkg.DBPackageIsolated(ctx, march, repo, db)
			switch moveDisposition(dbErr) {
			case dispPublish:
				staged.add(dbPkg, file).refusal = err.Error()
			case dispDelete:
				// an unreadable debug package looks like one no row claims
				if base, ok := strings.CutSuffix(pkg.Name(), pkgfile.DebugSuffix); ok {
					staged.debug[base] = append(staged.debug[base], file)
					continue
				}
				log.Warningf("[MOVE] deleting orphan package %s, repo-add would reject it: %v", filepath.Base(file), err)
				discardPackage(file)
			case dispResolve:
				// its owner is unknown, and as long as it is staged IsBuilt counts
				// every row that claims its name as built
				log.Warningf("[MOVE] deleting %s, repo-add would reject it and more than one row claims it: %v",
					filepath.Base(file), err)
				discardPackage(file)
			case dispKeep:
				log.Warningf("[MOVE] repo-add would reject %s and its row cannot be looked up, leaving in %s: %v",
					filepath.Base(file), waitingDir, errors.Join(err, dbErr))
				staged.keep(pkg, keptReasonUnresolved)
			}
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
					staged.keep(pkg, keptReasonUnresolved)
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
				staged.keep(pkg, keptReasonUnresolved)
				continue
			case dispPublish:
				// unreachable: this arm only runs when err != nil
			}
		}

		_, err = readState(dbPkg.Repository.String()+"-"+conf.Arch, dbPkg.Pkgbase)
		if err != nil {
			if stateDisposition(err) == dispDelete {
				log.Warningf("[MOVE] state not found for %s->%s, dropping package: %v", fullRepo, dbPkg.Pkgbase, err)
				discardPackage(file)
				continue
			}
			log.Warningf("[MOVE] state unreadable for %s->%s, leaving in %s: %v",
				fullRepo, dbPkg.Pkgbase, waitingDir, err)
			staged.keep(pkg, keptReasonState)
			continue
		}

		staged.add(dbPkg, file)
	}

	toAdd, debugPkgs, err := publishStaged(ctx, fullRepo, staged, repoDir, debugDir)
	if err != nil {
		return nil, err
	}
	if len(toAdd) == 0 {
		return nothingApplied(), nil
	}
	log.Infof("[%s] adding %d (%d with debug) packages", fullRepo, len(toAdd), debugPkgs)
	done := make(chan struct{})
	buildManager.repoAdd[fullRepo] <- repoAddRequest{pkgs: toAdd, done: done}
	return done, nil
}

// publishStaged puts the staged rows into repoDir and their debug packages into
// debugDir, and returns what repo-add has to add. A refused row is discarded and
// queued again. A row stays staged if a check reached no verdict on it or one of its
// packages was kept back. The first I/O error ends the publish. Published packages
// are still staged then, since only the repo worker removes them, once it finds
// them listed.
func publishStaged(ctx context.Context, fullRepo string, staged *stagedRows, repoDir, debugDir string,
) (toAdd []*ProtoPackage, debugPkgs int, err error) {
	if len(staged.debug) > 0 {
		if err := os.MkdirAll(debugDir, 0o755); err != nil {
			return nil, 0, fmt.Errorf("unable to create folder for debug-packages: %w", err)
		}
	}

	_, march := repodb.SplitRepo(fullRepo)
	for _, row := range staged.rows {
		debug := staged.debug[row.dbPkg.Pkgbase]
		delete(staged.debug, row.dbPkg.Pkgbase)
		if name, reason, ok := staged.keptBack(row.dbPkg); ok {
			log.Warningf("[MOVE] %s->%s waits in %s for its package %s", fullRepo, row.dbPkg.Pkgbase, waitingDir, name)
			staged.kept[reason] += len(row.files) + len(debug)
			continue
		}
		refusal := cmp.Or(row.refusal, row.unvouched())
		if refusal == "" {
			dests := destinations(row.files, repoDir)
			maps.Copy(dests, destinations(debug, debugDir))
			refusal, err = publishFiles(dests, row.dbPkg.Pkgbase, march)
			if errors.Is(err, pkgfile.ErrNoVerdict) {
				log.Errorf("[MOVE] %s->%s cannot be checked, leaving in %s: %v", fullRepo, row.dbPkg.Pkgbase, waitingDir, err)
				staged.kept[keptReasonUnchecked] += len(dests)
				continue
			}
			if err != nil {
				return nil, 0, err
			}
		}
		if refusal != "" {
			refuseStaged(ctx, fullRepo, row.dbPkg.Pkgbase, refusal, append(debug, row.files...))
			continue
		}

		for _, file := range debug {
			discardPackage(file)
		}
		debugPkgs += len(debug)
		for _, file := range row.files {
			toAdd = append(toAdd, &ProtoPackage{
				DBPackage:  row.dbPkg,
				PkgFiles:   []string{filepath.Join(repoDir, filepath.Base(file))},
				Version:    pkgfile.Package(file).Version(),
				March:      march,
				stagedFile: file,
			})
		}
	}

	// debug packages whose row has nothing else to publish
	for base, files := range staged.debug {
		refusal, err := publishFiles(destinations(files, debugDir), base, march)
		if errors.Is(err, pkgfile.ErrNoVerdict) {
			log.Errorf("[MOVE] %s->%s debug package cannot be checked, leaving in %s: %v", fullRepo, base, waitingDir, err)
			staged.kept[keptReasonUnchecked] += len(files)
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if refusal != "" {
			// the packages are published or still staged, so there is nothing to
			// queue again
			log.Errorf("[MOVE] %s->%s dropping its debug package: %s", fullRepo, base, refusal)
		} else {
			debugPkgs += len(files)
		}
		for _, file := range files {
			discardPackage(file)
		}
	}
	return toAdd, debugPkgs, nil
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
