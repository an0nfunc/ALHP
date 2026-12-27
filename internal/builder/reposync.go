package builder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Jguer/go-alpm/v2"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/ent/predicate"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/releaseset"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
)

// repoChanBuffer sizes the per-repo worker channels.
const repoChanBuffer = 1000

// repoDBPath is the pacman db of a repo-march.
func repoDBPath(fullRepo string) string {
	return filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch, fullRepo) + ".db.tar.xz"
}

// staleDBLock reports whether the repo-add lock at path is left over: no
// process with the pid it records runs repo-add or repo-remove. procRoot is
// "/proc" outside tests. The command line is checked, not only the pid, since
// a pid recorded before a reboot can belong to anything now.
func staleDBLock(path, procRoot string) (bool, error) {
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(content)))
	if err != nil || pid <= 0 {
		return true, nil
	}
	cmdline, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	if os.IsNotExist(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	for arg := range strings.SplitSeq(string(cmdline), "\x00") {
		if base := filepath.Base(arg); base == "repo-add" || base == "repo-remove" {
			return false, nil
		}
	}
	return true, nil
}

// clearStaleDBLocks removes the stale lock of every <repo>-<march> database.
// A repo-add killed with SIGKILL, by the unit's TimeoutStopSec or any other
// hard stop, leaves its lock behind, and every later repo-add then fails on it.
func clearStaleDBLocks() {
	for _, march := range conf.March {
		for _, repo := range conf.Repos {
			lock := repoDBPath(repo+"-"+march) + ".lck"
			stale, err := staleDBLock(lock, "/proc")
			if err != nil {
				log.Errorf("unable to judge repo-add lock %s, leaving it: %v", lock, err)
				continue
			}
			if !stale {
				continue
			}
			if err := os.Remove(lock); err != nil && !os.IsNotExist(err) {
				log.Errorf("unable to remove stale repo-add lock %s: %v", lock, err)
				continue
			}
			log.Warningf("removed stale repo-add lock %s", lock)
		}
	}
}

// repoToolRunning reports whether a repo-add or repo-remove holds the lock of
// fullRepo's database, or whether that cannot be told.
func repoToolRunning(fullRepo string) bool {
	lock := repoDBPath(fullRepo) + ".lck"
	if _, err := os.Lstat(lock); os.IsNotExist(err) {
		return false
	}
	stale, err := staleDBLock(lock, "/proc")
	return err != nil || !stale
}

// removeDBTemps removes the .tmp files a killed repo-add left next to fullRepo's
// database. gpg refuses to overwrite a signature among them, and repo-add then
// publishes the database unsigned.
func removeDBTemps(fullRepo string) {
	if repoToolRunning(fullRepo) {
		return
	}
	temps, err := filepath.Glob(filepath.Join(filepath.Dir(repoDBPath(fullRepo)), ".tmp."+fullRepo+".*"))
	if err != nil {
		log.Warningf("[%s] unable to look for leftovers of repo-add: %v", fullRepo, err)
		return
	}
	for _, temp := range temps {
		if err := os.Remove(temp); err != nil && !os.IsNotExist(err) {
			log.Warningf("[%s] unable to remove leftover %s: %v", fullRepo, temp, err)
		}
	}
}

// announcer decides when lastupdate is written. The file is shared by all repos
// and has the mirrors copy every one of them, while each repo changes in a worker
// of its own, so a change waits until no repo has a database clients would refuse.
type announcer struct {
	mu sync.Mutex
	// held are the repos whose database is being changed or is broken: damaged, or
	// without a valid signature
	held map[string]struct{}
	// pending is set while a change is not announced yet
	pending bool
}

// hold keeps lastupdate from being written until release is called for fullRepo.
func (a *announcer) hold(fullRepo string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held == nil {
		a.held = make(map[string]struct{})
	}
	a.held[fullRepo] = struct{}{}
}

// release ends the hold of fullRepo and announces what waited for it.
func (a *announcer) release(fullRepo string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.held, fullRepo)
	a.announce()
}

// isHeld reports whether fullRepo's database is being changed or broken.
func (a *announcer) isHeld(fullRepo string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, held := a.held[fullRepo]
	return held
}

// changed announces a change, now or once no repo is held.
func (a *announcer) changed() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending = true
	a.announce()
}

// announce writes lastupdate if a change is pending and no repo is held. A write
// that fails leaves the change pending. Callers hold mu.
func (a *announcer) announce() {
	if !a.pending || len(a.held) > 0 {
		return
	}
	if err := updateLastUpdated(); err != nil {
		log.Warningf("error updating lastupdate: %v", err)
		return
	}
	a.pending = false
}

var errDamagedDB = errors.New("the database has to be repaired first")

// updateRepoDB runs tool, repo-add or repo-remove, with opts on fullRepo's
// database for targets, and reports whether the database changed. The caller
// announces the change once it is through with the package files. The database is
// checked whatever the exit code: repo-add exits 0 when signing or compressing
// failed, and one that was killed may have replaced an archive already.
func updateRepoDB(ctx context.Context, fullRepo, tool string, opts, targets []string) (changed bool, err error) {
	// repo-add can succeed on a damaged archive. It then keeps only the entries it
	// could read, and replaces the backups the repair needs
	if buildManager.announcer.isHeld(fullRepo) {
		checkRepoDB(ctx, fullRepo)
		if buildManager.announcer.isHeld(fullRepo) {
			return false, errDamagedDB
		}
	}

	dbFile := repoDBPath(fullRepo)
	removeDBTemps(fullRepo)
	before, beforeErr := os.Stat(dbFile)

	buildManager.announcer.hold(fullRepo)
	args := slices.Concat([]string{"-s", "-v", "-k", pkgfile.SigningKey()}, opts, []string{"--", dbFile}, targets)
	res, err := exec.CommandContext(ctx, tool, args...).CombinedOutput()
	log.Debug(string(res))
	if err != nil {
		err = fmt.Errorf("%w: %s", err, res)
	}
	checkRepoDB(ctx, fullRepo)

	// a change replaces the file, repo-add never writes into it
	after, afterErr := os.Stat(dbFile)
	return afterErr == nil && (beforeErr != nil || !os.SameFile(before, after)), err
}

// announceIf announces a change of a database if there was one.
func announceIf(changed bool) {
	if changed {
		buildManager.announcer.changed()
	}
}

// checkAllRepoDBs is checkRepoDB for every database. One that a running repo-add
// is about to replace is left to it.
func checkAllRepoDBs(ctx context.Context) {
	for _, march := range conf.March {
		for _, repo := range conf.Repos {
			fullRepo := repo + "-" + march
			if repoToolRunning(fullRepo) {
				continue
			}
			repoLockFile := lockRepoShared()
			checkRepoDB(ctx, fullRepo)
			unlockRepo(repoLockFile)
		}
	}
}

// checkRepoDB makes sure that the .db and .files archives of fullRepo can be read
// and have a valid signature, and signs those again that had none. While one of
// them is broken, no change of any repo is announced.
func checkRepoDB(ctx context.Context, fullRepo string) {
	fit := true
	for _, kind := range []string{".db", ".files"} {
		archive := filepath.Join(filepath.Dir(repoDBPath(fullRepo)), fullRepo+kind+".tar.xz")
		if err := ensureDBSigned(ctx, fullRepo, archive); err != nil {
			log.Errorf("[%s] clients would refuse %s, lastupdate is not written for any repo until it is repaired: %v",
				fullRepo, filepath.Base(archive), err)
			repoDBUnsigned.WithLabelValues(fullRepo).Inc()
			fit = false
		}
	}
	if fit {
		buildManager.announcer.release(fullRepo)
		return
	}
	buildManager.announcer.hold(fullRepo)
	// the repair has to be announced too. Setting it here also covers a restart,
	// which forgets what was pending
	buildManager.announcer.changed()
}

// ensureDBSigned signs archive again if it has no valid signature. A damaged archive
// is an error even with a valid signature, since repo-add also signs one that a full
// disk cut off. A signature that could not be read is left as it is.
func ensureDBSigned(ctx context.Context, fullRepo, archive string) error {
	if _, err := os.Stat(archive); os.IsNotExist(err) {
		return nil
	}
	if _, err := archiveMembers(ctx, archive); err != nil {
		return fmt.Errorf("archive damaged, to repair it rename repo-add's backups in %s, *.db.tar.xz.old, *.files.tar.xz.old "+
			"and the .old.sig of both, to their names without .old: %w", filepath.Dir(archive), err)
	}
	// a damaged signature can leave gpg without a verdict, and a new one settles it
	valid, err := pkgfile.Package(archive).HasValidSignature()
	if valid || err != nil && !errors.Is(err, pkgfile.ErrNoVerdict) {
		return err
	}

	temp := filepath.Join(filepath.Dir(archive), ".tmp."+filepath.Base(archive)+".sig")
	if err := os.Remove(temp); err != nil && !os.IsNotExist(err) {
		return err
	}
	defer func() { _ = os.Remove(temp) }()
	if err := pkgfile.Sign(archive, temp); err != nil {
		return err
	}
	if err := os.Rename(temp, archive+".sig"); err != nil {
		return err
	}
	// pacman asks for this name, and repo-add only links a signature it made
	link := strings.TrimSuffix(archive, ".tar.xz") + ".sig"
	if err := os.Symlink(filepath.Base(archive)+".sig", link); err != nil && !os.IsExist(err) {
		return err
	}

	valid, err = pkgfile.Package(archive).HasValidSignature()
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("still invalid after signing it again")
	}
	log.Warningf("[%s] %s had no valid signature, signed it again", fullRepo, filepath.Base(archive))
	return nil
}

// repoDBFix repairs a repo db that disagrees with the packages on disk.
// Routed through repoWorker so every repo-add/repo-remove for a repo stays
// serialized on one goroutine and cannot lose the db lock to a concurrent call.
type repoDBFix struct {
	// readd are package files present on disk that the db does not list.
	readd []string
	// remove are pkgnames the db lists with no package file behind them.
	remove []string
}

// repoAddRequest asks a repo worker to publish staged builds.
type repoAddRequest struct {
	pkgs []*ProtoPackage
	// done is closed once repo-add ran and the rows are written.
	done chan struct{}
}

// withdrawRequest asks a repo worker to withdraw old packages of release sets.
type withdrawRequest struct {
	entries []releaseset.Withdrawal
	// done is closed once the worker is through with the request, whatever the
	// outcome, so a pass can read the database afterwards.
	done chan struct{}
}

func (b *BuildManager) repoWorker(ctx context.Context, repo string) {
	// exec.CommandContext answers a cancellation with SIGKILL, which repo-add
	// cannot trap to remove its lock. Detached from ctx, a command finishes or
	// gets systemd's SIGTERM (KillMode=control-group), on which repo-add removes
	// its lock and leaves the database unmodified, which the worker handles like
	// any other failure. Requests left in the channels are dropped: housekeeping
	// and the startup pass find purges, fixes and withdrawals again, and repoDBHK
	// lists the copies of a dropped add at the next cycle, so the next publish
	// marks their rows.
	opCtx := context.WithoutCancel(ctx)
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case req := <-b.repoAdd[repo]:
			b.repoWG.Add(1)
			repoLockFile := lockRepoShared()
			b.addStaged(opCtx, repo, req)
			unlockRepo(repoLockFile)
			b.repoWG.Done()
		case fix := <-b.repoFix[repo]:
			b.repoWG.Add(1)
			repoLockFile := lockRepoShared()
			applyFix(opCtx, repo, fix)
			unlockRepo(repoLockFile)
			b.repoWG.Done()
		case req := <-b.repoWithdraw[repo]:
			b.repoWG.Add(1)
			repoLockFile := lockRepoShared()
			withdrawListed(opCtx, repo, req.entries)
			unlockRepo(repoLockFile)
			b.repoWG.Done()
			close(req.done)
		case pkgL := <-b.repoPurge[repo]:
			for _, pkg := range pkgL {
				if _, err := os.Stat(repoDBPath(pkg.FullRepo)); err != nil {
					continue
				}
				b.repoWG.Add(1)
				repoLockFile := lockRepoShared()
				purgePackage(opCtx, pkg)
				unlockRepo(repoLockFile)
				b.repoWG.Done()
			}
		}
	}
}

// applyFix brings the database of fullRepo in line with fix. An empty fix only
// checks it, which releases a repo that was repaired.
func applyFix(ctx context.Context, fullRepo string, fix repoDBFix) {
	if len(fix.remove) == 0 && len(fix.readd) == 0 {
		checkRepoDB(ctx, fullRepo)
		return
	}

	// a hold of its own over both commands, since updateRepoDB releases the repo
	// after the first, while the entries to add again are still missing
	fixing := "fix of " + fullRepo
	buildManager.announcer.hold(fixing)
	defer buildManager.announcer.release(fixing)

	var removed, added bool
	var err error
	if len(fix.remove) > 0 {
		if removed, err = updateRepoDB(ctx, fullRepo, "repo-remove", nil, fix.remove); err != nil {
			log.Warningf("[%s] error dropping stale db entries %v: %v", fullRepo, fix.remove, err)
		}
	}
	if len(fix.readd) > 0 {
		if added, err = updateRepoDB(ctx, fullRepo, "repo-add", addOpts, fix.readd); err != nil {
			log.Warningf("[%s] error re-adding %d package(s) to db: %v", fullRepo, len(fix.readd), err)
		}
	}
	announceIf(removed || added)
}

// addOpts keep repo-add from replacing an entry with the same or an older version.
var addOpts = []string{"-p", "-n"}

// purgePackage removes pkg from its repo. repo-remove removes all names or
// none, so the files and the row are only let go of once the database no longer
// lists any of them; until then the package stays published and whoever sent
// the purge acts again. Only what belongs to the pkgbase is touched: a stale row
// can still list a pkgname another pkgbase has since taken over. A file whose
// pkgbase cannot be read goes too unless an entry the purge does not own lists
// it, since repoDBHK would re-add it and fail its batch on it every cycle.
func purgePackage(ctx context.Context, pkg *ProtoPackage) {
	listing, err := readRepoListing(ctx, pkg.FullRepo)
	if err != nil {
		log.Warningf("[%s] not purging, database unreadable: %v", pkg.FullRepo, err)
		return
	}
	owned := purgeEntries(pkg, listing)

	files := slices.Clone(pkg.PkgFiles)
	var unreadable []string
	if base := purgeBase(pkg); base != "" {
		// read before repo-remove: files left behind once the database lets go of
		// them would be re-added by repoDBHK
		repoDir := filepath.Join(conf.Basedir.Repo, pkg.FullRepo, "os", conf.Arch)
		dirEntries, err := os.ReadDir(repoDir)
		if err != nil {
			log.Warningf("[%s] not purging, %s unreadable: %v", pkg.FullRepo, repoDir, err)
			return
		}
		entries := make([]string, 0, len(dirEntries))
		for _, e := range dirEntries {
			if !e.IsDir() {
				entries = append(entries, e.Name())
			}
		}
		// the carried files are checked too: housekeeping fills them by pkgname
		candidates := slices.DeleteFunc(files, func(file string) bool {
			_, err := os.Stat(file)
			return os.IsNotExist(err)
		})
		for _, name := range filesOf(entries, purgeNames(pkg, owned)) {
			candidates = append(candidates, filepath.Join(repoDir, name))
		}
		slices.Sort(candidates)
		files, unreadable = ownFiles(slices.Compact(candidates), base)
	}

	names := make([]string, 0, len(owned))
	for _, p := range owned {
		names = append(names, p.Name)
	}
	var changed bool
	if len(names) > 0 {
		if changed, err = updateRepoDB(ctx, pkg.FullRepo, "repo-remove", nil, names); err != nil {
			announceIf(changed)
			log.Warningf("[%s] repo-remove of %v failed, nothing purged: %v", pkg.FullRepo, names, err)
			return
		}
	}

	foreign := foreignFiles(listing, owned)
	for _, file := range unreadable {
		if _, listed := foreign[filepath.Base(file)]; listed {
			log.Warningf("[%s] leaving %s, its pkgbase cannot be read and another pkgbase's entry lists it",
				pkg.FullRepo, file)
			continue
		}
		log.Warningf("[%s] deleting %s, its pkgbase cannot be read and no other entry lists it", pkg.FullRepo, file)
		files = append(files, file)
	}
	for _, file := range files {
		for _, path := range []string{file, file + ".sig"} {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				log.Warningf("[%s] unable to delete purged %s: %v", pkg.FullRepo, path, err)
			}
		}
	}

	if pkg.DBPackage != nil {
		if err := pkg.DBPackage.Update().ClearRepoVersion().ClearTagRev().Exec(ctx); err != nil {
			log.Error(err)
		}
	}
	announceIf(changed)
}

// purgeBase returns the pkgbase a purge is about, the row's or else the
// request's own, and "" when the request only carries files.
func purgeBase(pkg *ProtoPackage) string {
	if pkg.DBPackage != nil {
		return pkg.DBPackage.Pkgbase
	}
	return pkg.Pkgbase
}

// purgeEntries returns the database entries the request owns: with a pkgbase
// every entry recorded under it, without one the entries of exactly the files
// it carries, so another version of the same pkgname is not touched.
func purgeEntries(pkg *ProtoPackage, listing []repodb.Entry) []repodb.Entry {
	base := purgeBase(pkg)
	var owned []repodb.Entry
	for _, p := range listing {
		if base != "" && p.Base == base ||
			base == "" && slices.ContainsFunc(pkg.PkgFiles, func(f string) bool { return filepath.Base(f) == p.Filename }) {
			owned = append(owned, p)
		}
	}
	return owned
}

// purgeNames returns the pkgnames whose files in the repo directory are
// candidates for deletion: those of the row, the srcinfo, the carried files and
// the owned entries, deduplicated and sorted.
func purgeNames(pkg *ProtoPackage, owned []repodb.Entry) []string {
	var names []string
	if pkg.DBPackage != nil {
		names = append(names, pkg.DBPackage.Packages...)
	}
	if pkg.Srcinfo != nil {
		for i := range pkg.Srcinfo.Packages {
			names = append(names, pkg.Srcinfo.Packages[i].Pkgname)
		}
	}
	for _, file := range pkg.PkgFiles {
		names = append(names, pkgfile.Package(file).Name())
	}
	for _, p := range owned {
		names = append(names, p.Name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// foreignFiles returns the file names listed by the entries of listing that the
// purge does not own.
func foreignFiles(listing, owned []repodb.Entry) map[string]struct{} {
	files := make(map[string]struct{})
	for _, p := range listing {
		if !slices.Contains(owned, p) {
			files[p.Filename] = struct{}{}
		}
	}
	return files
}

// ownFiles splits files by the pkgbase their own .PKGINFO records: those of
// pkgbase, and those that could not be read. A file of another pkgbase is in
// neither.
func ownFiles(files []string, pkgbase string) (own, unreadable []string) {
	for _, file := range files {
		base, err := pkgfile.Package(file).Pkgbase()
		switch {
		case err != nil:
			unreadable = append(unreadable, file)
		case base == pkgbase:
			own = append(own, file)
		}
	}
	return own, unreadable
}

// filesOf returns the package files in entries, file names of one repo
// directory, whose pkgname is one of names. Signatures are left out.
func filesOf(entries, names []string) []string {
	var files []string
	for _, entry := range entries {
		if strings.HasSuffix(entry, ".sig") {
			continue
		}
		if m := pkgfile.FileName.FindStringSubmatch(entry); len(m) > 1 && slices.Contains(names, m[1]) {
			files = append(files, entry)
		}
	}
	return files
}

// addStaged runs repo-add on the files of req and settles each by whether the
// database lists it afterwards, since repo-add skips some files with exit
// status 0 and adds nothing when one file fails. A superseded file is dropped;
// any other file not listed is taken back out of the repo, and its whole row stays
// staged for the next publish, which refuses a row that is not complete.
func (b *BuildManager) addStaged(ctx context.Context, fullRepo string, req repoAddRequest) {
	var toAdd []string
	for _, pkg := range req.pkgs {
		toAdd = append(toAdd, pkg.PkgFiles...)
	}

	changed, err := updateRepoDB(ctx, fullRepo, "repo-add", addOpts, toAdd)
	if err != nil {
		log.Errorf("[%s] repo-add of %d package(s) failed: %v", fullRepo, len(toAdd), err)
	}

	listing, err := readRepoListing(ctx, fullRepo)
	if err != nil {
		log.Errorf("[%s] database unreadable after repo-add, leaving %d package(s) staged: %v", fullRepo, len(toAdd), err)
		b.metrics.publishFailed.WithLabelValues(fullRepo).Add(float64(len(toAdd)))
		announceIf(changed)
		close(req.done)
		return
	}

	// settled before any file is deleted, since the size of the file counts
	outcomes := make(map[string]addOutcome, len(toAdd))
	waiting := make(map[*ent.DBPackage]struct{})
	for _, pkg := range req.pkgs {
		for _, file := range pkg.PkgFiles {
			outcomes[file] = settleAdded(listing, file)
			if outcomes[file] == addMissing {
				waiting[pkg.DBPackage] = struct{}{}
			}
		}
	}

	allListed := true
	for _, pkg := range req.pkgs {
		if _, waits := waiting[pkg.DBPackage]; !waits {
			discardStaged(pkg)
		}
		for _, file := range pkg.PkgFiles {
			switch outcomes[file] {
			case addListed:
			case addSuperseded:
				allListed = false
				log.Warningf("[%s] dropping %s, the database lists %s at the same or a newer version",
					fullRepo, filepath.Base(file), pkgfile.Package(file).Name())
				discardPackage(file)
			case addMissing:
				allListed = false
				log.Errorf("[%s] %s not added to the database, left staged for the next publish", fullRepo, filepath.Base(file))
				b.metrics.publishFailed.WithLabelValues(fullRepo).Inc()
				discardPackage(file)
			}
		}
	}

	rows := rowsListed(outcomes, req.pkgs)
	for _, pkg := range req.pkgs {
		if pkg.DBPackage == nil {
			continue
		}
		if _, ok := rows[pkg.DBPackage.ID]; !ok {
			continue
		}

		// without the tag: the state may have moved on since the build, which stored
		// its own, and the newer version would then never be built
		pkgUpd := pkg.DBPackage.Update().
			SetStatus(dbpackage.StatusLatest).
			ClearSkipReason().
			SetRepoVersion(pkg.Version)

		// makepkg names the debug package after the pkgbase, not a pkgname
		if _, err := os.Stat(filepath.Join(conf.Basedir.Debug, pkg.March,
			pkg.DBPackage.Pkgbase+"-debug-"+pkg.Version+"-"+conf.Arch+".pkg.tar.zst")); err == nil {
			pkgUpd = pkgUpd.SetDebugSymbols(dbpackage.DebugSymbolsAvailable)
		} else {
			pkgUpd = pkgUpd.SetDebugSymbols(dbpackage.DebugSymbolsNotAvailable)
		}
		if pkg.DBPackage, err = pkgUpd.Save(ctx); err != nil {
			log.Error(err)
		}
	}
	close(req.done)

	// paccache keeps the newest file of each pkgname, and while a file of this
	// batch is not listed that need not be the listed one
	if allListed {
		cmd := exec.CommandContext(ctx, "paccache", "-rc", filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch), "-k", "1") //nolint:gosec
		res, err := cmd.CombinedOutput()
		log.Debug(string(res))
		if err != nil {
			log.Warningf("error running paccache: %v", err)
		}
	}
	announceIf(changed)
}

// discardStaged removes the staged file a published package was copied from.
func discardStaged(pkg *ProtoPackage) {
	if pkg.stagedFile != "" {
		discardPackage(pkg.stagedFile)
	}
}

type addOutcome int

const (
	// addListed: the database lists this file, at the size it has
	addListed addOutcome = iota
	// addSuperseded: not listed, and its pkgname is listed at the same or a
	// newer version. repo-add skips such a file with exit status 0, -p below a newer
	// version and -n at the same one, so it can never be added.
	addSuperseded
	// addMissing: not listed for any other reason. Also an entry of another size:
	// repo-add keeps one of the same version, and clients refuse the file then
	addMissing
)

// settleAdded settles one published file against the listing read after
// repo-add.
func settleAdded(listing []repodb.Entry, repoFile string) addOutcome {
	name, version := pkgfile.Package(repoFile).Name(), pkgfile.Package(repoFile).Version()
	outcome := addMissing
	for _, p := range listing {
		if p.Filename == filepath.Base(repoFile) {
			// a size that cannot be read is no reason to take a listed file away
			if stat, err := os.Stat(repoFile); err == nil && stat.Size() != p.Size {
				return addMissing
			}
			return addListed
		}
		if p.Name == name && alpm.VerCmp(p.Version, version) >= 0 {
			outcome = addSuperseded
		}
	}
	return outcome
}

// rowsListed returns the rows, by DBPackage.ID, whose files of this batch are
// all listed. A split package can leave one file out of the database, and its
// row must then not claim the version.
func rowsListed(outcomes map[string]addOutcome, pkgs []*ProtoPackage) map[int]struct{} {
	complete := make(map[int]bool)
	for _, pkg := range pkgs {
		if pkg.DBPackage == nil {
			continue
		}
		id := pkg.DBPackage.ID
		if _, seen := complete[id]; !seen {
			complete[id] = true
		}
		for _, file := range pkg.PkgFiles {
			if outcomes[file] != addListed {
				complete[id] = false
			}
		}
	}

	rows := make(map[int]struct{})
	for id, ok := range complete {
		if ok {
			rows[id] = struct{}{}
		}
	}
	return rows
}

// withdrawnFiles names the package files and signatures of pkgs in repoDir by the
// %FILENAME% the database lists, which a name rebuilt from the version would
// miss for an epoch or an any-arch split package.
func withdrawnFiles(repoDir string, pkgs []repodb.Entry) []string {
	files := make([]string, 0, 2*len(pkgs))
	for _, p := range pkgs {
		file := filepath.Join(repoDir, filepath.Base(p.Filename))
		files = append(files, file, file+".sig")
	}
	return files
}

// withdrawListed removes from fullRepo the packages of entries that its database
// still lists at the classified version, and steps the rows of every pkgbase
// that is then no longer listed aside. It reads the database itself because a
// publish or another withdrawal may have changed it since the pass read it.
func withdrawListed(ctx context.Context, fullRepo string, entries []releaseset.Withdrawal) {
	listing, err := readRepoListing(ctx, fullRepo)
	if err != nil {
		log.Warningf("[RS/%s] not withdrawing, database unreadable: %v", fullRepo, err)
		return
	}

	var remove []repodb.Entry
	for _, e := range entries {
		remove = append(remove, releaseset.StillListed(listing, e)...)
	}
	if len(remove) > 0 {
		names := make([]string, 0, len(remove))
		for _, p := range remove {
			if !slices.Contains(names, p.Name) {
				names = append(names, p.Name)
			}
		}
		changed, err := updateRepoDB(ctx, fullRepo, "repo-remove", nil, names)
		if err != nil {
			announceIf(changed)
			log.Warningf("[RS/%s] repo-remove of %v failed, nothing withdrawn: %v", fullRepo, names, err)
			return
		}

		repoDir := filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch)
		for _, file := range withdrawnFiles(repoDir, remove) {
			if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
				log.Warningf("[RS/%s] unable to delete withdrawn %s: %v", fullRepo, file, err)
			}
		}
		announceIf(changed)

		if listing, err = readRepoListing(ctx, fullRepo); err != nil {
			log.Warningf("[RS/%s] database unreadable after withdrawing, rows left as they are: %v", fullRepo, err)
			return
		}
	}

	repo, march := repodb.SplitRepo(fullRepo)
	for _, e := range entries {
		if slices.ContainsFunc(listing, func(p repodb.Entry) bool { return p.Base == e.Pkgbase }) {
			continue
		}
		stepAside(ctx, repo, march, e.Pkgbase)
	}
}

// stepAside records on the rows of pkgbase that nothing of it is published any
// more. Only a latest row is requeued: a failed build stays failed, so it is not
// retried for the same version. A failed update leaves a latest row untouched,
// which housekeeping requeues once it finds its files missing.
func stepAside(ctx context.Context, repo dbpackage.Repository, march, pkgbase string) {
	rows := []predicate.DBPackage{dbpackage.Pkgbase(pkgbase), dbpackage.RepositoryEQ(repo), dbpackage.March(march)}
	err := db.DBPackage.Update().Where(append(slices.Clone(rows), dbpackage.StatusEQ(dbpackage.StatusLatest))...).
		SetStatus(dbpackage.StatusQueued).
		SetSkipReason(SkipReasonSteppedAside).
		ClearSonames().
		SetSonamesFiles(false).
		ClearRepoVersion().
		ClearTagRev().
		Exec(ctx)
	if err == nil {
		err = db.DBPackage.Update().Where(rows...).ClearRepoVersion().ClearTagRev().Exec(ctx)
	}
	if err != nil {
		log.Errorf("[RS] %s-%s->%s error updating rows after withdrawing: %v", repo, march, pkgbase, err)
	}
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
