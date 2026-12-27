package builder

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Jguer/go-alpm/v2"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/repodb"
)

// repoDBHK compares a repo's pacman db against the package files on disk.
// Nothing else does: the loops in housekeeping compare files against db_packages
// rows, and repoVersion reads the version off the filename, so a db entry pointing at
// a deleted file (404 for clients) or a package on disk the db never learned
// about (invisible to clients) passes every existing check.
func repoDBHK(ctx context.Context, fullRepo string, onDisk []string) error {
	repoDir := filepath.Join(conf.Basedir.Repo, fullRepo, "os", conf.Arch)
	if _, err := os.Stat(repoDBPath(fullRepo)); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	entries, err := readRepoListing(ctx, fullRepo)
	if err != nil {
		return err
	}
	listed := make(map[string]repodb.Entry, len(entries))
	for _, entry := range entries {
		listed[entry.Name] = entry
	}
	if len(listed) == 0 && len(onDisk) == 0 {
		return nil
	}
	// guard both directions: an unreadable db makes every package look
	// unlisted, an empty file list makes every entry look orphaned
	if len(listed) == 0 || len(onDisk) == 0 {
		log.Warningf("[HK/%s] skipping repo-db check: %d db entries, %d packages on disk",
			fullRepo, len(listed), len(onDisk))
		return nil
	}

	diskFiles := make(map[string]int64, len(onDisk))
	diskByName := make(map[string]string, len(onDisk))
	for _, path := range onDisk {
		if filepath.Dir(path) != repoDir {
			continue
		}
		diskFiles[filepath.Base(path)] = fileSize(path)
		name := pkgfile.Package(path).Name()
		// paccache can leave more than one version behind, keep the newest
		if prev, ok := diskByName[name]; !ok ||
			alpm.VerCmp(pkgfile.Package(path).Version(), pkgfile.Package(prev).Version()) > 0 {
			diskByName[name] = path
		}
	}

	fix, orphans := diffRepoDB(fullRepo, listed, diskFiles, diskByName)

	// a correct db never disagrees with disk at scale, so a large delta means our
	// own view is wrong (mid-move, partial mount) rather than the db. Bounds the
	// orphan removals only: a re-add cannot lose anything, and neither can the
	// removal paired with it, since the file is on disk and the add follows.
	if tooMany(len(orphans), len(listed)) {
		log.Errorf("[HK/%s] repo-db check wants to drop %d of %d entries, refusing",
			fullRepo, len(orphans), len(listed))
		fix.remove = slices.DeleteFunc(fix.remove, func(name string) bool {
			return slices.Contains(orphans, name)
		})
		orphans = nil
	}

	// the db read and the file list were sampled a moment apart, so re-check the
	// removals that a missing file justified. The removals paired with a re-add
	// are exempt: a file existing is their precondition, not a contradiction.
	fix.remove = slices.DeleteFunc(fix.remove, func(name string) bool {
		if !slices.Contains(orphans, name) {
			return false
		}
		matches, err := filepath.Glob(filepath.Join(repoDir, name+"-*.pkg.tar.zst"))
		if err != nil {
			return true
		}
		// the glob is a prefix match, so an unrelated split package can match:
		// only a file whose pkgname is this one counts
		return slices.ContainsFunc(matches, func(match string) bool {
			return pkgfile.Package(match).Name() == name
		})
	})

	dropUnchecked(ctx, fullRepo, &fix)

	if len(fix.readd) > 0 || len(fix.remove) > 0 {
		buildManager.repoFix[fullRepo] <- fix
	}
	return nil
}

// sizeUnknown stands for the size of a file that could not be read. It matches every
// entry, since that says nothing about the entry.
const sizeUnknown = -1

func fileSize(path string) int64 {
	stat, err := os.Stat(path)
	if err != nil {
		log.Warningf("[HK] unable to read the size of %s: %v", path, err)
		return sizeUnknown
	}
	return stat.Size()
}

// dropUnchecked takes every re-add out of fix whose file fails the check a publish
// makes, or cannot be checked, together with the removal paired with it, so the
// database entry stays as it is.
func dropUnchecked(ctx context.Context, fullRepo string, fix *repoDBFix) {
	fix.readd = slices.DeleteFunc(fix.readd, func(path string) bool {
		pkg := pkgfile.Package(path)
		refusal, err := checkRepoFile(ctx, fullRepo, pkg)
		if err == nil && refusal == "" {
			return false
		}
		if err != nil {
			log.Warningf("[HK/%s] not re-adding %s, unable to check it: %v", fullRepo, filepath.Base(path), err)
		} else {
			log.Errorf("[HK/%s] not re-adding %s: %s", fullRepo, filepath.Base(path), refusal)
		}
		fix.remove = slices.DeleteFunc(fix.remove, func(name string) bool { return name == pkg.Name() })
		return true
	})
}

// checkRepoFile is checkSigned against the row that owns pkg.
func checkRepoFile(ctx context.Context, fullRepo string, pkg pkgfile.Package) (refusal string, err error) {
	repo, march := repodb.SplitRepo(fullRepo)
	row, err := pkg.DBPackageIsolated(ctx, march, repo, db)
	if ent.IsNotSingular(err) {
		row, err = pkgfile.ResolveOwner(ctx, pkg, march, repo, db)
	}
	if err != nil {
		return "", err
	}
	return checkSigned(pkg, row.Pkgbase, march)
}

// diffRepoDB works out how to bring a repo db back in line with the packages on
// disk. Split out from repoDBHK so the decision logic is testable without a
// repo, a db or the worker channels.
//
// An entry with another size than its file is about other content, which pacman
// refuses to install, so it counts as listing another file.
//
// orphans are the removals justified by no package file existing for that
// pkgname, as opposed to the ones paired with a re-add. Only those are worth
// re-checking against the directory, since a file appearing is what would
// invalidate them.
func diffRepoDB(fullRepo string, listed map[string]repodb.Entry, diskFiles map[string]int64,
	diskByName map[string]string,
) (fix repoDBFix, orphans []string) {
	// a re-add whose pkgname the db already lists has to be paired with a
	// removal: repo-add is invoked with -n (skip if pkgname-pkgver is already
	// there) and -p (skip a downgrade), either of which would silently ignore
	// the file. repoWorker runs the removals first, so the add then lands.
	queued := make(map[string]struct{})
	readd := func(name, path string) {
		// both loops below can reach the same package
		if _, dup := queued[name]; dup {
			return
		}
		queued[name] = struct{}{}
		fix.readd = append(fix.readd, path)
		if _, stale := listed[name]; stale {
			fix.remove = append(fix.remove, name)
		}
	}

	for name, entry := range listed {
		filename, fault := entry.Filename, "missing"
		if size, ok := diskFiles[filename]; ok {
			if size == sizeUnknown || size == entry.Size {
				continue
			}
			fault = fmt.Sprintf("another size (%d, not %d) of", entry.Size, size)
		}
		path, ok := diskByName[name]
		if !ok {
			log.Infof("[HK] %s->%s db lists %s %s with no package on disk, dropping entry",
				fullRepo, name, fault, filename)
			fix.remove = append(fix.remove, name)
			orphans = append(orphans, name)
			continue
		}
		log.Infof("[HK] %s->%s db lists %s %s, re-adding %s", fullRepo, name,
			fault, filename, filepath.Base(path))
		readd(name, path)
	}

	for name, path := range diskByName {
		entry, ok := listed[name]
		if !ok {
			log.Infof("[HK] %s->%s on disk but absent from db, adding %s", fullRepo, name,
				filepath.Base(path))
			readd(name, path)
			continue
		}
		// the db lists an older version whose file still exists, which a
		// partially applied repo-add leaves behind
		if alpm.VerCmp(pkgfile.Package(path).Version(), pkgfile.Package(entry.Filename).Version()) > 0 {
			log.Infof("[HK] %s->%s db lists %s but %s is newer, re-adding", fullRepo, name,
				entry.Filename, filepath.Base(path))
			readd(name, path)
		}
	}

	return fix, orphans
}

// maxDBFixFraction bounds how much of a repo one check may drop, as 1/n.
const maxDBFixFraction = 10

// tooMany reports whether n of total is more than one check may drop.
func tooMany(n, total int) bool {
	return n > max(1, total/maxDBFixFraction)
}

// readRepoListing lists the entries of a repo database. A database that does
// not exist yet lists nothing, but one that exists and cannot be read is an
// error, so a corrupt database never passes for an empty one. Extracting alone
// cannot tell the two apart: bsdtar answers a corrupt file the way it answers an
// empty archive, and lists a zero-byte file as an empty archive.
func readRepoListing(ctx context.Context, fullRepo string) ([]repodb.Entry, error) {
	dbFile := repoDBPath(fullRepo)
	if _, err := os.Stat(dbFile); os.IsNotExist(err) {
		return nil, nil
	}
	members, err := archiveMembers(ctx, dbFile)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(members, func(m string) bool { return strings.HasSuffix(m, "/desc") }) {
		return nil, nil
	}

	out, err := exec.CommandContext(ctx, "bsdtar", "-xOf", dbFile, "*/desc").Output()
	if err != nil {
		return nil, fmt.Errorf("error reading %s: %w", dbFile, err)
	}
	return repodb.Parse(string(out), fullRepo), nil
}

// archiveMembers lists the members of the archive at dbFile. That reads it to the
// end, so an archive that was cut off is an error.
func archiveMembers(ctx context.Context, dbFile string) ([]string, error) {
	stat, err := os.Stat(dbFile)
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() == 0 {
		return nil, fmt.Errorf("%s is not a readable database", dbFile)
	}

	members, err := exec.CommandContext(ctx, "bsdtar", "-tf", dbFile).Output()
	if err != nil {
		return nil, fmt.Errorf("error listing %s: %w", dbFile, err)
	}
	return strings.Split(string(members), "\n"), nil
}

// readMarchListing lists every repo of one march by pkgbase. One unreadable
// database makes the whole march unreadable, because a member it would have
// listed would otherwise count as absent.
func readMarchListing(ctx context.Context, march string) (repodb.Listing, error) {
	listing := make(repodb.Listing)
	for _, repo := range conf.Repos {
		pkgs, err := readRepoListing(ctx, repo+"-"+march)
		if err != nil {
			return nil, err
		}
		for _, p := range pkgs {
			listing[p.Base] = append(listing[p.Base], p)
		}
	}
	return listing, nil
}
