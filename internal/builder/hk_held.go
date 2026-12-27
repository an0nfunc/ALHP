package builder

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
)

// waitingMatches reports whether any staged artifact belongs to one of packages.
// Signatures are ignored: the caller globs only *.pkg.tar.zst, and a stray .sig
// alone is not a build we could publish.
func waitingMatches(files, packages []string) bool {
	for _, file := range files {
		if Contains(packages, pkgfile.Package(file).Name()) {
			return true
		}
	}
	return false
}

// packageFiles lists the names of the package files in dir. Not with filepath.Glob,
// which finds nothing in a directory it can't read.
func packageFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".pkg.tar.zst") {
			files = append(files, e.Name())
		}
	}
	return files, nil
}

// hasWaitingArtifacts reports whether the waiting dir still holds a build for this
// row, which means movePackagesLive has yet to publish it and it must be left alone.
func hasWaitingArtifacts(fullRepo string, dbPkg *ent.DBPackage) bool {
	files, err := packageFiles(filepath.Join(conf.Basedir.Work, waitingDir, fullRepo))
	if err != nil {
		// no evidence that the build is gone. Nor is a missing directory, since staging
		// creates it and nothing removes it
		log.Warningf("[HK] unable to read %s for %s: %v", waitingDir, fullRepo, err)
		return true
	}
	return waitingMatches(files, dbPkg.Packages)
}

// heldHK deletes held builds no repo wants any more and files no held build
// accounts for, and resets a built row whose files are not all there so its
// level can build it again.
func heldHK(ctx context.Context) error {
	for _, l := range levels {
		rows, err := l.entClient.DBPackage.Query().Where(dbpackage.StatusEQ(dbpackage.StatusBuilt)).All(ctx)
		if err != nil {
			return fmt.Errorf("error reading %s rows: %w", l, err)
		}
		for _, march := range conf.March {
			for _, repo := range conf.Repos {
				fullRepo := repo + "-" + march
				dirRows := slices.DeleteFunc(slices.Clone(rows), func(row *ent.DBPackage) bool {
					return row.Repository.String() != repo || row.March != march
				})
				if err := heldDirHK(ctx, l, fullRepo, dirRows); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// heldDirHK is heldHK for one held directory and the built rows staged in it.
func heldDirHK(ctx context.Context, l *level, fullRepo string, rows []*ent.DBPackage) error {
	files, _, err := heldDirFiles(l, fullRepo)
	if err != nil {
		return err
	}
	// one read per file: ownFiles per row would decompress every file once per row
	byBase := make(map[string][]string)
	// the package names of the files that can't be read
	var unreadable []string
	owned := make(map[string]struct{})
	for _, file := range files {
		if strings.HasSuffix(file, ".sig") {
			continue
		}
		base, err := pkgfile.Package(file).Pkgbase()
		if noVerdict(err) {
			// says nothing about the build, so neither it nor the row it may belong to is
			// judged in this pass
			log.Errorf("[PB] %s leaving a held package alone, it can't be read: %v", fullRepo, err)
			unreadable = append(unreadable, pkgfile.Package(file).Name())
			owned[file], owned[file+".sig"] = struct{}{}, struct{}{}
			continue
		}
		if err == nil {
			byBase[base] = append(byBase[base], file)
		}
	}

	var kept []*ent.DBPackage
	for _, row := range rows {
		if slices.ContainsFunc(unreadable, func(name string) bool { return slices.Contains(row.Packages, name) }) {
			continue
		}
		h := heldState{
			stableStateTag: stateTag(row.Repository.String()+"-"+conf.Arch, row.Pkgbase),
			stableRowTag:   stableRowTag(ctx, row),
		}
		if row.TagRev != nil {
			h.tag = *row.TagRev
		}
		for _, other := range levels {
			h.levelTags = append(h.levelTags, stateTag(other.stateDir(row.Repository.String()), row.Pkgbase))
		}
		if row.SkipReason == skipReasonLeft {
			h.missingSince = row.Updated
		}

		fate, reason := h.fate(time.Now(), prebuildKeep())
		switch {
		case fate == fateDrop:
			log.Infof("[PB] %s->%s dropping %s build of %s (%s)", fullRepo, row.Pkgbase, l, h.tag, reason)
			buildManager.dropHeld(ctx, heldRow{level: l, row: row}, byBase[row.Pkgbase], reason)
			continue
		case fate == fateMark:
			if err := row.Update().SetSkipReason(skipReasonLeft).SetUpdated(time.Now()).Exec(ctx); err != nil {
				return err
			}
		case !h.missingSince.IsZero() && h.present():
			if err := row.Update().ClearSkipReason().Exec(ctx); err != nil {
				return err
			}
		}
		kept = append(kept, row)
	}

	// every row's files, also those just dropped: they are gone and no orphans
	for _, row := range rows {
		for _, file := range byBase[row.Pkgbase] {
			owned[file], owned[file+".sig"] = struct{}{}, struct{}{}
		}
	}
	for _, file := range orphanHeld(files, owned) {
		log.Infof("[PB] %s deleting %s, no held build accounts for it", fullRepo, filepath.Base(file))
		if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
			log.Warningf("[PB] unable to delete %s: %v", file, err)
		}
	}

	_, sigs, err := heldDirFiles(l, fullRepo)
	if err != nil {
		return err
	}
	for _, row := range kept {
		if !heldComplete(byBase[row.Pkgbase], sigs, row.Packages) {
			log.Infof("[PB] %s->%s %s build incomplete, dropping it", fullRepo, row.Pkgbase, l)
			buildManager.dropHeld(ctx, heldRow{level: l, row: row}, byBase[row.Pkgbase], dropReasonUnusable)
		}
	}
	return nil
}
