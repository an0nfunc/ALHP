package builder

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
)

// logFile is a failure log, named after its pkgbase, in a level's log directory.
type logFile struct {
	path, pkgbase, march string
}

// logFiles lists l's failure logs in the configured marches. Nothing below a
// march directory is read, so stable never sees a level's logs.
func logFiles(l *level) ([]logFile, error) {
	var files []logFile
	for _, march := range conf.March {
		paths, err := filepath.Glob(filepath.Join(l.logDir(march), "*.log"))
		if err != nil {
			return nil, err
		}
		for _, path := range paths {
			files = append(files, logFile{path: path, pkgbase: strings.TrimSuffix(filepath.Base(path), ".log"), march: march})
		}
	}
	return files, nil
}

func logHK(ctx context.Context) error {
	// check if package for log exists and if error can be fixed by rebuild
	files, err := logFiles(nil)
	if err != nil {
		return err
	}

	for _, file := range files {
		pkg := ProtoPackage{
			Pkgbase: file.pkgbase,
			March:   file.march,
		}

		if exists, err := pkg.exists(ctx); err != nil {
			return err
		} else if !exists {
			_ = os.Remove(file.path)
			continue
		}

		pkgSkipped, err := db.DBPackage.Query().Where(
			dbpackage.Pkgbase(pkg.Pkgbase),
			dbpackage.March(pkg.March),
			dbpackage.StatusEQ(dbpackage.StatusSkipped),
		).Exist(ctx)
		if err != nil {
			return err
		}

		if pkgSkipped {
			_ = os.Remove(file.path)
			continue
		}

		logContent, err := os.ReadFile(file.path)
		if err != nil {
			return err
		}
		sLogContent := string(logContent)

		if rePortError.MatchString(sLogContent) || reSigError.MatchString(sLogContent) || reDownloadError.MatchString(sLogContent) ||
			reDownloadError2.MatchString(sLogContent) {
			rows, err := db.DBPackage.Update().Where(dbpackage.Pkgbase(pkg.Pkgbase), dbpackage.March(pkg.March),
				dbpackage.StatusEQ(dbpackage.StatusFailed),
				// a build we killed leaves a log truncated mid-stream, which can match
				// one of these patterns by accident; requeueing it just rebuilds the hang
				dbpackage.SkipReasonNotIn(killSkipReasons...),
			).ClearTagRev().SetStatus(dbpackage.StatusQueued).Save(ctx)
			if err != nil {
				return err
			}

			if rows > 0 {
				log.Infof("[HK/%s/%s] fixable build-error detected, requeueing package (%d)", pkg.March, pkg.Pkgbase, rows)
			}
		} else if reLdError.MatchString(sLogContent) || reRustLTOError.MatchString(sLogContent) {
			rows, err := db.DBPackage.Update().Where(
				dbpackage.Pkgbase(pkg.Pkgbase),
				dbpackage.March(pkg.March),
				dbpackage.StatusEQ(dbpackage.StatusFailed),
				dbpackage.LtoNotIn(dbpackage.LtoAutoDisabled, dbpackage.LtoDisabled),
				dbpackage.SkipReasonNotIn(killSkipReasons...),
			).ClearTagRev().SetStatus(dbpackage.StatusQueued).SetLto(dbpackage.LtoAutoDisabled).Save(ctx)
			if err != nil {
				return err
			}

			if rows > 0 {
				log.Infof("[HK/%s/%s] fixable build-error detected (linker-error), requeueing package (%d)", pkg.March, pkg.Pkgbase, rows)
			}
		}
	}
	return nil
}

// keepLevelLog reports whether a level log is still wanted: only a failed build
// explains one.
func keepLevelLog(rows []*ent.DBPackage) bool {
	return slices.ContainsFunc(rows, func(row *ent.DBPackage) bool { return row.Status == dbpackage.StatusFailed })
}

// levelLogHK deletes l's logs whose build no longer fails there. It has no
// requeue arm: build() already requeues on the errors logHK matches before it
// writes a log, for a pre-build as for stable.
func levelLogHK(ctx context.Context, l *level) error {
	files, err := logFiles(l)
	if err != nil {
		return err
	}
	for _, file := range files {
		rows, err := l.client().DBPackage.Query().Where(dbpackage.Pkgbase(file.pkgbase), dbpackage.March(file.march)).All(ctx)
		if err != nil {
			return err
		}
		if keepLevelLog(rows) {
			continue
		}
		log.Debugf("[PB] %s->%s deleting %s log, the build no longer fails", file.march, file.pkgbase, l)
		if err := os.Remove(file.path); err != nil && !os.IsNotExist(err) {
			log.Warningf("[PB] unable to delete %s: %v", file.path, err)
		}
	}
	return nil
}

func debugHK() {
	for _, march := range conf.March {
		if _, err := os.Stat(filepath.Join(conf.Basedir.Debug, march)); err == nil {
			log.Debugf("[DHK/%s] start cleanup debug packages", march)
			cleanCmd := exec.Command("paccache", "-rc", filepath.Join(conf.Basedir.Debug, march), "-k", "1") //nolint:gosec
			res, err := cleanCmd.CombinedOutput()
			if err != nil {
				log.Warningf("[DHK/%s] cleanup debug packages failed: %v (%s)", march, err, string(res))
			}
		}
	}
}

// removeLevelLog deletes pkgbase's log in dir. The pkgbase comes from the
// database, so the delete goes through a root that cannot leave dir.
func removeLevelLog(dir, pkgbase string) error {
	root, err := os.OpenRoot(dir)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(pkgbase + ".log"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
