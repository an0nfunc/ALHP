package builder

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Jguer/go-alpm/v2"
	"github.com/Morganamilo/go-srcinfo"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/glob"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// errNoSyncDBs reports a handle without sync databases, which finds no package.
var errNoSyncDBs = errors.New("no sync databases")

func syncDBs(h *alpm.Handle) (alpm.IDBList, error) { //nolint:ireturn
	dbs, err := h.SyncDBs()
	if err != nil {
		return nil, err
	}
	if len(dbs.Slice()) == 0 {
		return nil, errNoSyncDBs
	}
	return dbs, nil
}

// isAvailable reports whether h's repos carry p where its state file says. An error
// is no answer, which must not pass for a package that left Arch.
func (p *ProtoPackage) isAvailable(ctx context.Context, h *alpm.Handle) (bool, error) {
	dbs, err := syncDBs(h)
	if err != nil {
		return false, err
	}

	buildManager.alpmMutex.Lock()
	defer buildManager.alpmMutex.Unlock()

	var pkg alpm.IPackage
	switch {
	case p.Srcinfo != nil:
		pkg, err = dbs.FindSatisfier(p.Srcinfo.Packages[0].Pkgname)
	case p.DBPackage != nil && len(p.DBPackage.Packages) > 0:
		pkg, err = dbs.FindSatisfier(p.DBPackage.Packages[0])
	default:
		splitPkgs, sErr := p.siftPackages(ctx)
		if sErr != nil {
			return false, sErr
		}
		if len(splitPkgs) == 0 {
			log.Debugf("pacsift found nothing for %s", p.Pkgbase)
			return false, nil
		}

		if p.DBPackage != nil {
			row, uErr := p.DBPackage.Update().SetPackages(splitPkgs).Save(ctx)
			if uErr != nil {
				return false, fmt.Errorf("error recording packages: %w", uErr)
			}
			p.DBPackage = row
		}
		p.sifted = splitPkgs
		pkg, err = dbs.FindSatisfier(splitPkgs[0])
	}
	if err != nil {
		log.Debugf("error resolving %s: %v", p.Pkgbase, err)
		return false, nil
	}

	if want := p.level.syncDBName(p.Repo.String()); pkg.DB().Name() != want || pkg.Base() != p.Pkgbase {
		log.Debugf("%s: repo (%s!=%s) or pkgbase (%s!=%s) does not match", p.Pkgbase, pkg.DB().Name(), want, pkg.Base(), p.Pkgbase)
		return false, nil
	}

	if p.Srcinfo != nil && (!Contains(p.Srcinfo.Arch, pkg.Architecture()) || p.Srcinfo.Pkgbase != pkg.Base()) {
		log.Debugf("%s: arch (%s!=%s) or pkgbase (%s!=%s) does not match", p.Pkgbase, p.Srcinfo.Arch[0],
			pkg.Architecture(), pkg.Base(), p.Pkgbase)
		return false, nil
	}

	p.SyncPkg = pkg
	return true, nil
}

// siftPackages asks pacsift for the pkgnames of p's pkgbase, none if the repo does
// not have it.
func (p *ProtoPackage) siftPackages(ctx context.Context) ([]string, error) {
	repo := p.level.syncDBName(p.Repo.String())
	res, err := exec.CommandContext(ctx, "unbuffer", "pacsift", "--exact", "--base="+p.Pkgbase, //nolint:gosec
		"--repo="+repo, "--sysroot="+filepath.Join(conf.Basedir.Work, p.level.chrootBase(), pristineChroot)).Output()
	if err != nil {
		return nil, fmt.Errorf("unable to run pacsift: %w (%s)", errors.Join(ctx.Err(), err), strings.TrimSpace(string(res)))
	}
	return parseSifted(string(res), repo)
}

// parseSifted reads pacsift's output, one "<repo>/<pkgname>" per line. pacsift exits
// zero whether it found something, found nothing or could not read its databases, and
// unbuffer mixes its messages into the output. So messages alone are an error.
func parseSifted(out, repo string) ([]string, error) {
	var names []string
	for line := range strings.SplitSeq(out, "\n") {
		name, ok := strings.CutPrefix(strings.TrimSpace(line), repo+"/")
		if ok && upstream.CheckMetaName("pkgname", name) == nil {
			names = append(names, name)
		}
	}
	if out = strings.TrimSpace(out); len(names) == 0 && out != "" {
		return nil, fmt.Errorf("pacsift gave no answer: %s", out)
	}
	return names, nil
}

func (p *ProtoPackage) GitVersion(h *alpm.Handle) (string, error) {
	if p.Pkgbase == "" {
		return "", errors.New("invalid arguments")
	}

	stateFiles, _ := glob.Glob(filepath.Join(conf.Basedir.Work, stateDir, "**/"+p.Pkgbase))

	fStateFiles := depStateFiles(stateFiles, p.level)

	if len(fStateFiles) > 1 {
		log.Infof("%s: multiple statefiles found, try resolving from mirror", p.Pkgbase)
		dbs, err := h.SyncDBs()
		if err != nil {
			return "", err
		}

		buildManager.alpmMutex.Lock()
		iPackage, err := dbs.FindSatisfier(p.Pkgbase)
		buildManager.alpmMutex.Unlock()
		if err != nil {
			return "", err
		}

		for _, stateFile := range fStateFiles {
			repo, subRepo, _, err := upstream.StateFileMeta(stateFile)
			if err != nil {
				continue
			}

			fileLevel := &level{}
			if subRepo != nil {
				fileLevel.name = *subRepo
			}
			if iPackage.DB().Name() == fileLevel.syncDBName(repo) {
				fStateFiles = []string{stateFile}
				break
			}
		}

		if len(fStateFiles) > 1 {
			return "", MultipleStateFilesError{fmt.Errorf("%s: multiple statefiles found: %s", p.Pkgbase, fStateFiles)}
		}
		log.Infof("%s: resolving successful: MirrorRepo=%s; statefile chosen: %s", p.Pkgbase, iPackage.DB().Name(), fStateFiles[0])
	} else if len(fStateFiles) == 0 {
		return "", fmt.Errorf("%s: no matching statefile found (searched: %s, canidates: %s)", p.Pkgbase,
			filepath.Join(conf.Basedir.Work, stateDir, "**/"+p.Pkgbase), stateFiles)
	}

	state, err := upstream.ReadState(fStateFiles[0])
	if err != nil {
		return "", fmt.Errorf("error reading state file: %w", err)
	}

	return state.PkgVer, nil
}

func (p *ProtoPackage) isMirrorLatest(h *alpm.Handle) (latest bool, foundPkg *alpm.Package, version string, err error) {
	allDepends := p.Srcinfo.Depends
	allDepends = append(allDepends, p.Srcinfo.MakeDepends...)
	// add gcc to dependents, since we can't know for sure if its in use
	// prevents issues like #111
	allDepends = append(allDepends, srcinfo.ArchString{
		Arch:  "x86_64",
		Value: "gcc",
	})

	return mirrorLatest(h, packages2slice(allDepends), p.March, p.level)
}

// mirrorLatest reports whether every dependency in deps is in h's sync DBs at
// the version the state files of level l expect, and if not, the first one that
// is behind with the version it waits for.
func mirrorLatest(h *alpm.Handle, deps []string, march string, l *level) (latest bool, foundPkg *alpm.Package, version string, err error) {
	dbs, err := h.SyncDBs()
	if err != nil {
		return false, nil, "", err
	}

	for _, dep := range deps {
		buildManager.alpmMutex.Lock()
		pkg, err := dbs.FindSatisfier(dep)
		buildManager.alpmMutex.Unlock()
		if err != nil {
			return false, nil, "", UnableToSatisfyError{err}
		}

		svn2gitVer, err := (&ProtoPackage{ //nolint:exhaustruct
			Pkgbase: pkg.Base(),
			March:   march,
			level:   l,
		}).GitVersion(h)
		if err != nil {
			return false, nil, "", err
		} else if svn2gitVer == "" {
			return false, nil, "", errors.New("no svn2git version")
		}

		if alpm.VerCmp(svn2gitVer, pkg.Version()) > 0 {
			switch v := pkg.(type) {
			case *alpm.Package:
				return false, v, svn2gitVer, nil
			default:
				return false, nil, "", fmt.Errorf("invalid package type: %T", pkg)
			}
		}
	}

	return true, nil, "", nil
}
