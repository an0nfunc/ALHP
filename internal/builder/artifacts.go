package builder

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
)

// builtPackages returns the packages the build left in dir. The build can write
// anything there, and everything returned gets signed, so each of them has to be a
// package of this pkgbase at the version being built.
//
// A package file of any other name or version is left out rather than refused:
// makepkg downloads sources into the same directory, and a source can be one.
func (p *ProtoPackage) builtPackages(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.pkg.tar.zst"))
	if err != nil {
		return nil, fmt.Errorf("error scanning builddir for artifacts: %w", err)
	}

	names := append(packages2slice(p.Srcinfo.Packages), p.Pkgbase+pkgfile.DebugSuffix)
	built := make([]string, 0, len(files))
	var skipped []string
	for _, file := range files {
		pkg := pkgfile.Package(file)
		if !slices.Contains(names, pkg.Name()) || pkg.Version() != p.Version {
			log.Warningf("[P] %s->%s->%s left %s behind, not publishing it",
				p.FullRepo, p.Pkgbase, p.Version, filepath.Base(file))
			skipped = append(skipped, filepath.Base(file))
			continue
		}
		if err := p.checkBuiltPackage(pkg); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(file), err)
		}
		built = append(built, file)
	}
	if len(built) == 0 {
		if len(skipped) > 0 {
			return nil, fmt.Errorf("no build-artifacts found for %s, only %s", p.Version, strings.Join(skipped, ", "))
		}
		return nil, errors.New("no build-artifacts found")
	}

	return built, nil
}

// checkBuiltPackage refuses pkg unless its .PKGINFO, which is what repo-add reads,
// matches its file name and this build.
func (p *ProtoPackage) checkBuiltPackage(pkg pkgfile.Package) error {
	stat, err := os.Lstat(string(pkg))
	if err != nil {
		return err
	}
	if !stat.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if _, err := os.Lstat(string(pkg) + ".sig"); !os.IsNotExist(err) {
		return errors.New("has a signature we did not make")
	}

	values, err := pkg.PkginfoValues("pkgname", "pkgbase", "pkgver")
	if err != nil {
		return err
	}
	for key, want := range map[string]string{"pkgname": pkg.Name(), "pkgbase": p.Pkgbase, "pkgver": p.Version} {
		if got := values[key]; !slices.Equal(got, []string{want}) {
			return fmt.Errorf("%s in %s is %q, expected %q", key, pkgfile.PkginfoName, got, want)
		}
	}

	return nil
}
