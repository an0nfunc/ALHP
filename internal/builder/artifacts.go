package builder

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
)

// builtPackages returns the packages the build left in dir. The build can write
// anything there, and everything returned gets signed, so each of them has to be a
// package of this pkgbase at the version being built, and no pkgname may be missing.
//
// A package file of any other name or version is left out rather than refused:
// makepkg downloads sources into the same directory, and a source can be one.
func (p *ProtoPackage) builtPackages(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.pkg.tar.zst"))
	if err != nil {
		return nil, fmt.Errorf("error scanning builddir for artifacts: %w", err)
	}

	pkgnames := packages2slice(p.Srcinfo.Packages)
	names := append(slices.Clone(pkgnames), p.Pkgbase+pkgfile.DebugSuffix)
	built := make([]string, 0, len(files))
	var skipped []string
	for _, file := range files {
		pkg := pkgfile.Package(file)
		if !pkgfile.FileName.MatchString(filepath.Base(file)) || !slices.Contains(names, pkg.Name()) || pkg.Version() != p.Version {
			log.Warningf("[P] %s->%s->%s left %q behind, not publishing it",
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
	if missing := missingNames(built, pkgnames); len(missing) > 0 {
		return nil, fmt.Errorf("no package built for %s", strings.Join(missing, ", "))
	}

	return built, nil
}

// missingNames returns the names that none of files is a package of.
func missingNames(files, names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		return slices.ContainsFunc(files, func(file string) bool { return pkgfile.Package(file).Name() == name })
	})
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

	return checkPkginfo(pkg, p.Pkgbase, p.March)
}

// checkPkginfo refuses pkg unless its .PKGINFO names pkgbase and the pkgname,
// version and arch of its file name. The packager must not name another level than
// march. It need not name march itself, since flags.yaml sets it freely.
func checkPkginfo(pkg pkgfile.Package, pkgbase, march string) error {
	values, err := pkg.StrictPkginfo()
	if err != nil {
		return err
	}
	for key, want := range map[string]string{"pkgname": pkg.Name(), "pkgbase": pkgbase, "pkgver": pkg.Version(), "arch": *pkg.Arch()} {
		if got := values[key]; !slices.Equal(got, []string{want}) {
			return fmt.Errorf("%s in %s is %q, expected %q", key, pkgfile.PkginfoName, got, want)
		}
	}
	for _, packager := range values["packager"] {
		for _, word := range strings.FieldsFunc(packager, notInLevel) {
			if word != march && slices.Contains(conf.March, word) {
				return fmt.Errorf("built for %s, not for %s", word, march)
			}
		}
	}

	return nil
}

// notInLevel reports whether r cannot be part of a level's name.
func notInLevel(r rune) bool {
	return r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

// checkSigned returns why pkg must not be published as a package of pkgbase built
// for march, "" when it may. An error means the check could not run and says nothing
// about the package.
func checkSigned(pkg pkgfile.Package, pkgbase, march string) (refusal string, err error) {
	valid, err := pkg.HasValidSignature()
	if err != nil {
		return "", err
	}
	if !valid {
		return "no valid signature", nil
	}
	if err := checkPkginfo(pkg, pkgbase, march); noVerdict(err) {
		return "", err
	} else if err != nil {
		return err.Error(), nil //nolint:nilerr // it is the verdict
	}
	return "", nil
}
