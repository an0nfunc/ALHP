// Package makepkgconf writes the makepkg.conf of each feature level.
package makepkgconf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/glob"
)

const (
	// DevtoolsConf and the drop-ins in makepkgConfExt are the devtools defaults ours
	// start from.
	DevtoolsConf   = "/usr/share/devtools/makepkg.conf.d/x86_64.conf"
	makepkgConfExt = "/usr/share/devtools/makepkg.conf.d/x86_64.conf.d"
	// Dir holds the generated files, below the work dir.
	Dir = "makepkg"
	// File is the file name for builds with LTO, to be formatted with the march.
	File = "makepkg-%s.conf"
	// FileNoLTO is the same for builds without LTO.
	FileNoLTO = "makepkg-%s-non-lto.conf"
	// FlagsFile says what to change in devtools' defaults.
	FlagsFile = "flags.yaml"
)

var (
	reVar      = regexp.MustCompile(`(?mU)^#?[^\S\r\n]*(\w+)[^\S\r\n]*=[^\S\r\n]*([("])([^)"]*)([)"])[^\S\r\n]*$`)
	reEnvClean = regexp.MustCompile(`(?m) ([\s\\]+) `)
)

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
					replaceFlag(res, flag, replaceStringsFromMap(s, replaceMap))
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

// Write writes the makepkg.conf files march is built with, one with LTO
// and one without, to Dir in workDir.
//
//goland:noinspection SpellCheckingInspection
func Write(workDir, march string, makej int, flags map[string]any) error {
	lMakepkg := filepath.Join(workDir, Dir, fmt.Sprintf(File, march))
	lMakepkgLTO := filepath.Join(workDir, Dir, fmt.Sprintf(FileNoLTO, march))

	err := os.MkdirAll(filepath.Join(workDir, Dir), 0o755)
	if err != nil {
		return err
	}
	t, err := os.ReadFile(DevtoolsConf)
	if err != nil {
		return err
	}
	makepkgStrBuilder := new(strings.Builder)
	makepkgStrBuilder.Write(t)

	// read makepkg conf.d: the drop-ins devtools pairs with DevtoolsConf, not the
	// host's pacman-owned /etc/makepkg.conf.d, which can differ (e.g. rust.conf)
	makepkgConfExt, err := glob.Glob(filepath.Join(makepkgConfExt, "*.conf"))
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

func replaceFlag[T comparable](arr []T, replace, with T) []T {
	for i, v := range arr {
		if v == replace {
			arr[i] = with
		}
	}

	return arr
}
