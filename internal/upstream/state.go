package upstream

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Morganamilo/go-srcinfo"
)

// ErrInvalidMeta marks upstream metadata rejected by CheckMetaName or CheckSrcinfo.
// Callers must map it to ErrorNotEligible: a malformed new version says nothing about
// the package already published, and any other error purges that build.
var ErrInvalidMeta = errors.New("invalid package metadata")

// upstream metadata that ends up in filesystem paths and root-run command
// arguments; see CheckMetaName
var reValidMeta = regexp.MustCompile(`^[A-Za-z0-9._+:~@-]+$`)

// StateInfo is a state file: what Arch's state repository says about a pkgbase.
type StateInfo struct {
	Pkgbase string
	PkgVer  string
	TagVer  string
	// TagRev is the id of the annotated tag object, not of the commit it points to
	TagRev string
}

// StateFileMeta reads repo, sub-repo and arch from the directory a state file is
// in, like extra-testing-x86_64. Any other form is refused, since a directory of a
// new kind would otherwise be built as the stable repo.
func StateFileMeta(stateFile string) (repo string, subRepo *string, arch string, err error) {
	dir := filepath.Base(filepath.Dir(stateFile))
	parts := strings.Split(dir, "-")
	arch = parts[len(parts)-1]
	known := len(parts) == 2 || len(parts) == 3 && slices.Contains([]string{"testing", "staging", "unstable"}, parts[1])
	if !known || arch != "x86_64" && arch != "any" {
		return "", nil, "", fmt.Errorf("unknown kind of state directory %q", dir)
	}
	if len(parts) == 3 {
		subRepo = &parts[1]
	}
	return parts[0], subRepo, arch, nil
}

// ReadState reads the state file at path, which is named after its pkgbase. For a
// file that does not exist os.IsNotExist holds for the error.
func ReadState(path string) (*StateInfo, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	state, err := ParseState(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if state.Pkgbase != filepath.Base(path) {
		return nil, fmt.Errorf("%s is about pkgbase %s", path, state.Pkgbase)
	}
	return state, nil
}

// CheckMetaName rejects package metadata that must never reach a filesystem path
// or a command argument. Everything here is upstream-controlled: state files come
// from state.git and versions from a .SRCINFO fetched over HTTP, neither of which
// ALHP can vouch for. The build directory is named after these, and that name is
// passed to helpers that run as root, so the character set has to be constrained
// here rather than trusted downstream.
//
// The allowlist is deliberately narrower than makepkg's own lint, which rejects
// only whitespace, "/", ":", "-" and non-ASCII in pkgver.
func CheckMetaName(kind, value string) error {
	if value == "" {
		return fmt.Errorf("empty %s: %w", kind, ErrInvalidMeta)
	}
	if !reValidMeta.MatchString(value) {
		return fmt.Errorf("refusing %s %q: contains characters outside [A-Za-z0-9._+:~@-]: %w",
			kind, value, ErrInvalidMeta)
	}
	// a tool would read a leading "-" as an option, and "." and ".." name another
	// directory. No package name or version of Arch starts with either character
	if value[0] == '-' || value[0] == '.' {
		return fmt.Errorf("refusing %s %q: starts with %q: %w", kind, value, value[:1], ErrInvalidMeta)
	}

	return nil
}

// CheckSrcinfo refuses a .SRCINFO that is not about pkgbase or has a pkgname that
// must not reach a path or a command.
func CheckSrcinfo(info *srcinfo.Srcinfo, pkgbase string) error {
	if info.Pkgbase != pkgbase {
		return fmt.Errorf(".SRCINFO is about pkgbase %q, expected %s: %w", info.Pkgbase, pkgbase, ErrInvalidMeta)
	}
	if len(info.Packages) == 0 {
		return fmt.Errorf(".SRCINFO of %s has no package: %w", pkgbase, ErrInvalidMeta)
	}
	for i := range info.Packages {
		if err := CheckMetaName("pkgname", info.Packages[i].Pkgname); err != nil {
			return err
		}
	}

	return nil
}

// ParseState reads the content of a state file.
func ParseState(state string) (*StateInfo, error) {
	ss := strings.Split(state, " ")
	if len(ss) != 4 {
		return nil, errors.New("invalid state file")
	}

	si := &StateInfo{
		Pkgbase: ss[0],
		PkgVer:  ss[1],
		TagVer:  ss[2],
		TagRev:  strings.Trim(ss[3], "\n"),
	}

	for kind, value := range map[string]string{
		"pkgbase": si.Pkgbase, "pkgver": si.PkgVer, "tagver": si.TagVer, "tagrev": si.TagRev,
	} {
		if err := CheckMetaName(kind, value); err != nil {
			return nil, err
		}
	}

	return si, nil
}
