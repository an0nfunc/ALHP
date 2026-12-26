package upstream

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// ErrInvalidMeta marks upstream metadata rejected by CheckMetaName. Callers
// must map it to ErrorNotEligible: a malformed new version says nothing about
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
// in, like extra-testing-x86_64.
func StateFileMeta(stateFile string) (repo string, subRepo *string, arch string, err error) {
	nameSplit := strings.Split(filepath.Base(filepath.Dir(stateFile)), "-")
	if len(nameSplit) < 2 {
		err = errors.New("error getting metainfo")
		return
	}

	repo = nameSplit[0]
	if len(nameSplit) == 3 {
		subRepo = &nameSplit[1]
		arch = nameSplit[2]
	} else {
		arch = nameSplit[1]
	}
	return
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
	// "." and ".." would escape or alias the directory they name
	if strings.Trim(value, ".") == "" {
		return fmt.Errorf("refusing %s %q: %w", kind, value, ErrInvalidMeta)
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
