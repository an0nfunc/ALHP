// Package repodb reads the databases of our own repositories.
package repodb

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
)

// SplitRepo splits a <repo>-<march> name into the keys of its rows. Repo
// names carry no dash, marches do.
func SplitRepo(fullRepo string) (repo dbpackage.Repository, march string) {
	r, march, _ := strings.Cut(fullRepo, "-")
	return dbpackage.Repository(r), march
}

// fields of a repo db desc entry that Files and Parse read
const (
	dbDescFilename = "%FILENAME%"
	dbDescName     = "%NAME%"
	dbDescBase     = "%BASE%"
	dbDescVersion  = "%VERSION%"
	dbDescSize     = "%CSIZE%"
)

// Files maps pkgname to the %FILENAME% the repo db advertises for it.
// Read via bsdtar since the db is tar.xz and the stdlib has no xz decoder.
func Files(ctx context.Context, dbFile string) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, "bsdtar", "-xOf", dbFile, "*/desc")
	out, err := cmd.Output()
	if err != nil {
		// an empty db has no members to match, which bsdtar reports as an error
		if cmd.ProcessState.ExitCode() == 1 && len(out) == 0 {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("error reading %s: %w", dbFile, err)
	}

	return parseRepoDBDesc(string(out)), nil
}

// parseRepoDBDesc pulls pkgname and %FILENAME% out of concatenated desc files.
func parseRepoDBDesc(out string) map[string]string {
	entries := make(map[string]string)
	var name, filename string
	flush := func() {
		if name != "" && filename != "" {
			entries[name] = filename
		}
		name, filename = "", ""
	}

	// every field is a %NAME% line followed by its value, so read ahead by one
	// instead of tracking which section we are in
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if i+1 >= len(lines) {
			break
		}
		switch line {
		case dbDescFilename:
			// the first field of every entry, so the previous one is complete
			flush()
			filename = lines[i+1]
		case dbDescName:
			name = lines[i+1]
		}
	}
	flush()

	return entries
}

// Parse reads the entries of concatenated desc files. An entry
// without %BASE% is its own pkgbase.
func Parse(out, fullRepo string) []Entry {
	var pkgs []Entry
	cur := Entry{FullRepo: fullRepo}
	flush := func() {
		if cur.Name != "" && cur.Filename != "" {
			if cur.Base == "" {
				cur.Base = cur.Name
			}
			pkgs = append(pkgs, cur)
		}
		cur = Entry{FullRepo: fullRepo}
	}

	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if i+1 >= len(lines) {
			break
		}
		switch line {
		case dbDescFilename:
			flush()
			cur.Filename = lines[i+1]
		case dbDescName:
			cur.Name = lines[i+1]
		case dbDescBase:
			cur.Base = lines[i+1]
		case dbDescVersion:
			cur.Version = lines[i+1]
		case dbDescSize:
			// left at 0 if it is no number, which no package file has
			cur.Size, _ = strconv.ParseInt(lines[i+1], 10, 64)
		}
	}
	flush()

	return pkgs
}

// Entry is one entry of a repo database.
type Entry struct {
	Name, Base, Version, Filename, FullRepo string
	// Size is that of the package file in bytes
	Size int64
}

// Listing maps a pkgbase to its packages listed in any repo of one march.
type Listing map[string][]Entry
