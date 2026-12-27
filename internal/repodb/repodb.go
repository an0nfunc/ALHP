// Package repodb reads the databases of our own repositories.
package repodb

import (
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

// fields of a repo db desc entry that Parse reads
const (
	dbDescFilename = "%FILENAME%"
	dbDescName     = "%NAME%"
	dbDescBase     = "%BASE%"
	dbDescVersion  = "%VERSION%"
	dbDescSize     = "%CSIZE%"
)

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
