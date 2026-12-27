// Package pkgfile reads built package files.
package pkgfile

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"entgo.io/ent/dialect/sql"
	"entgo.io/ent/dialect/sql/sqljson"
	"github.com/klauspost/compress/zstd"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
)

// DebugSuffix marks the pkgname of a package carrying debug symbols.
const DebugSuffix = "-debug"

// FileName matches the name of a package file or its signature and captures the
// pkgname.
var FileName = regexp.MustCompile(`^(.+)(?:-.+){2}-(?:x86_64|any)\.pkg\.tar\.zst(?:\.sig)*$`)

type Package string

// minPkgFileFields is the dash-separated field count of name-version-release-arch.
// A file with fewer is not a package file, and its name and version are "" so
// a stray file in a scanned directory cannot panic the caller.
const minPkgFileFields = 4

// Name returns package's name
func (pkg Package) Name() string {
	fNameSplit := strings.Split(filepath.Base(string(pkg)), "-")
	if len(fNameSplit) < minPkgFileFields {
		return ""
	}
	return strings.Join(fNameSplit[:len(fNameSplit)-3], "-")
}

// IsDebug returns whether pkg carries debug symbols rather than the package
// itself. Debug packages are tracked separately and never enter a repo db.
//
// The -debug suffix alone does not settle it, since it is also an ordinary
// pkgname ending: ruby's debug package is named like the ruby-debug gem. makepkg
// records the type in .PKGINFO, so only suffixed names pay for reading it. An
// archive without that record predates it, and the suffix is all there is.
func (pkg Package) IsDebug() (bool, error) {
	if !strings.HasSuffix(pkg.Name(), DebugSuffix) {
		return false, nil
	}

	values, err := pkg.PkginfoValues("xdata")
	if err != nil {
		return false, err
	}
	for _, xdata := range values["xdata"] {
		if pkgtype, ok := strings.CutPrefix(xdata, "pkgtype="); ok {
			return pkgtype == "debug", nil
		}
	}

	return true, nil
}

// MArch returns package's march
func (pkg Package) MArch() *string {
	splitPath := strings.Split(string(pkg), string(filepath.Separator))
	res := strings.Join(strings.Split(splitPath[len(splitPath)-4], "-")[1:], "-")
	return &res
}

// Repo returns package's dbpackage.Repository
func (pkg Package) Repo() dbpackage.Repository {
	splitPath := strings.Split(string(pkg), string(filepath.Separator))
	return dbpackage.Repository(strings.Split(splitPath[len(splitPath)-4], "-")[0])
}

// FullRepo returns package's dbpackage.Repository-march
func (pkg Package) FullRepo() *string {
	splitPath := strings.Split(string(pkg), string(filepath.Separator))
	return &splitPath[len(splitPath)-4]
}

// Version returns version extracted from package
func (pkg Package) Version() string {
	fNameSplit := strings.Split(filepath.Base(string(pkg)), "-")
	if len(fNameSplit) < minPkgFileFields {
		return ""
	}
	return strings.Join(fNameSplit[len(fNameSplit)-3:len(fNameSplit)-1], "-")
}

// Arch returns package's Architecture
func (pkg Package) Arch() *string {
	fNameSplit := strings.Split(filepath.Base(string(pkg)), "-")
	fNameSplit = strings.Split(fNameSplit[len(fNameSplit)-1], ".")
	return &fNameSplit[0]
}

// PkginfoName is the pacman metadata member carrying pkgbase.
const PkginfoName = ".PKGINFO"

// buildinfoName is the member that records what the package was built with.
const buildinfoName = ".BUILDINFO"

// maxPkginfoMembers caps how far into an archive we look for metadata. makepkg
// writes .PKGINFO third, after .BUILDINFO and .MTREE, so anything beyond the first
// handful of members means the archive is not one of ours and we would otherwise
// walk a whole package to find that out.
const maxPkginfoMembers = 8

// maxMemberSize is far above any metadata makepkg writes.
const maxMemberSize = 16 << 20

// errNoPkgbase reports an archive that carries no usable pkgbase. makepkg emits
// pkgbase unconditionally and defaults it to the first pkgname, so this means a
// corrupt or foreign archive rather than a package we could guess a base for.
var errNoPkgbase = errors.New("no pkgbase in " + PkginfoName)

// pkginfoKeys are the keys makepkg writes. An update of makepkg can bring another
// one, so an unknown key is ErrNoVerdict and does not make a package bad.
var pkginfoKeys = []string{
	"pkgname", "pkgbase", "xdata", "pkgver", "pkgdesc", "url", "builddate", "packager", "size", "arch",
	"license", "replaces", "group", "conflict", "provides", "backup",
	"depend", "optdepend", "makedepend", "checkdepend",
}

// PkginfoValues reads the values of the named .PKGINFO keys, each in file order.
// A key with no entries is absent from the result, which callers distinguish from
// an unreadable archive by the error. Several keys per call because the archive is
// decompressed to read them and doing that once per key is the whole cost.
func (pkg Package) PkginfoValues(keys ...string) (map[string][]string, error) {
	return pkg.memberValues(PkginfoName, keys...)
}

// Installed reads which packages were installed in the chroot pkg was built in, by
// name with their version.
func (pkg Package) Installed() (map[string]string, error) {
	const key = "installed"
	values, err := pkg.memberValues(buildinfoName, key)
	if err != nil {
		return nil, err
	}
	if len(values[key]) == 0 {
		return nil, fmt.Errorf("%s: no installed packages in %s", string(pkg), buildinfoName)
	}
	installed := make(map[string]string, len(values[key]))
	for _, value := range values[key] {
		// <name>-<pkgver>-<pkgrel>-<arch>, like a file name
		name := Package(value).Name()
		if name == "" {
			return nil, fmt.Errorf("%s: malformed package %q in %s", string(pkg), value, buildinfoName)
		}
		installed[name] = Package(value).Version()
	}
	return installed, nil
}

// memberValues is PkginfoValues for the metadata member called name.
func (pkg Package) memberValues(name string, keys ...string) (map[string][]string, error) {
	content, err := pkg.readMember(name)
	if err != nil {
		return nil, err
	}
	values := make(map[string][]string, len(keys))
	for line := range strings.SplitSeq(string(content), "\n") {
		// spaces around the = are optional, as they are to repo-add
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if ok && value != "" && slices.Contains(keys, key) {
			values[key] = append(values[key], value)
		}
	}
	return values, nil
}

// StrictPkginfo reads all of .PKGINFO and refuses what makepkg does not write.
// repo-add also takes a line without a =, lets the last line of a key win and sets
// a variable of its own for any key, so it could read another package than we do. It
// also drops NUL bytes, and writes a value on a line of its own into the database,
// where one that starts with % passes for a field.
func (pkg Package) StrictPkginfo() (map[string][]string, error) {
	content, err := pkg.readMember(PkginfoName)
	if err != nil {
		return nil, err
	}
	if err := pkg.sameToRepoAdd(content); err != nil {
		return nil, err
	}
	if bytes.IndexByte(content, 0) >= 0 {
		return nil, fmt.Errorf("NUL byte in %s of %s", PkginfoName, string(pkg))
	}

	values := make(map[string][]string, len(pkginfoKeys))
	for line := range strings.SplitSeq(strings.TrimSuffix(string(content), "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, " = ")
		if !ok {
			return nil, fmt.Errorf("line %q in %s is not a key and a value", line, PkginfoName)
		}
		if strings.HasPrefix(strings.TrimSpace(value), "%") {
			return nil, fmt.Errorf("line %q in %s looks like a database field", line, PkginfoName)
		}
		if !slices.Contains(pkginfoKeys, key) {
			return nil, fmt.Errorf("%w: unknown key %q in %s", ErrNoVerdict, key, PkginfoName)
		}
		values[key] = append(values[key], value)
	}
	return values, nil
}

// sameToRepoAdd refuses pkg unless content is the .PKGINFO repo-add reads. repo-add
// asks bsdtar for it, which finds another member than archive/tar in some archives.
func (pkg Package) sameToRepoAdd(content []byte) error {
	fail := func(err error, stderr string) error {
		return fmt.Errorf("reading %s of %s with bsdtar: %w: %w (%s)", PkginfoName, string(pkg), ErrNoVerdict, err, stderr)
	}
	var stderr bytes.Buffer
	cmd := exec.Command("bsdtar", "-xOqf", string(pkg), PkginfoName) //nolint:gosec
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fail(err, "")
	}
	if err := cmd.Start(); err != nil {
		return fail(err, "")
	}
	read, readErr := io.ReadAll(io.LimitReader(stdout, maxMemberSize+1))
	if len(read) > maxMemberSize {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("%s of %s is too large to repo-add", PkginfoName, string(pkg))
	}
	if err := errors.Join(readErr, cmd.Wait()); err != nil {
		return fail(err, strings.TrimSpace(stderr.String()))
	}
	if !bytes.Equal(read, content) {
		return fmt.Errorf("repo-add reads another %s from %s", PkginfoName, string(pkg))
	}
	return nil
}

// readMember returns the content of the package's metadata member name, which has to
// be among the first maxPkginfoMembers and not above maxMemberSize.
func (pkg Package) readMember(name string) ([]byte, error) {
	file := string(pkg)
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
	}()

	zr, err := zstd.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("error opening %s: %w", file, err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	for range maxPkginfoMembers {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("error reading %s: %w", file, err)
		}
		if hdr.Name != name {
			// bsdtar gives repo-add these for .PKGINFO as well
			if clean := path.Clean(hdr.Name); clean == name || strings.HasPrefix(clean, name+"/") {
				return nil, fmt.Errorf("%s: unexpected member %q", file, hdr.Name)
			}
			continue
		}

		content, err := io.ReadAll(io.LimitReader(tr, maxMemberSize+1))
		if err != nil {
			return nil, fmt.Errorf("error reading %s from %s: %w", name, file, err)
		}
		if len(content) > maxMemberSize {
			return nil, fmt.Errorf("%s: %s is too large", file, name)
		}
		return content, nil
	}

	return nil, fmt.Errorf("%s: %s not in archive", file, name)
}

// Pkgbase reads pkgbase out of the package's .PKGINFO. Unlike Name(), which is
// derived from the filename, this is authoritative: it is what lets a pkgname
// claimed by more than one db row be attributed to the row that actually owns
// it after an upstream pkgname move.
func (pkg Package) Pkgbase() (string, error) {
	values, err := pkg.PkginfoValues("pkgbase")
	if err != nil {
		return "", err
	}
	base := values["pkgbase"]
	if len(base) == 0 {
		return "", fmt.Errorf("%s: %w", string(pkg), errNoPkgbase)
	}

	return base[0], nil
}

// DBPackage returns ent.DBPackage for package
func (pkg Package) DBPackage(ctx context.Context, db *ent.Client) (*ent.DBPackage, error) {
	return pkg.DBPackageIsolated(ctx, *pkg.MArch(), pkg.Repo(), db)
}

// claimsPkgname matches rows whose packages array claims pkgname within one
// march and repository. Shared by DBPackageIsolated and ResolveOwner so the two
// can never disagree about which rows are candidates.
func claimsPkgname(pkgname, march string, repo dbpackage.Repository) func(*sql.Selector) {
	return func(s *sql.Selector) {
		s.Where(
			sql.And(
				sqljson.ValueContains(dbpackage.FieldPackages, pkgname),
				sql.EQ(dbpackage.FieldMarch, march),
				sql.EQ(dbpackage.FieldRepository, repo)),
		)
	}
}

// DBPackageIsolated returns ent.DBPackage like DBPackage, but not relying on the path for march and repo.
// More than one row can claim a pkgname while a stale row lags an upstream pkgname move, in which case
// this returns *ent.NotSingularError; callers that must not lose the package use ResolveOwner instead.
func (pkg Package) DBPackageIsolated(ctx context.Context, march string, repo dbpackage.Repository, db *ent.Client) (*ent.DBPackage, error) {
	dbPkg, err := db.DBPackage.Query().Where(claimsPkgname(pkg.Name(), march, repo)).Only(ctx)
	if ent.IsNotFound(err) {
		log.Debugf("not found in database: %s", pkg.Name())
		return nil, err
	} else if err != nil {
		return nil, err
	}
	return dbPkg, nil
}

// errAmbiguousOwner reports a pkgname that no single row can be said to own.
var errAmbiguousOwner = errors.New("cannot attribute package to a single db entry")

// resolveByPkgbase picks the row that actually owns an artifact when more than one
// row's packages array still claims its pkgname, which happens while a stale row
// lags an upstream pkgname move. It errors rather than guessing: (pkgbase, march,
// repository) carries no unique constraint, so a caller that deletes or purges on
// the result must not act on an arbitrary pick.
func resolveByPkgbase(candidates []*ent.DBPackage, pkgbase string) (*ent.DBPackage, error) {
	var match *ent.DBPackage
	for _, c := range candidates {
		if c.Pkgbase != pkgbase {
			continue
		}
		if match != nil {
			return nil, fmt.Errorf("%w: %d entries with pkgbase %s", errAmbiguousOwner, len(candidates), pkgbase)
		}
		match = c
	}
	if match == nil {
		return nil, fmt.Errorf("%w: none of %d entries has pkgbase %s", errAmbiguousOwner, len(candidates), pkgbase)
	}
	return match, nil
}

// ResolveOwner re-resolves an artifact whose pkgname is claimed by more than one row,
// using the pkgbase recorded in its own .PKGINFO. It queries with All rather than Only
// so that no *ent.NotFoundError can escape: callers treat that as "orphan, safe to
// delete", and a failure to attribute a good build must never mean that.
func ResolveOwner(ctx context.Context, pkg Package, march string, repo dbpackage.Repository, db *ent.Client) (*ent.DBPackage, error) {
	pkgbase, err := pkg.Pkgbase()
	if err != nil {
		return nil, err
	}

	candidates, err := db.DBPackage.Query().Where(claimsPkgname(pkg.Name(), march, repo)).All(ctx)
	if err != nil {
		return nil, err
	}
	return resolveByPkgbase(candidates, pkgbase)
}
