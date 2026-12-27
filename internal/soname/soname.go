// Package soname finds the libraries packages provide and need, and the packages
// built against ones that are gone.
package soname

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Jguer/go-alpm/v2"
	"github.com/klauspost/compress/zstd"
	log "github.com/sirupsen/logrus"
)

// RecordedVerdict is housekeeping's soname check for one latest row: what its
// recorded baseline finds stale, and whether to re-scan it.
//
// Against an incomplete index only unmarked rows are judged: a marked baseline
// can hold a file-derived entry whose base has a provides entry at another
// version, and judged against provides alone it would purge a good package.
//
// Rows not baselined against the file lists (unmarked, or nil; an empty
// baseline is a scan with nothing trackable) are re-scanned while the index is
// complete, their old baseline staying in force until then. A row found stale
// is not: the re-scan is scoped to declared deps, so on a transitively linked
// library it would find nothing and record a marked baseline without the
// stale entry.
func RecordedVerdict(recorded []string, marked bool, index Index, budgetLeft bool,
) (stale []Mismatch, backfill bool) {
	if index.Complete || !marked {
		stale = staleRecorded(recorded, index.provided)
	}
	backfill = len(stale) == 0 && index.Complete && (recorded == nil || !marked) && budgetLeft
	return stale, backfill
}

// SplitDepends is the union of the depends db lists for the given pkgnames,
// matching what srcinfoDepends reads at build time for the whole pkgbase.
func SplitDepends(db alpm.IDB, pkgnames []string) []string {
	var deps []string
	for _, name := range pkgnames {
		pkg := db.Pkg(name)
		if pkg == nil {
			continue
		}
		for _, dep := range pkg.Depends().Slice() {
			deps = append(deps, dep.Name)
		}
	}
	slices.Sort(deps)
	return slices.Compact(deps)
}

var reKernelImage = regexp.MustCompile(`^usr/lib/modules/([^/]+)/vmlinuz$`)

// Detection of packages linked against a soname version that no longer exists.
//
// Upstream Arch can publish a package that was built against a new soname
// before the library carrying that soname reaches the mirrors (nix 2.35.1-2
// landed 11h before lowdown 3.1.1-1). ALHP resolves build-time dependencies
// from the pristine chroot's pacman DB, which is only refreshed once per
// build cycle, so it can rebuild such a package against the *old* library and
// publish an artifact that links a soname nothing provides. Nothing in the
// version-based checks can spot that afterwards: our pkgrel suffix keeps our
// version above upstream's and state.git agrees, so the package stays LATEST
// forever while Arch's own package self-heals on the next -Syu.
//
// This mirrors what Arch's sogrep-driven rebuild workflow catches, using
// DT_NEEDED from the built artifacts against the soname `provides` entries in
// the sync DBs and the soname files their file lists carry. Provides alone
// miss every library that declares none (cmark-gfm, glibc).

// elfMagic identifies an ELF object.
const elfMagic = "\x7fELF"

// zstdMagic identifies a zstd frame.
const zstdMagic = "\x28\xb5\x2f\xfd"

// maxELFSize caps how much of a single file we buffer to parse its dynamic
// section. Clear of the largest shipped binaries (libLLVM is ~130MB) while
// keeping a corrupt archive from exhausting memory, which matters because
// several builds scan their artifacts concurrently.
const maxELFSize = 256 << 20

// sonameSep separates the soname from its ELF class in a recorded entry, e.g.
// "liblowdown.so.3|64". Chosen because it cannot occur in a soname.
const sonameSep = "|"

// ELF classes as recorded alongside a soname, matching the `-32`/`-64` suffix
// pacman appends to soname provides.
const (
	bits32 = 32
	bits64 = 64
	// elfHeaderSize is the smallest file that could carry a 64-bit ELF header.
	elfHeaderSize = 64
)

// soname is a DT_NEEDED entry together with the ELF class of the object that
// needs it. Bitness matters: multilib packages provide `...so=N-32` entries
// that must not satisfy a 64-bit consumer.
type soname struct {
	Name string
	Bits int
}

func (s soname) String() string {
	return s.Name + sonameSep + strconv.Itoa(s.Bits)
}

func parseSoname(s string) (soname, error) {
	name, bits, ok := strings.Cut(s, sonameSep)
	if !ok {
		return soname{}, fmt.Errorf("malformed soname entry %q", s)
	}
	b, err := strconv.Atoi(bits)
	if err != nil {
		return soname{}, fmt.Errorf("malformed soname entry %q: %w", s, err)
	}
	return soname{Name: name, Bits: b}, nil
}

// base splits "liblowdown.so.3" into ("liblowdown.so", "3"). Reports false for
// unversioned entries like "libnixutil.so", which carry no version to compare.
func (s soname) base() (base, version string, ok bool) {
	prefix, version, ok := strings.Cut(s.Name, ".so.")
	if !ok {
		return "", "", false
	}
	return prefix + ".so", version, true
}

// sonameKey identifies a versionless soname for a given ELF class.
type sonameKey struct {
	Base string
	Bits int
}

// providedSonames maps every soname the sync DBs carry, as a `provides` entry
// or as a shipped file, to the versions available for it, and which package
// carries each version.
type providedSonames map[sonameKey]map[string]string

// Index is everything the soname checks read off one sync DB snapshot.
// It travels as one value so a provides map and a completeness flag from
// different refreshes can never be paired.
type Index struct {
	// provided holds the provides entries, merged with the file lists when
	// complete.
	provided providedSonames
	// filesByPkg lists the keys each pkgname ships as files.
	filesByPkg map[string][]sonameKey
	// Complete reports that the file lists are merged in and describe the same
	// snapshot as the DBs.
	Complete bool
}

// CollectIndex builds the index for h's sync DBs. Their files sit in
// syncDir, passed in because go-alpm's DBPath frees the handle's own string.
// Without matching file lists the index stays provides-only and incomplete
// rather than failing. Callers must hold the lock that guards h.
func CollectIndex(h *alpm.Handle, syncDir, label string) (Index, error) {
	dbs, err := h.SyncDBs()
	if err != nil {
		return Index{}, err
	}
	idx := Index{provided: make(providedSonames)}
	dbVersions := make(map[string]map[string]string)
	for _, db := range dbs.Slice() {
		versions := make(map[string]string)
		_ = db.PkgCache().ForEach(func(pkg alpm.IPackage) error {
			idx.provided.add(pkg)
			versions[pkg.Name()] = pkg.Version()
			return nil
		})
		dbVersions[db.Name()] = versions
	}

	files, byPkg, err := collectFileSonames(syncDir, dbVersions)
	if err != nil {
		log.Warningf("[%s] soname index without file lists: %v", label, err)
		return idx, nil
	}
	idx.provided.merge(files)
	idx.filesByPkg, idx.Complete = byPkg, true
	return idx, nil
}

// collectFileSonames indexes the soname files listed in the .files DB of every
// sync DB in dbVersions, which maps each DB to the pkgname/version pairs its
// .db carries. A .files DB listing anything else is a different snapshot (the
// mirror moved between the two downloads, or fetching it failed), and a lagging
// file list would read a freshly bumped library as a mismatch, so it fails the
// whole collection.
func collectFileSonames(syncDir string, dbVersions map[string]map[string]string,
) (providedSonames, map[string][]sonameKey, error) {
	files := make(providedSonames)
	byPkg := make(map[string]map[sonameKey]struct{})
	for _, name := range slices.Sorted(maps.Keys(dbVersions)) {
		listed, err := files.addFileList(filepath.Join(syncDir, name+".files"), byPkg)
		if err != nil {
			return nil, nil, fmt.Errorf("error reading %s.files: %w", name, err)
		}
		if pkg, ok := firstDifference(listed, dbVersions[name]); ok {
			return nil, nil, fmt.Errorf("%s.files lists %s at %q, %s.db at %q", name, pkg, listed[pkg],
				name, dbVersions[name][pkg])
		}
	}

	out := make(map[string][]sonameKey, len(byPkg))
	for pkg, keys := range byPkg {
		out[pkg] = slices.SortedFunc(maps.Keys(keys), func(a, b sonameKey) int {
			return cmp.Or(strings.Compare(a.Base, b.Base), cmp.Compare(a.Bits, b.Bits))
		})
	}
	return files, out, nil
}

// firstDifference reports a pkgname the two version maps disagree on.
func firstDifference(a, b map[string]string) (string, bool) {
	for _, pkg := range slices.Sorted(maps.Keys(a)) {
		if v, ok := b[pkg]; !ok || v != a[pkg] {
			return pkg, true
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(b)) {
		if _, ok := a[pkg]; !ok {
			return pkg, true
		}
	}
	return "", false
}

// addFileList streams one .files DB (gzip, or zstd by magic) into p and byPkg
// and returns the pkgname/version pairs it lists. Only soname-shaped basenames
// are kept: extra.files alone lists millions of paths.
func (p providedSonames) addFileList(path string, byPkg map[string]map[sonameKey]struct{}) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
	}()

	br := bufio.NewReader(f)
	magic, err := br.Peek(len(zstdMagic))
	if err != nil {
		return nil, err
	}
	var r io.Reader
	if string(magic) == zstdMagic {
		zr, err := zstd.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	} else {
		gr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer func() {
			_ = gr.Close()
		}()
		r = gr
	}

	listed := make(map[string]string)
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return listed, nil
		}
		if err != nil {
			return nil, err
		}
		dir, member, _ := strings.Cut(hdr.Name, "/")
		pkg, version, err := splitPkgDir(dir)
		if err != nil {
			return nil, err
		}
		listed[pkg] = version
		if member != "files" {
			continue
		}

		sc := bufio.NewScanner(tr)
		for sc.Scan() {
			line := sc.Text()
			if line == "" || strings.HasSuffix(line, "/") {
				continue
			}
			base, version, ok := soname{Name: filepath.Base(line)}.base()
			if !ok {
				continue
			}
			key := sonameKey{Base: base, Bits: bits64}
			if strings.HasPrefix(line, "usr/lib32/") {
				key.Bits = bits32
			}
			if p[key] == nil {
				p[key] = make(map[string]string)
			}
			p[key][version] = pkg
			if byPkg[pkg] == nil {
				byPkg[pkg] = make(map[sonameKey]struct{})
			}
			byPkg[pkg][key] = struct{}{}
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
}

// splitPkgDir splits a sync DB entry like "cmark-gfm-0.29.0.gfm.14-1" into
// pkgname and version. Neither pkgver nor pkgrel can contain a dash, so the
// version is the last two fields.
func splitPkgDir(dir string) (pkg, version string, err error) {
	rel := strings.LastIndex(dir, "-")
	if rel > 0 {
		if ver := strings.LastIndex(dir[:rel], "-"); ver > 0 {
			return dir[:ver], dir[ver+1:], nil
		}
	}
	return "", "", fmt.Errorf("malformed sync DB entry %q", dir)
}

// merge adds other's versions to p. A version p already carries keeps its
// provider.
func (p providedSonames) merge(other providedSonames) {
	for key, versions := range other {
		if p[key] == nil {
			p[key] = make(map[string]string, len(versions))
		}
		for version, pkg := range versions {
			if _, ok := p[key][version]; !ok {
				p[key][version] = pkg
			}
		}
	}
}

// add indexes every soname pkg exports as a `provides` entry. makepkg writes
// those as `<name>.so=<ver>-<bits>`, anything else is not a soname.
func (p providedSonames) add(pkg alpm.IPackage) {
	for _, dep := range pkg.Provides().Slice() {
		if !strings.HasSuffix(dep.Name, ".so") || dep.Version == "" {
			continue
		}
		// makepkg emits `<soversion>-<soarch>`, so the bitness is the last
		// field and the soversion may itself contain a dash
		sep := strings.LastIndex(dep.Version, "-")
		if sep < 0 {
			continue
		}
		version, bits := dep.Version[:sep], dep.Version[sep+1:]
		b, err := strconv.Atoi(bits)
		if err != nil {
			continue
		}
		key := sonameKey{Base: dep.Name, Bits: b}
		if p[key] == nil {
			p[key] = make(map[string]string)
		}
		p[key][version] = pkg.Name()
	}
}

// satisfied reports whether s is available at the version it needs.
func (p providedSonames) satisfied(s soname) bool {
	base, version, ok := s.base()
	if !ok {
		return false
	}
	return carries(p[sonameKey{Base: base, Bits: s.Bits}], version)
}

// carries reports whether versions holds version, or a longer version starting
// with version and a dot. Some libraries ship only the full-version file and
// leave the soname link to ldconfig (deepin-pw-check ships
// libdeepin_pw_check.so.1.1, its users need .so.1); the dot keeps 1 from
// matching 10. This can only turn a verdict into satisfied.
func carries(versions map[string]string, version string) bool {
	if _, found := versions[version]; found {
		return true
	}
	for available := range versions {
		if stands(available, version) {
			return true
		}
	}
	return false
}

// stands reports whether a soname of version available serves one that needs version.
func stands(available, version string) bool {
	return available == version || strings.HasPrefix(available, version+".")
}

// Mismatch is a needed soname whose base is provided by the repos, but
// only at other versions.
type Mismatch struct {
	Needed soname
	// Version is the soname version Needed asks for.
	Version   string
	Providers []string
	Available []string
}

func (m Mismatch) String() string {
	return fmt.Sprintf("%s (need %s, %s provide %s)", m.Needed.Name, m.Version,
		strings.Join(m.Providers, ","), strings.Join(m.Available, ","))
}

// mismatch describes how s fails against the index, or nil if s is satisfied or
// if nothing carries its base at all. The latter is not an error: such sonames
// (libs bundled under another name, unversioned soname files, names whose base
// holds the version) are linked the same way in upstream Arch's own packages.
func (p providedSonames) mismatch(s soname) *Mismatch {
	base, version, ok := s.base()
	if !ok {
		return nil
	}
	versions := p[sonameKey{Base: base, Bits: s.Bits}]
	if len(versions) == 0 || carries(versions, version) {
		return nil
	}

	return &Mismatch{
		Needed:    s,
		Version:   version,
		Providers: slices.Compact(slices.Sorted(maps.Values(versions))),
		Available: slices.Sorted(maps.Keys(versions)),
	}
}

// Scan is what inspecting a pkgbase's built packages found.
type Scan struct {
	// Needed is every DT_NEEDED entry across the packages' ELF objects.
	Needed map[soname]struct{}
	// Shipped holds the soname-shaped file names the packages carry, used to
	// discard sonames they satisfy from their own payload via RPATH.
	Shipped map[string]struct{}
	// KernelReleases holds the releases the packages ship a kernel image for,
	// taken from usr/lib/modules/<release>/vmlinuz.
	KernelReleases map[string]struct{}
}

func newPackageSonames() *Scan {
	return &Scan{
		Needed:         make(map[soname]struct{}),
		Shipped:        make(map[string]struct{}),
		KernelReleases: make(map[string]struct{}),
	}
}

// ScanPackages reads DT_NEEDED from every ELF object in the given
// packages, as produced by one pkgbase's split packages. One zstd decoder is
// reused across all of them: each carries async block decoders worth ~34MB.
func ScanPackages(pkgFiles []string) (*Scan, error) {
	res := newPackageSonames()
	if len(pkgFiles) == 0 {
		return res, nil
	}

	zr, err := zstd.NewReader(nil)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	for _, pkgFile := range pkgFiles {
		if err := res.scanFile(pkgFile, zr); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// scanFile adds one .pkg.tar.zst to the result. Non-ELF members and objects
// without a dynamic section are skipped, as is any member that fails to parse,
// rather than failing the whole package.
func (s *Scan) scanFile(pkgFile string, zr *zstd.Decoder) error {
	f, err := os.Open(pkgFile)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
	}()

	if err := zr.Reset(f); err != nil {
		return fmt.Errorf("error opening %s: %w", pkgFile, err)
	}

	var head [len(elfMagic)]byte
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("error reading %s: %w", pkgFile, err)
		}

		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeSymlink, tar.TypeLink:
		default:
			continue
		}
		if strings.HasPrefix(hdr.Name, ".") {
			// pacman metadata (.PKGINFO, .BUILDINFO, .MTREE)
			continue
		}
		// only soname-shaped names can ever satisfy a DT_NEEDED entry, and
		// packages like qt6-base ship thousands of files that cannot
		if base := filepath.Base(hdr.Name); strings.Contains(base, ".so") {
			s.Shipped[base] = struct{}{}
		}
		if m := reKernelImage.FindStringSubmatch(hdr.Name); m != nil && hdr.Typeflag == tar.TypeReg {
			s.KernelReleases[m[1]] = struct{}{}
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size < elfHeaderSize || hdr.Size > maxELFSize {
			continue
		}

		// check the magic before allocating for the whole object
		if _, err := io.ReadFull(tr, head[:]); err != nil {
			continue
		}
		if string(head[:]) != elfMagic {
			continue
		}
		buf := make([]byte, hdr.Size)
		copy(buf, head[:])
		if _, err := io.ReadFull(tr, buf[len(head):]); err != nil {
			continue
		}

		ef, err := elf.NewFile(bytes.NewReader(buf))
		if err != nil {
			continue
		}
		bits := bits64
		if ef.Class == elf.ELFCLASS32 {
			bits = bits32
		}
		needed, err := ef.DynString(elf.DT_NEEDED)
		_ = ef.Close()
		if err != nil {
			// no dynamic section (static binary, object file, ...)
			continue
		}
		for _, name := range needed {
			s.Needed[soname{Name: name, Bits: bits}] = struct{}{}
		}
	}
}

// external drops sonames the package satisfies from its own payload; only the
// remainder is resolved through the repos.
func (s *Scan) external() []soname {
	out := make([]soname, 0, len(s.Needed))
	for need := range s.Needed {
		if _, bundled := s.Shipped[need.Name]; bundled {
			continue
		}
		out = append(out, need)
	}
	return out
}

// trackable returns the entries worth recording for future staleness checks:
// those the index currently satisfies. Anything else carries no baseline we
// could compare against later.
//
// Never nil: a package with nothing to record still has to be distinguishable
// from one that was never scanned, or housekeeping re-scans it forever.
func (s *Scan) trackable(provided providedSonames) []string {
	out := []string{}
	for _, need := range s.external() {
		if provided.satisfied(need) {
			out = append(out, need.String())
		}
	}
	slices.Sort(out)
	return out
}

// staleRecorded reports recorded sonames that are no longer provided at the
// recorded version. Malformed entries are ignored so a schema change can never
// wedge housekeeping.
func staleRecorded(recorded []string, provided providedSonames) []Mismatch {
	var stale []Mismatch
	for _, entry := range recorded {
		s, err := parseSoname(entry)
		if err != nil {
			continue
		}
		if m := provided.mismatch(s); m != nil {
			stale = append(stale, *m)
		}
	}
	return stale
}

// Baseline is what a scan records with this index, and whether it is marked as
// recorded against the file lists.
func (idx Index) Baseline(scan *Scan) (sonames []string, files bool) {
	return scan.trackable(idx.provided), idx.Complete
}

// Providers returns the packages that carry the sonames scan needs, sorted. A library
// is often linked without being declared as a dependency, glibc above all.
func (idx Index) Providers(scan *Scan) []string {
	var pkgs []string
	for _, need := range scan.external() {
		base, version, ok := need.base()
		if !ok {
			continue
		}
		for available, pkg := range idx.provided[sonameKey{Base: base, Bits: need.Bits}] {
			if stands(available, version) {
				pkgs = append(pkgs, pkg)
			}
		}
	}
	slices.Sort(pkgs)
	return slices.Compact(pkgs)
}

// StaleAgainstDeps checks freshly scanned sonames without relying on a
// recorded baseline, for packages built before sonames were tracked and for
// verifying a build's own artifacts.
//
// The declared dependencies only decide which soname bases are in scope: each
// satisfier's own provides and the soname files it ships. Scope comes from the
// satisfier itself rather than the provider names in the index, which keep one
// of two packages carrying the same key and version.
func StaleAgainstDeps(scan *Scan, deps []string, h *alpm.Handle, index Index,
) ([]Mismatch, error) {
	dbs, err := h.SyncDBs()
	if err != nil {
		return nil, err
	}

	scope := make(map[sonameKey]struct{})
	for _, dep := range deps {
		pkg, err := dbs.FindSatisfier(dep)
		if err != nil {
			continue
		}
		depProvided := make(providedSonames)
		depProvided.add(pkg)
		for key := range depProvided {
			scope[key] = struct{}{}
		}
		for _, key := range index.filesByPkg[pkg.Name()] {
			scope[key] = struct{}{}
		}
	}
	return staleInScope(scan, scope, index.provided), nil
}

// staleInScope judges the scanned sonames whose base is in scope against the
// full index. Scoping is what separates a genuine stale link (nix needs
// liblowdown.so.3, its dependency lowdown provides 4) from a library that
// merely shares a base name with an unrelated package. Judging against the full
// index matters because FindSatisfier returns only one of possibly several
// providers of a dep string, and repos carry bases at different versions from
// different packages (libavcodec.so, libfltk.so, ...).
func staleInScope(scan *Scan, scope map[sonameKey]struct{}, provided providedSonames) []Mismatch {
	var stale []Mismatch
	for _, need := range scan.external() {
		base, _, ok := need.base()
		if !ok {
			continue
		}
		if _, inScope := scope[sonameKey{Base: base, Bits: need.Bits}]; !inScope {
			continue
		}
		if m := provided.mismatch(need); m != nil {
			stale = append(stale, *m)
		}
	}
	return stale
}

func MismatchStrings(mismatches []Mismatch) string {
	out := make([]string, 0, len(mismatches))
	for _, m := range mismatches {
		out = append(out, m.String())
	}
	return strings.Join(out, "; ")
}
