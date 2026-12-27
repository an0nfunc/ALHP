package builder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Morganamilo/go-srcinfo"
	treecopy "github.com/otiai10/copy"
	log "github.com/sirupsen/logrus"
	"somegit.dev/ALHP/ALHP.GO/internal/kernelrelease"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgver"
	"somegit.dev/ALHP/ALHP.GO/internal/proc"
	"somegit.dev/ALHP/ALHP.GO/internal/upstream"
)

// srcinfoDepends lists every dependency the PKGBUILD declares, across the
// pkgbase and all split packages, with duplicates removed. Used to decide which
// sonames are supposed to be resolved through the repos.
func (p *ProtoPackage) srcinfoDepends() []string {
	if p.Srcinfo == nil {
		return nil
	}

	deps := append(packages2slice(p.Srcinfo.Depends), packages2slice(p.Srcinfo.MakeDepends)...)
	for i := range p.Srcinfo.Packages {
		deps = append(deps, packages2slice(p.Srcinfo.Packages[i].Depends)...)
	}

	// an override emptied in a package_() function carries a sentinel value
	deps = slices.DeleteFunc(deps, func(dep string) bool {
		return dep == srcinfo.EmptyOverride
	})
	slices.Sort(deps)
	return slices.Compact(deps)
}

func (p *ProtoPackage) setupBuildDir(ctx context.Context, up *upstream.Client) (string, error) {
	// Guarded at the sink, not only where Version is assigned: there are three
	// assignment sites and genQueue's runs before build()'s check, so a drift build
	// reaches here with a version straight from the sync database.
	// This is where it becomes a path that root-run helpers are handed.
	if err := upstream.CheckMetaName("pkgbase", p.Pkgbase); err != nil {
		return "", err
	}
	if err := upstream.CheckMetaName("version", p.Version); err != nil {
		return "", err
	}

	// fetched before anything local is touched, so a failure leaves no empty
	// tree behind
	src, err := p.checkout(ctx, up)
	if err != nil {
		return "", err
	}

	// treeDir, not buildDir: a local of that name shadows the const this Join
	// needs, and the two read identically at every use below
	treeDir := filepath.Join(conf.Basedir.Work, buildDir, p.March, p.Pkgbase+"-"+p.Version)

	// The steps below fail only on a host fault (ENOSPC, EIO, a broken sudoers
	// rule), which says nothing about the package, hence ErrorNotEligible: as a
	// plain error it would purge the published build. A copy rather than links,
	// because increasePkgRel and the bound rewrite edit the PKGBUILD in place and
	// every march shares the cached checkout.
	if err := cleanBuildDir(treeDir, ""); err != nil {
		return "", fmt.Errorf("%w: removing old builddir failed: %w", ErrorNotEligible, err)
	}
	if err := os.MkdirAll(treeDir, 0o755); err != nil {
		return "", fmt.Errorf("%w: %w", ErrorNotEligible, err)
	}
	if err := treecopy.Copy(src, treeDir); err != nil {
		return "", fmt.Errorf("%w: copying %s: %w", ErrorNotEligible, src, err)
	}
	p.Pkgbuild = filepath.Join(treeDir, "PKGBUILD")

	return treeDir, nil
}

// increasePkgRel rewrites the PKGBUILD's pkgrel, and p.Version with it, so the
// build publishes under build number buildNo. buildNo is the trailing pkgrel
// component verbatim, so it has to clear any build number upstream's own pkgrel
// carries; nextBuildNo is what guarantees that. A kernel PKGBUILD keeps
// upstream's pkgrel in its release, see kernelrelease.Pin.
func (p *ProtoPackage) increasePkgRel(ctx context.Context, buildNo int) error {
	if p.Srcinfo == nil {
		err := p.genSrcinfo(ctx)
		if err != nil {
			return fmt.Errorf("error generating srcinfo: %w", err)
		}
	}

	if p.Version == "" {
		p.Version = pkgver.Construct(p.Srcinfo.Pkgver, p.Srcinfo.Pkgrel, p.Srcinfo.Epoch)
		if err := upstream.CheckMetaName("version", p.Version); err != nil {
			return err
		}
	}

	pkgRelBase, upstreamBuildNo, err := pkgver.SplitPkgRel(p.Srcinfo.Pkgrel)
	if err != nil {
		return err
	}
	if buildNo <= upstreamBuildNo {
		return fmt.Errorf("build number %d does not clear upstream pkgrel %q", buildNo, p.Srcinfo.Pkgrel)
	}
	newPkgRel := pkgRelBase + "." + strconv.Itoa(buildNo)

	f, err := os.OpenFile(p.Pkgbuild, os.O_RDWR, 0o644)
	if err != nil {
		return err
	}

	defer func(f *os.File) {
		err := f.Close()
		if err != nil {
			panic(err)
		}
	}(f)

	fStr, err := io.ReadAll(f)
	if err != nil {
		return err
	}

	nStr := rePkgRel.ReplaceAllLiteralString(string(fStr), "pkgrel="+newPkgRel)
	nStr, pinned, err := kernelrelease.Pin(nStr, p.Srcinfo.Pkgrel)
	if err != nil {
		return fmt.Errorf("error pinning kernel release: %w", err)
	}
	if pinned {
		log.Infof("[P] %s: pinned kernel release to upstream pkgrel %s", p.Pkgbase, p.Srcinfo.Pkgrel)
	}
	versionSplit := strings.Split(p.Version, "-")
	versionSplit[len(versionSplit)-1] = newPkgRel
	p.Version = strings.Join(versionSplit, "-")

	_, err = f.Seek(0, 0)
	if err != nil {
		return err
	}
	err = f.Truncate(0)
	if err != nil {
		return err
	}

	_, err = f.WriteString(nStr)
	if err != nil {
		return err
	}

	return nil
}

// keyservers are all queried, in order, rather than stopping at the first that
// succeeds. A zero exit says nothing about whether a key arrived: gpg exits zero
// for one it fetched but skipped, which is what a server holding a key without
// user IDs returns, and a server can also answer with a copy predating a signing
// subkey rotation. In both cases the next server may hold what the previous one
// did not, and neither is visible from the exit status.
//
// hkps rather than a bare host, which gpg reads as hkp on port 11371 in the
// clear. The fingerprint binding means an on-path answer cannot substitute a
// key, but it can withhold one or serve a copy predating a rotation.
var keyservers = []string{"hkps://keys.openpgp.org", "hkps://keyserver.ubuntu.com"}

// importKeys fetches the PGP keys makepkg will verify the sources against, and
// reports the ones no keyserver could supply.
//
// The fetch is unconditional. validpgpkeys names primary fingerprints, and a
// primary already in the keyring resolves whether or not the signing subkey
// upstream has rotated to is under it, so fetching only the keys that fail to
// resolve would never pick a rotation up. What the resolve check decides is
// whether to report: a keyserver being unreachable does not matter for a package
// whose keys are all present, and saying so every time buries the case where one
// is not.
//
// A subkey absent from every keyserver's copy stays invisible here, because
// nothing names it. makepkg's own verification is what catches that.
func (p *ProtoPackage) importKeys(ctx context.Context) error {
	if p.Srcinfo == nil {
		if err := p.genSrcinfo(ctx); err != nil {
			return fmt.Errorf("error generating srcinfo: %w", err)
		}
	}

	keys, refused := splitFingerprints(p.Srcinfo.ValidPGPKeys)
	var refusal error
	if len(refused) > 0 {
		refusal = fmt.Errorf("not fetching keys %q, they are not full fingerprints", refused)
	}
	if len(keys) == 0 {
		return refusal
	}

	var errs []error
	for _, keyserver := range keyservers {
		if err := recvKeys(ctx, keyserver, keys); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", keyserver, err))
		}
	}

	// a shutdown fails every probe below, which would report each declared key as
	// absent for whatever was in flight at the time
	if ctx.Err() != nil {
		return ctx.Err()
	}

	absent := absentKeys(ctx, keys)
	if len(absent) == 0 {
		return refusal
	}

	// gpg exits zero for a key it fetched but did not import, such as one a
	// keyserver serves without a user ID, so errs can be empty while keys are
	// still absent
	return errors.Join(
		fmt.Errorf("keys %v absent after trying every keyserver", absent),
		refusal,
		errors.Join(errs...),
	)
}

// reFingerprint matches a full OpenPGP fingerprint, of a v4 or a v5 key.
var reFingerprint = regexp.MustCompile(`^(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$`)

// splitFingerprints separates the full fingerprints in keys from the rest. gpg also
// takes key ids, which anyone can create another key for, and makepkg compares
// validpgpkeys with full fingerprints only.
func splitFingerprints(keys []string) (full, refused []string) {
	for _, key := range keys {
		if reFingerprint.MatchString(key) {
			full = append(full, key)
		} else {
			refused = append(refused, key)
		}
	}

	return full, refused
}

// recvKeysTimeout bounds one keyserver round. dirmngr does not fall back to
// another address when a keyserver resolves to one the host cannot reach, so
// without a deadline an unreachable server holds the build slot.
const recvKeysTimeout = 2 * time.Minute

// recvKeys pulls keys from one keyserver under a deadline.
func recvKeys(ctx context.Context, keyserver string, keys []string) error {
	ctx, cancel := context.WithTimeout(ctx, recvKeysTimeout)
	defer cancel()

	// -- for the same reason absentKeys uses it: these are upstream text, and gpg
	// has no positional boundary, so an option-shaped entry is read as an option.
	// One gpg accepts makes the round exit zero having fetched nothing, and one
	// taking an argument swallows the next declared key
	args := make([]string, 0, 4+len(keys))
	args = append(args, "--keyserver", keyserver, "--recv-keys", "--")
	args = append(args, keys...)

	cmd := exec.CommandContext(ctx, "gpg", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = proc.KillGroup(cmd)
	cmd.WaitDelay = time.Second

	res, err := cmd.CombinedOutput()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(res)))
	}

	return nil
}

// absentKeys returns the subset of keys the local keyring cannot resolve. An id
// naming a subkey resolves through the primary it hangs off, so resolving says
// only that the keyring holds that key material: an entry naming a primary
// resolves while a signing subkey added to it upstream is still absent, and
// makepkg cannot verify a source signed by a subkey the keyring lacks. A revoked
// or an expired key resolves too, and makepkg accepts only the expired one.
func absentKeys(ctx context.Context, keys []string) []string {
	var absent []string
	for _, key := range keys {
		// -- because the key is upstream text: without it an option-shaped entry
		// is read as a gpg option, and one gpg accepts exits zero and reads as a
		// key that is present
		if err := exec.CommandContext(ctx, "gpg", "--batch", "--list-keys", "--", key).Run(); err != nil {
			absent = append(absent, key)
		}
	}

	return absent
}

// checkout returns the sources of the tag state.git records, at the revision it
// records. A drift build gets the tag of upstream's version, for which no
// revision is recorded; unreleased checks what that tag contains.
func (p *ProtoPackage) checkout(ctx context.Context, up *upstream.Client) (string, error) {
	if p.DriftVersion != "" {
		return up.TagTree(ctx, p.Pkgbase, pkgver.Tag(p.DriftVersion))
	}
	return up.Tree(ctx, p.Pkgbase, p.State.TagVer, p.State.TagRev)
}

// srcinfoRef returns the git ref to fetch the .SRCINFO at.
func (p *ProtoPackage) srcinfoRef() string {
	if p.DriftVersion != "" {
		return pkgver.Tag(p.DriftVersion)
	}
	return p.State.TagRev
}

// readVersion sets Version to what the checkout builds. genQueue's .SRCINFO was
// fetched apart from the checkout, so a drift build, which no revision ties to
// its tag, reads the one in the checkout. Its PKGBUILD must not run on the host
// before the version is known to be released.
//
// A deadline or a shutdown says the host ran out of time, not that the package is
// broken, and any error but ErrorNotEligible reaches the purge. Without this a slow
// PKGBUILD deletes its own published build, which is the one thing the timeout must
// not be able to cause. A drift build's tag is only derived from the mirror's
// version, so what it holds says nothing about the published build either.
func (p *ProtoPackage) readVersion(ctx context.Context) error {
	var err error
	if p.DriftVersion != "" {
		p.Srcinfo, err = checkoutSrcinfo(filepath.Dir(p.Pkgbuild))
	} else {
		err = p.genSrcinfo(ctx)
	}
	if err == nil {
		err = upstream.CheckSrcinfo(p.Srcinfo, p.Pkgbase)
	}
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, upstream.ErrInvalidMeta) || p.DriftVersion != "" {
			log.Warningf("[P] %s->%s stays queued, its version can't be read: %v", p.FullRepo, p.Pkgbase, err)
			return fmt.Errorf("%w: error reading srcinfo: %w", ErrorNotEligible, err)
		}
		return fmt.Errorf("error generating srcinfo: %w", err)
	}

	p.Version = pkgver.Construct(p.Srcinfo.Pkgver, p.Srcinfo.Pkgrel, p.Srcinfo.Epoch)
	return nil
}

// takeSrcinfo keeps a .SRCINFO fetched for the queue if it is about the version to
// build. Packagers can forget to update it, and a build started with a stale one is
// refused for its version, which withdraws the published package. Without one the
// build reads the version from the checkout.
func (p *ProtoPackage) takeSrcinfo(info *srcinfo.Srcinfo) {
	if version := pkgver.Construct(info.Pkgver, info.Pkgrel, info.Epoch); version != p.Version {
		log.Infof("[QG] %s->%s ignoring its .SRCINFO, which is at %s instead of %s", p.FullRepo, p.Pkgbase, version, p.Version)
		return
	}
	p.Srcinfo = info
}

// checkoutSrcinfo parses the .SRCINFO of the checkout in dir.
func checkoutSrcinfo(dir string) (*srcinfo.Srcinfo, error) {
	file := filepath.Join(dir, ".SRCINFO")
	// a link could lead out of the checkout
	if stat, err := os.Lstat(file); err != nil {
		return nil, err
	} else if !stat.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", file)
	}
	return srcinfo.ParseFile(file)
}

// unreleased reports whether a drift build's checkout has another version than
// upstream's repo.
func (p *ProtoPackage) unreleased() bool {
	return p.DriftVersion != "" && p.Version != p.DriftVersion
}

// printSrcinfoTimeout bounds a --printsrcinfo run. makepkg sources the PKGBUILD
// to produce it, so upstream top-level code runs here, and a package that blocks
// there would hold its build slot forever: the stall and silence windows watch
// the build command, not this.
//
// Generous because real packages are slower than they look: most print in a
// couple of seconds, but mesa and linux-firmware take about 15s and
// gst-plugins-rs, which carries bounds this feature exists to rewrite, has been
// measured between 52s and 93s on an idle host. A build machine runs several
// builds at once, so the ceiling has to clear that by a wide margin or the
// rewrite lands or not depending on load. This still bounds the hang, two orders
// of magnitude under a build timeout.
const printSrcinfoTimeout = 5 * time.Minute

// printSrcinfo returns the srcinfo makepkg resolves from pkgbuild, under a
// deadline because producing it executes upstream bash.
func printSrcinfo(ctx context.Context, pkgbuild string) (*srcinfo.Srcinfo, error) {
	ctx, cancel := context.WithTimeout(ctx, printSrcinfoTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "makepkg", "--printsrcinfo", "-p", filepath.Base(pkgbuild)) //nolint:gosec
	cmd.Dir = filepath.Dir(pkgbuild)
	// the whole group, since the PKGBUILD's own top-level code may have forked:
	// killing the direct child alone leaves those behind on every deadline, one
	// leak per attempt for a package that is retried every cycle
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = proc.KillGroup(cmd)
	// a child still holding the pipe must not outlive the deadline, since
	// CombinedOutput waits on the pipe rather than on the process
	cmd.WaitDelay = time.Second

	res, err := cmd.CombinedOutput()
	if err != nil {
		// the exit status of a killed makepkg is "signal: killed", which says
		// nothing about the package. Surface the context error instead, so callers
		// can tell a host that ran out of time from a PKGBUILD that cannot parse
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("makepkg --printsrcinfo did not finish (PKGBUILD: %s): %w", pkgbuild, ctxErr)
		}

		return nil, fmt.Errorf("makepkg exit non-zero (PKGBUILD: %s): %w (%s)", pkgbuild, err, string(res))
	}

	return srcinfo.Parse(string(res))
}

func (p *ProtoPackage) genSrcinfo(ctx context.Context) error {
	if p.Srcinfo != nil {
		return nil
	}

	info, err := printSrcinfo(ctx, p.Pkgbuild)
	if err != nil {
		return err
	}
	p.Srcinfo = info

	return nil
}

var rePkgRel = regexp.MustCompile(`(?m)^pkgrel\s*=\s*(.+)$`)
