package upstream

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
)

const (
	// pacmanGnupgHome is pacman's gpg home. Its trust database says which of the keys
	// in the keyring Arch trusts.
	pacmanGnupgHome = "/etc/pacman.d/gnupg"
	// tagSignatureTimeout bounds one check, which must not hold up the build.
	tagSignatureTimeout = 30 * time.Second
	pgpSignatureBegin   = "-----BEGIN PGP SIGNATURE-----"
)

// results of checking the signature of a release tag
const (
	tagValid = "valid"
	// tagInvalid is a bad signature, one by a revoked key, or a tag object that names
	// another tag or is too large
	tagInvalid = "invalid"
	// tagUntrusted is a signature that expired, or one by a key that is unknown,
	// expired or not trusted
	tagUntrusted = "untrusted"
	tagUnsigned  = "unsigned"
	// tagFailed is a check that failed on our side
	tagFailed = "failed"
)

var tagSignatures = newTagSignatures()

// newTagSignatures creates every series at 0, since increase() does not see the
// increment a series is born with.
func newTagSignatures() *prometheus.CounterVec {
	c := promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "tag_signature_total",
		Help: "Release tags cloned from Arch, by the result of checking their signature",
	}, []string{"result"})
	for _, result := range []string{tagValid, tagInvalid, tagUntrusted, tagUnsigned, tagFailed} {
		c.WithLabelValues(result)
	}
	return c
}

// reportTagSignature counts and logs whether the tag cloned to dir is signed by an
// Arch packager. It only reports: how many tags are unsigned or signed with an
// expired key has to be known before a build can depend on it.
func (u *Client) reportTagSignature(ctx context.Context, pkgbase, dir, tag string) {
	checkCtx, cancel := context.WithTimeout(ctx, tagSignatureTimeout)
	defer cancel()

	result, err := checkTagSignature(checkCtx, dir, tag, u.gnupgHome)
	// a shutdown says nothing about the tag
	if ctx.Err() != nil {
		return
	}
	tagSignatures.WithLabelValues(result).Inc()
	if result != tagValid {
		log.Warningf("%s: signature of tag %s is %s: %v", pkgbase, tag, result, err)
	}
}

// checkTagSignature checks the tag object of tag in the clone at dir against the keys
// and the trust of gnupgHome. err is the reason for every result but tagValid.
func checkTagSignature(ctx context.Context, dir, tag, gnupgHome string) (result string, err error) {
	kind, object, err := readTag(ctx, dir, tag)
	if errors.Is(err, errTagTooLarge) {
		return tagInvalid, err
	}
	if err != nil {
		return tagFailed, err
	}
	if kind != "tag" {
		return tagUnsigned, errors.New("it is a lightweight tag")
	}
	// a signed tag object can be served under the name of another version
	if name := tagHeader(object, "tag"); name != tag {
		return tagInvalid, fmt.Errorf("the tag object is about %q", name)
	}
	// the last one, as git does it: the message can contain that line too
	begin := strings.LastIndex(object, "\n"+pgpSignatureBegin) + 1
	if begin == 0 {
		return tagUnsigned, errors.New("it has no PGP signature")
	}

	status, err := verifyDetached(ctx, gnupgHome, object[:begin], object[begin:])
	if err != nil {
		return tagFailed, err
	}
	return tagVerdict(status)
}

var errTagTooLarge = errors.New("the tag object is too large")

// readTag returns the type and the content of the object that tag points to. Its size
// is asked for first, since git's output is kept in memory.
func readTag(ctx context.Context, dir, tag string) (kind, object string, err error) {
	gitDir, ref := "--git-dir="+filepath.Join(dir, ".git"), "refs/tags/"+tag
	out, err := GitCommand(ctx, "", gitDir, "cat-file", "-s", ref).Output()
	if err != nil {
		return "", "", fmt.Errorf("unable to read the size of the tag: %w", err)
	}
	if size, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err != nil {
		return "", "", fmt.Errorf("unexpected git cat-file output %q", out)
	} else if size > MaxSrcinfoSize {
		return "", "", fmt.Errorf("%w: %d bytes", errTagTooLarge, size)
	}

	cmd := GitCommand(ctx, "", gitDir, "cat-file", "--batch")
	cmd.Stdin = strings.NewReader(ref + "\n")
	out, err = cmd.Output()
	if err != nil {
		return "", "", fmt.Errorf("unable to read the tag: %w", err)
	}

	// <id> <type> <size>, then the content
	header, content, _ := strings.Cut(string(out), "\n")
	fields := strings.Fields(header)
	if len(fields) != 3 {
		return "", "", fmt.Errorf("unexpected git cat-file output %q", header)
	}
	size, err := strconv.Atoi(fields[2])
	if err != nil || size < 0 || size > len(content) {
		return "", "", fmt.Errorf("unexpected git cat-file output %q", header)
	}
	return fields[1], content[:size], nil
}

// tagHeader returns the value of a header of a tag object, "" if it has none.
func tagHeader(object, key string) string {
	headers, _, _ := strings.Cut(object, "\n\n")
	for line := range strings.SplitSeq(headers, "\n") {
		if value, ok := strings.CutPrefix(line, key+" "); ok {
			return value
		}
	}
	return ""
}

// verifyDetached checks the detached signature sig of data against the keys of
// gnupgHome and returns gpg's status lines.
func verifyDetached(ctx context.Context, gnupgHome, data, sig string) (string, error) {
	tmp, err := os.MkdirTemp("", "tag-signature-")
	if err != nil {
		return "", err
	}
	defer func() {
		_ = os.RemoveAll(tmp)
	}()
	dataFile, sigFile := filepath.Join(tmp, "data"), filepath.Join(tmp, "sig")
	for file, content := range map[string]string{dataFile: data, sigFile: sig} {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			return "", err
		}
	}

	var status, stderr bytes.Buffer
	// --lock-never, since the directory is root's and gpg cannot create a lock in it
	cmd := exec.CommandContext(ctx, "gpg", "--homedir", gnupgHome, "--no-permission-warning", "--lock-never", "--batch",
		"--status-fd", "1", "--verify", sigFile, dataFile)
	cmd.Stdout, cmd.Stderr = &status, &stderr
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	// gpg exits non-zero for a bad signature and for a missing key alike, so only an
	// exit without a status is a failed check
	if status.Len() == 0 || ctx.Err() != nil {
		return "", fmt.Errorf("no answer from gpg: %w (%s)", errors.Join(ctx.Err(), err), strings.TrimSpace(stderr.String()))
	}
	return status.String(), nil
}

// tagVerdict reads gpg's status lines. A tag is only valid if every signature on it is
// good and by a key pacman trusts. Being in the keyring is not enough: it also holds
// keys Arch revoked, and only the trust shows that.
func tagVerdict(status string) (result string, err error) {
	signatures, trusted, good := 0, 0, false
	var reason string
	for line := range strings.SplitSeq(status, "\n") {
		line, ok := strings.CutPrefix(line, "[GNUPG:] ")
		if !ok {
			continue
		}
		keyword, value, _ := strings.Cut(line, " ")
		switch keyword {
		case "ERROR":
			// without its keyring gpg reports every key as unknown
			if strings.HasPrefix(value, "add_keyblock_resource") || strings.HasPrefix(value, "keydb_search") {
				return tagFailed, errors.New(line)
			}
		// NODATA: what the tag has in place of a signature is none
		case "BADSIG", "REVKEYSIG", "NODATA":
			return tagInvalid, errors.New(line)
		case "GOODSIG":
			signatures, good = signatures+1, true
		case "ERRSIG", "EXPSIG", "EXPKEYSIG":
			signatures, good, reason = signatures+1, false, line
		case "TRUST_FULLY", "TRUST_ULTIMATE":
			if good {
				trusted++
			}
		case "TRUST_UNDEFINED", "TRUST_NEVER", "TRUST_MARGINAL":
			reason = line
		}
	}
	switch {
	case signatures == 0:
		return tagFailed, errors.New("gpg gave no verdict")
	case trusted < signatures:
		return tagUntrusted, errors.New(cmp.Or(reason, "gpg gave no trust"))
	}
	return tagValid, nil
}
