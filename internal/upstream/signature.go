package upstream

import (
	"bytes"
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
	archKeyring = "/usr/share/pacman/keyrings/archlinux.gpg"
	// tagSignatureTimeout bounds one check, which must not hold up its build.
	tagSignatureTimeout = 30 * time.Second
	pgpSignatureBegin   = "-----BEGIN PGP SIGNATURE-----"
)

// results of checking the signature of a release tag
const (
	tagValid = "valid"
	// tagInvalid is a bad signature, one by a revoked key, or a tag object that is
	// about another tag
	tagInvalid  = "invalid"
	tagUnsigned = "unsigned"
	// tagUnchecked is no verdict: an unknown or expired key, or a check that failed
	tagUnchecked = "unchecked"
)

var tagSignatures = newTagSignatures()

// newTagSignatures creates every series at 0, since increase() does not see the
// increment a series is born with.
func newTagSignatures() *prometheus.CounterVec {
	c := promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "tag_signature_total",
		Help: "Release tags cloned from Arch, by the result of checking their signature",
	}, []string{"result"})
	for _, result := range []string{tagValid, tagInvalid, tagUnsigned, tagUnchecked} {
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

	result, err := checkTagSignature(checkCtx, dir, tag, u.keyring)
	// a shutdown says nothing about the tag
	if ctx.Err() != nil {
		return
	}
	tagSignatures.WithLabelValues(result).Inc()
	if result != tagValid {
		log.Warningf("%s: signature of tag %s is %s: %v", pkgbase, tag, result, err)
	}
}

// checkTagSignature checks the tag object of tag in the clone at dir against keyring.
// err is the reason for every result but tagValid.
func checkTagSignature(ctx context.Context, dir, tag, keyring string) (result string, err error) {
	kind, object, err := readTag(ctx, dir, tag)
	if err != nil {
		return tagUnchecked, err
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

	status, err := gpgv(ctx, keyring, object[:begin], object[begin:])
	if err != nil {
		return tagUnchecked, err
	}
	return tagVerdict(status)
}

// readTag returns the type and the content of the object that tag points to.
func readTag(ctx context.Context, dir, tag string) (kind, object string, err error) {
	cmd := GitCommand(ctx, "", "--git-dir="+filepath.Join(dir, ".git"), "cat-file", "--batch")
	cmd.Stdin = strings.NewReader("refs/tags/" + tag + "\n")
	out, err := cmd.Output()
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

// gpgv checks the detached signature sig of data and returns gpgv's status lines.
func gpgv(ctx context.Context, keyring, data, sig string) (string, error) {
	tmp, err := os.MkdirTemp("", "tag-signature-")
	if err != nil {
		return "", err
	}
	defer func() {
		_ = os.RemoveAll(tmp)
	}()

	// gpgv reads no armored keyring, and pacman's is one. Converted for every check,
	// so an update of the keyring package needs no restart.
	ring := filepath.Join(tmp, "ring.gpg")
	if err := runGPG(ctx, nil, "gpg", "--batch", "--homedir", tmp, "--output", ring, "--dearmor", "--", keyring); err != nil {
		return "", fmt.Errorf("unable to read the keyring: %w", err)
	}

	dataFile, sigFile := filepath.Join(tmp, "data"), filepath.Join(tmp, "sig")
	for file, content := range map[string]string{dataFile: data, sigFile: sig} {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			return "", err
		}
	}

	var status bytes.Buffer
	err = runGPG(ctx, &status, "gpgv", "--homedir", tmp, "--status-fd", "1", "--keyring", ring, "--", sigFile, dataFile)
	// gpgv exits non-zero for a bad signature and for a missing key alike, so only
	// an exit without a status is a failed check
	if status.Len() == 0 || ctx.Err() != nil {
		return "", fmt.Errorf("no answer from gpgv: %w", errors.Join(ctx.Err(), err))
	}
	return status.String(), nil
}

// runGPG runs one of the gpg tools and puts what it says into the error.
func runGPG(ctx context.Context, stdout *bytes.Buffer, tool string, args ...string) error {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Stderr = &stderr
	if stdout != nil {
		cmd.Stdout = stdout
	}
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w (%s)", tool, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// tagVerdict reads gpgv's status lines. One bad signature outweighs a good one.
func tagVerdict(status string) (result string, err error) {
	result, err = tagUnchecked, errors.New("gpgv gave no verdict")
	for line := range strings.SplitSeq(status, "\n") {
		line, ok := strings.CutPrefix(line, "[GNUPG:] ")
		if !ok {
			continue
		}
		keyword, _, _ := strings.Cut(line, " ")
		switch keyword {
		case "BADSIG", "REVKEYSIG":
			return tagInvalid, errors.New(line)
		case "GOODSIG":
			result, err = tagValid, nil
		case "ERRSIG", "EXPSIG", "EXPKEYSIG":
			if result != tagValid {
				err = errors.New(line)
			}
		}
	}
	return result, err
}
