package pkgfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

var fingerprint = regexp.MustCompile(`^[0-9A-F]{40}$`)

// signingKeys are the primary fingerprints whose signatures count as ours. The
// first one signs. Set once at startup by LoadSigningKeys.
var signingKeys []string

var errNoSigningKeys = errors.New("no signing keys loaded")

// LoadSigningKeys sets the keys that sign and are accepted, from the setting
// signing_keys or, without it, from the only secret key in the keyring. Several
// secret keys are refused: gpg would pick one of them on its own.
func LoadSigningKeys(configured []string) error {
	secret, err := secretKeys()
	if err != nil {
		return err
	}
	if len(configured) == 0 {
		if len(secret) != 1 {
			return fmt.Errorf("found %d secret keys in the keyring, set signing_keys to the fingerprint to sign with", len(secret))
		}
		signingKeys = secret
		return nil
	}

	keys := make([]string, 0, len(configured))
	for _, key := range configured {
		key = strings.ToUpper(key)
		if !fingerprint.MatchString(key) {
			return fmt.Errorf("signing_keys: %q is not a full fingerprint (40 hex digits)", key)
		}
		keys = append(keys, key)
	}
	// a mistyped key would have every published package count as signed by a stranger
	if !slices.Contains(secret, keys[0]) {
		return fmt.Errorf("signing_keys: %s is not the primary fingerprint of a secret key in the keyring", keys[0])
	}
	signingKeys = keys
	return nil
}

// SigningKey is the fingerprint of the key that signs.
func SigningKey() string {
	if len(signingKeys) == 0 {
		return ""
	}
	return signingKeys[0]
}

// secretKeys lists the primary fingerprints of all secret keys in the keyring.
func secretKeys() ([]string, error) {
	var stderr bytes.Buffer
	cmd := exec.Command("gpg", "--batch", "--with-colons", "--list-secret-keys")
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("error listing secret keys: %w (%s)", err, stderr.String())
	}

	var keys []string
	primary := false
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Split(line, ":")
		switch {
		case fields[0] == "sec":
			primary = true
		case fields[0] == "fpr" && primary && len(fields) > 9:
			// the first fpr after sec is the primary key's, later ones are subkeys'
			keys = append(keys, fields[9])
			primary = false
		}
	}
	return keys, nil
}

// Sign writes a detached signature of the file at path to sigPath, which must
// not exist yet.
func Sign(path, sigPath string) error {
	if len(signingKeys) == 0 {
		return errNoSigningKeys
	}
	cmd := exec.Command("gpg", "--batch", "--no-armor", "--local-user", SigningKey(), //nolint:gosec
		"--output", sigPath, "--detach-sign", path)
	if res, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("error signing %s: %w (%s)", path, err, res)
	}
	return nil
}

// readRecorder keeps the error a read ended with. gpg takes a file it cannot
// read to the end for a shorter one and calls the signature bad, so the package
// is read here and not by gpg.
type readRecorder struct {
	r   io.Reader
	err error
}

func (r *readRecorder) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}
	return n, err //nolint:wrapcheck
}

// HasValidSignature returns if package has a detached signature by one of our
// keys. false is a verdict about the package; whatever keeps gpg from reaching
// one is an error.
func (pkg Package) HasValidSignature() (bool, error) {
	if len(signingKeys) == 0 {
		return false, errNoSigningKeys
	}

	f, err := os.Open(string(pkg))
	if err != nil {
		return false, err
	}
	defer func() {
		_ = f.Close()
	}()
	sigPath := string(pkg) + ".sig"
	if _, err := os.ReadFile(sigPath); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}

	var stdout, stderr bytes.Buffer
	data := &readRecorder{r: f}
	cmd := exec.Command("gpg", "--batch", "--status-fd", "1", "--verify", sigPath, "-")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = data, &stdout, &stderr
	runErr := cmd.Run()
	if data.err != nil {
		return false, data.err
	}

	valid, decided := verdict(stdout.String(), signingKeys)
	if !decided {
		return false, fmt.Errorf("no verdict on the signature of %s: %w (%s)", string(pkg), errors.Join(errNoVerdict, runErr), stderr.String())
	}
	return valid, nil
}

var errNoVerdict = errors.New("gpg could not check it")

// verdict reads gpg's status lines. The exit code is not used: gpg exits 2 for a
// broken signature and for a full disk alike, and 0 for an expired key.
//
// Signatures made with a now-expired key (EXPKEYSIG) or with an expired
// signature timestamp (EXPSIG) are invalid. KEYEXPIRED is intentionally not
// matched because GnuPG may emit it for unrelated expired keys in the keyring, not
// just the signing key of this signature.
func verdict(status string, accepted []string) (valid, decided bool) {
	good, ours := false, false
	for line := range strings.SplitSeq(status, "\n") {
		line, ok := strings.CutPrefix(line, "[GNUPG:] ")
		if !ok {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		// NODATA: the file holds no detached signature
		case "BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NODATA":
			return false, true
		case "ERRSIG":
			return false, false
		case "GOODSIG":
			good = true
		case "VALIDSIG":
			// the last field is the primary key's fingerprint
			if !slices.Contains(accepted, fields[len(fields)-1]) {
				return false, true
			}
			ours = true
		}
	}
	return good && ours, good && ours
}
