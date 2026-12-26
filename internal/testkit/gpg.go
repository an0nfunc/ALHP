package testkit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// NeedTools skips the test when one of tools is not installed.
func NeedTools(t *testing.T, tools ...string) {
	t.Helper()

	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
}

// Keyring points GNUPGHOME at an empty throwaway keyring. Not below t.TempDir,
// whose path can be too long for the agent's socket.
func Keyring(t *testing.T) {
	t.Helper()

	NeedTools(t, "gpg", "gpgconf")
	home, err := os.MkdirTemp("", "gpg") //nolint:usetesting
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GNUPGHOME", home)
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		_ = os.RemoveAll(home)
	})
}

// GPG runs gpg on the keyring of the test and returns its output.
func GPG(t *testing.T, args ...string) string {
	t.Helper()

	out, err := exec.Command("gpg", append([]string{"--batch", "--quiet", "--passphrase", ""}, args...)...).Output() //nolint:gosec
	if err != nil {
		t.Fatalf("gpg %q: %v", args, err)
	}
	return string(out)
}

// NewKey creates a signing key and returns its fingerprint. extra are options for
// gpg, such as a faked system time.
func NewKey(t *testing.T, name, expire string, extra ...string) string {
	t.Helper()

	GPG(t, append(extra, "--quick-generate-key", name, "ed25519", "sign", expire)...)
	for line := range strings.SplitSeq(GPG(t, "--with-colons", "--list-secret-keys", "="+name), "\n") {
		if fields := strings.Split(line, ":"); fields[0] == "fpr" {
			return fields[9]
		}
	}
	t.Fatalf("no key %s", name)
	return ""
}

// RevokeKey imports the revocation certificate gpg wrote next to the key.
func RevokeKey(t *testing.T, key string) {
	t.Helper()

	path := filepath.Join(os.Getenv("GNUPGHOME"), "openpgp-revocs.d", key+".rev")
	content, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	// gpg puts a colon in front of the armor against accidental use
	if err := os.WriteFile(path, []byte(strings.Replace(string(content), "\n:-----", "\n-----", 1)), 0o600); err != nil { //nolint:gosec
		t.Fatal(err)
	}
	GPG(t, "--import", path)
}
