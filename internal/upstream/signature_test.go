package upstream

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// exportKeyring writes an armored keyring of keys, like the one pacman has.
func exportKeyring(t *testing.T, keys ...string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "keyring.gpg")
	ring := testkit.GPG(t, append([]string{"--armor", "--export"}, keys...)...)
	if err := os.WriteFile(path, []byte(ring), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// not parallel: the environment holds the keyring and git's settings
func TestTagSignature(t *testing.T) { //nolint:paralleltest
	testkit.NeedTools(t, "gpgv")
	testkit.IsolateGit(t)
	testkit.Keyring(t)

	packager, stranger := testkit.NewKey(t, "packager", "never"), testkit.NewKey(t, "stranger", "never")
	revoked := testkit.NewKey(t, "revoked", "never")
	// the key expired after it made the signature
	const longAgo = "20200101T000000"
	expired := testkit.NewKey(t, "expired", "2020-02-01", "--faked-system-time", longAgo)
	agedGPG := filepath.Join(t.TempDir(), "gpg")
	if err := os.WriteFile(agedGPG, []byte("#!/bin/sh\nexec gpg --faked-system-time "+longAgo+" \"$@\"\n"), 0o700); err != nil { //nolint:gosec
		t.Fatal(err)
	}

	makeTag := func(args ...string) []string { return append([]string{"tag", "-f"}, args...) }
	sign := func(key string) []string { return makeTag("-s", "-u", key, "-m", "release", testkit.Tag) }
	const other = "9-9"
	// the tag object stays as it was signed, but the ref of the requested tag points to
	// what edit makes of it
	forge := func(tag string, edit func(string) string) func(t *testing.T, git func(...string) string) {
		return func(t *testing.T, git func(...string) string) {
			t.Helper()
			object := filepath.Join(t.TempDir(), "object")
			// git() trims the newline the signature ends with
			if err := os.WriteFile(object, []byte(edit(git("cat-file", "tag", tag)+"\n")), 0o600); err != nil {
				t.Fatal(err)
			}
			git("update-ref", "refs/tags/"+testkit.Tag, git("hash-object", "-t", "tag", "-w", object))
		}
	}

	tests := []struct {
		name string
		// tag is the git command that makes the tag; none leaves the unsigned one
		tag    []string
		change func(t *testing.T, git func(...string) string)
		// ring makes the keyring; nil is one with every key but the stranger's
		ring func(t *testing.T) string
		want string
	}{
		{name: "signed by a packager", tag: sign(packager), want: tagValid},
		{name: "unsigned", want: tagUnsigned},
		{name: "lightweight", tag: makeTag(testkit.Tag, "main"), want: tagUnsigned},
		{name: "message changed", tag: sign(packager), change: forge(testkit.Tag, func(s string) string {
			return strings.Replace(s, "release", "changed", 1)
		}), want: tagInvalid},
		{name: "signed tag of another version", tag: makeTag("-s", "-u", packager, "-m", "release", other),
			change: forge(other, func(s string) string { return s }), want: tagInvalid},
		{name: "unknown key", tag: sign(stranger), want: tagUnchecked},
		{name: "expired key", tag: append([]string{"-c", "gpg.program=" + agedGPG}, sign(expired)...), want: tagUnchecked},
		{name: "revoked key", tag: sign(revoked), want: tagInvalid},
		{name: "no keyring", tag: sign(packager), ring: func(t *testing.T) string {
			t.Helper()
			return filepath.Join(t.TempDir(), "absent")
		}, want: tagUnchecked},
	}

	// signed before the key is revoked, since gpg does not sign with one that is
	bases := make([]string, len(tests))
	revs := make([]string, len(tests))
	for i, tt := range tests {
		base, _, git := taggedPkgRepo(t)
		if tt.tag != nil {
			git(tt.tag...)
		}
		if tt.change != nil {
			tt.change(t, git)
		}
		bases[i], revs[i] = base, git("rev-parse", "refs/tags/"+testkit.Tag)
	}
	testkit.RevokeKey(t, revoked)
	ring := exportKeyring(t, packager, revoked, expired)

	for i, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			u := testUpstream(t, bases[i], gitClone)
			u.keyring = ring
			if tt.ring != nil {
				u.keyring = tt.ring(t)
			}
			hook := logtest.NewGlobal()

			dir, err := u.Tree(t.Context(), testkit.Pkgbase, testkit.Tag, revs[i])
			if err != nil {
				t.Fatalf("tree = %v, but the signature decides nothing", err)
			}
			got, reason := checkTagSignature(t.Context(), dir, testkit.Tag, u.keyring)
			if got != tt.want || (reason == nil) != (tt.want == tagValid) {
				t.Errorf("checkTagSignature() = %s, %v, want %s", got, reason, tt.want)
			}

			var warnings []string
			for _, e := range hook.AllEntries() {
				if e.Level == log.WarnLevel {
					warnings = append(warnings, e.Message)
				}
			}
			switch {
			case tt.want == tagValid && len(warnings) != 0:
				t.Errorf("warned about a valid signature: %q", warnings)
			case tt.want != tagValid && (len(warnings) != 1 || !strings.Contains(warnings[0], tt.want)):
				t.Errorf("warnings = %q, want one that says %s", warnings, tt.want)
			}
		})
	}
}

// One bad signature must not hide behind a good one.
func TestTagVerdict(t *testing.T) {
	t.Parallel()

	const good, bad, unknown = "[GNUPG:] GOODSIG 1 a\n", "[GNUPG:] BADSIG 2 b\n", "[GNUPG:] ERRSIG 3 22 10 00 1 9 -\n"
	for status, want := range map[string]string{
		good: tagValid, good + bad: tagInvalid, bad + good: tagInvalid, good + unknown: tagValid, unknown + good: tagValid,
		unknown: tagUnchecked, "": tagUnchecked, "GOODSIG 1 a\n": tagUnchecked,
	} {
		if got, err := tagVerdict(status); got != want || (err == nil) != (want == tagValid) {
			t.Errorf("tagVerdict(%q) = %s, %v, want %s", status, got, err, want)
		}
	}
}
