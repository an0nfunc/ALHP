package upstream

import (
	"cmp"
	"os"
	"path/filepath"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// gpg trusts keys it created itself ultimately, so those made here are trusted.
//
// not parallel: the environment holds the keyring and git's settings
func TestTagSignature(t *testing.T) { //nolint:paralleltest
	testkit.IsolateGit(t)
	testkit.Keyring(t)

	packager, stranger := testkit.NewKey(t, "packager", "never"), testkit.NewKey(t, "stranger", "never")
	untrusted := testkit.NewKey(t, "untrusted", "never")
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
		// reason is part of what the log says about it
		reason string
		// home replaces the directory of the keyring, which has every key but the stranger's
		home string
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
		{name: "tag object too large", tag: sign(packager), change: forge(testkit.Tag, func(s string) string {
			return strings.Replace(s, "release", strings.Repeat("x", MaxSrcinfoSize), 1)
		}), want: tagInvalid, reason: "too large"},
		{name: "unknown key", tag: sign(stranger), want: tagUntrusted},
		{name: "key not trusted", tag: sign(untrusted), want: tagUntrusted},
		{name: "expired key", tag: append([]string{"-c", "gpg.program=" + agedGPG}, sign(expired)...), want: tagUntrusted},
		{name: "revoked key", tag: sign(revoked), want: tagInvalid},
		{name: "no keyring", tag: sign(packager), home: filepath.Join(t.TempDir(), "absent"), want: tagFailed},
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
	testkit.GPG(t, "--yes", "--delete-secret-and-public-key", stranger)
	ownertrust := filepath.Join(t.TempDir(), "ownertrust")
	if err := os.WriteFile(ownertrust, []byte(untrusted+":2:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testkit.GPG(t, "--import-ownertrust", ownertrust)

	for i, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			u := testUpstream(t, bases[i], gitClone)
			u.gnupgHome = cmp.Or(tt.home, os.Getenv("GNUPGHOME"))
			hook := logtest.NewGlobal()

			dir, err := u.Tree(t.Context(), testkit.Pkgbase, testkit.Tag, revs[i])
			if err != nil {
				t.Fatalf("tree = %v, but the signature decides nothing", err)
			}
			got, reason := checkTagSignature(t.Context(), dir, testkit.Tag, u.gnupgHome)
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
			case tt.want != tagValid && (len(warnings) != 1 || !strings.Contains(warnings[0], tt.want) || !strings.Contains(warnings[0], tt.reason)):
				t.Errorf("warnings = %q, want one that says %s and %q", warnings, tt.want, tt.reason)
			}
		})
	}
}

// One signature that is not trusted must not hide behind one that is.
func TestTagVerdict(t *testing.T) {
	t.Parallel()

	const (
		good     = "[GNUPG:] GOODSIG 1 a\n"
		trusted  = good + "[GNUPG:] TRUST_FULLY 0 pgp\n"
		marginal = good + "[GNUPG:] TRUST_MARGINAL 0 pgp\n"
		bad      = "[GNUPG:] BADSIG 2 b\n"
		unknown  = "[GNUPG:] ERRSIG 3 22 10 00 1 9 -\n"
		expired  = "[GNUPG:] EXPKEYSIG 4 d\n[GNUPG:] TRUST_FULLY 0 pgp\n"
	)
	for status, want := range map[string]string{
		trusted: tagValid, trusted + trusted: tagValid, good + "[GNUPG:] TRUST_ULTIMATE 0 pgp\n": tagValid,
		good: tagUntrusted, marginal: tagUntrusted, unknown: tagUntrusted, expired: tagUntrusted,
		trusted + marginal: tagUntrusted, unknown + trusted: tagUntrusted, trusted + unknown: tagUntrusted, trusted + expired: tagUntrusted,
		trusted + bad: tagInvalid, bad + trusted: tagInvalid, "[GNUPG:] NODATA 4\n": tagInvalid,
		"[GNUPG:] ERROR keydb_search 1\n" + unknown: tagFailed,
		"": tagFailed, "GOODSIG 1 a\nTRUST_FULLY 0 pgp\n": tagFailed,
	} {
		if got, err := tagVerdict(status); got != want || (err == nil) != (want == tagValid) {
			t.Errorf("tagVerdict(%q) = %s, %v, want %s", status, got, err, want)
		}
	}
}
