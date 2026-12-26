package pkgfile

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// withSigningKeys restores the loaded keys after the test.
func withSigningKeys(t *testing.T, keys ...string) {
	t.Helper()

	prev := signingKeys
	signingKeys = keys
	t.Cleanup(func() { signingKeys = prev })
}

// not parallel: the keyring is chosen by an environment variable
func TestLoadSigningKeys(t *testing.T) { //nolint:paralleltest
	testkit.Keyring(t)
	withSigningKeys(t)

	if err := LoadSigningKeys(nil); err == nil || !strings.Contains(err.Error(), "signing_keys") {
		t.Errorf("no secret key: got %v, want an error naming signing_keys", err)
	}
	first := testkit.NewKey(t, "first", "never")
	if err := LoadSigningKeys(nil); err != nil || !slices.Equal(signingKeys, []string{first}) {
		t.Errorf("one secret key: got %v, %v, want %s", signingKeys, err, first)
	}
	second := testkit.NewKey(t, "second", "never")
	if err := LoadSigningKeys(nil); err == nil || !strings.Contains(err.Error(), "signing_keys") {
		t.Errorf("two secret keys: got %v, want an error naming signing_keys", err)
	}

	old := testkit.NewKey(t, "old", "never")
	testkit.GPG(t, "--yes", "--delete-secret-keys", old)
	if err := LoadSigningKeys([]string{strings.ToLower(second), old}); err != nil || SigningKey() != second ||
		!slices.Equal(signingKeys, []string{second, old}) {
		t.Errorf("configured: got %v, %v, want %s and %s", signingKeys, err, second, old)
	}
	absent := strings.Repeat("A", 40)
	for _, bad := range [][]string{{second[24:]}, {absent}, {second, absent}, {old, second}} {
		if err := LoadSigningKeys(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

// not parallel: the keyring is chosen by an environment variable
func TestSignNamesTheKey(t *testing.T) { //nolint:paralleltest
	testkit.Keyring(t)
	testkit.NewKey(t, "default", "never")
	second := testkit.NewKey(t, "second", "never")
	withSigningKeys(t, second)

	pkg := Package(filepath.Join(t.TempDir(), "foo-1.0-1-x86_64.pkg.tar.zst"))
	if err := os.WriteFile(string(pkg), []byte("package"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Sign(string(pkg), string(pkg)+".sig"); err != nil {
		t.Fatal(err)
	}
	if valid, err := pkg.HasValidSignature(); err != nil || !valid {
		t.Errorf("HasValidSignature() = %t, %v, want a signature by the second key", valid, err)
	}
}

// not parallel: the keyring is chosen by an environment variable
func TestHasValidSignature(t *testing.T) { //nolint:paralleltest
	testkit.Keyring(t)

	past := []string{"--faked-system-time", "20200101T000000"}
	ours := testkit.NewKey(t, "ours", "never", past...)
	old := testkit.NewKey(t, "old", "never")
	stranger := testkit.NewKey(t, "stranger", "never")
	expired := testkit.NewKey(t, "expired", "1d", past...)
	revoked := testkit.NewKey(t, "revoked", "never")
	gone := testkit.NewKey(t, "gone", "never")
	withSigningKeys(t, ours, old, expired, revoked, gone)

	sign := func(key string, extra ...string) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			t.Helper()
			testkit.GPG(t, append(extra, "--local-user", key, "--output", path+".sig", "--detach-sign", path)...)
		}
	}
	write := func(t *testing.T, path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name    string
		prepare func(t *testing.T, path string)
		want    bool
		wantErr bool
	}{
		{name: "ours", prepare: sign(ours), want: true},
		{name: "ours, an older key", prepare: sign(old), want: true},
		{name: "another key", prepare: sign(stranger)},
		{name: "ours and another key", prepare: sign(ours, "--local-user", stranger)},
		{name: "expired key", prepare: sign(expired, past...)},
		{name: "expired key that signs", prepare: func(t *testing.T, path string) {
			t.Helper()
			withSigningKeys(t, expired, ours)
			sign(expired, past...)(t, path)
		}, wantErr: true},
		{name: "expired signature", prepare: sign(ours, append([]string{"--default-sig-expire", "1d"}, past...)...)},
		{name: "revoked key", prepare: func(t *testing.T, path string) {
			t.Helper()
			sign(revoked)(t, path)
			testkit.RevokeKey(t, revoked)
		}},
		{name: "changed package", prepare: func(t *testing.T, path string) {
			t.Helper()
			sign(ours)(t, path)
			write(t, path, "other")
		}},
		{name: "no signature file", prepare: func(*testing.T, string) {}},
		{name: "empty signature file", prepare: func(t *testing.T, path string) { t.Helper(); write(t, path+".sig", "") }},
		{name: "not a signature", prepare: func(t *testing.T, path string) { t.Helper(); write(t, path+".sig", "text") }},
		{name: "no package", prepare: func(t *testing.T, path string) {
			t.Helper()
			sign(ours)(t, path)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}, wantErr: true},
		// opens, and fails on the first read
		{name: "package unreadable", prepare: func(t *testing.T, path string) {
			t.Helper()
			sign(ours)(t, path)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, wantErr: true},
		{name: "signature file unreadable", prepare: func(t *testing.T, path string) {
			t.Helper()
			if err := os.Mkdir(path+".sig", 0o700); err != nil {
				t.Fatal(err)
			}
		}, wantErr: true},
		{name: "key missing from the keyring", prepare: func(t *testing.T, path string) {
			t.Helper()
			sign(gone)(t, path)
			testkit.GPG(t, "--yes", "--delete-secret-and-public-key", gone)
		}, wantErr: true},
		{name: "gpg not able to run", prepare: func(t *testing.T, path string) {
			t.Helper()
			sign(ours)(t, path)
			t.Setenv("GNUPGHOME", filepath.Join(path, "absent"))
		}, wantErr: true},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "foo-1.0-1-x86_64.pkg.tar.zst")
			write(t, path, "package")
			tt.prepare(t, path)

			got, err := Package(path).HasValidSignature()
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("HasValidSignature() = %t, %v, want %t, error %t", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// gpg exits 2 on a good signature when it cannot write its trustdb.
func TestVerdict(t *testing.T) {
	t.Parallel()

	key := strings.Repeat("A", 40)
	good := "[GNUPG:] KEYEXPIRED 1\n[GNUPG:] GOODSIG AAAA name\n[GNUPG:] VALIDSIG SUB 2026-01-01 1 0 4 0 22 10 00 " + key + "\n"
	for _, tt := range []struct {
		name, status   string
		valid, decided bool
	}{
		{"good, with an unrelated expired key", good, true, true},
		{"good, then a failure", good + "[GNUPG:] FAILURE gpg-exit 33554433\n", true, true},
		{"only GOODSIG", "[GNUPG:] GOODSIG AAAA name\n", false, false},
		{"nothing", "", false, false},
		{"only a failure", "[GNUPG:] FAILURE gpg-exit 33554433\n", false, false},
	} {
		if valid, decided := verdict(tt.status, []string{key}); valid != tt.valid || decided != tt.decided {
			t.Errorf("%s: verdict() = %t, %t, want %t, %t", tt.name, valid, decided, tt.valid, tt.decided)
		}
	}
}
