package pkgfile

import (
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestPackagePkgbase(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		members []testkit.TarMember
		want    string
		wantErr bool
	}{
		{
			name: "pkgbase matches pkgname",
			members: []testkit.TarMember{
				{Name: PkginfoName, Content: testkit.PkgInfo("foo", "foo")},
				{Name: "usr/bin/foo", Content: []byte("payload")},
			},
			want: "foo",
		},
		{
			// the case the whole change exists for: the filename says one thing
			// and the owning pkgbase says another
			name: "split package reports its base",
			members: []testkit.TarMember{
				{Name: PkginfoName, Content: testkit.PkgInfo(testkit.RabbitmqAdm, testkit.RabbitmqBase)},
				{Name: "usr/bin/rabbitmqadmin", Content: []byte("payload")},
			},
			want: testkit.RabbitmqBase,
		},
		{
			name: "no pkgbase line",
			members: []testkit.TarMember{
				{Name: PkginfoName, Content: testkit.PkgInfo("foo", "")},
			},
			wantErr: true,
		},
		{
			name: "no .PKGINFO at all",
			members: []testkit.TarMember{
				{Name: "usr/bin/foo", Content: []byte("payload")},
			},
			wantErr: true,
		},
		{
			// makepkg writes .PKGINFO third, after .BUILDINFO and .MTREE, so
			// anything that buries it deeper is not one of ours and must not cost
			// a full archive walk to reject
			name:    "beyond the member bound",
			members: buriedPkginfo(),
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "test-1.0-1-x86_64.pkg.tar.zst")
			testkit.WriteTestPackage(t, path, tt.members)

			got, err := Package(path).Pkgbase()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Pkgbase: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPackageInstalled(t *testing.T) {
	t.Parallel()

	pkginfo := testkit.TarMember{Name: PkginfoName, Content: testkit.PkgInfo("foo", "foo")}
	for _, tt := range []struct {
		name      string
		buildinfo string
		want      map[string]string
	}{
		{name: "as makepkg writes it", buildinfo: "format = 2\npkgname = foo\ninstalled = glibc-2.42+r3-1-x86_64\n" +
			"installed = lib32-gcc-libs-1:15.2.1-1.1-x86_64\n",
			want: map[string]string{"glibc": "2.42+r3-1", "lib32-gcc-libs": "1:15.2.1-1.1"}},
		{name: "no installed packages", buildinfo: "format = 2\n"},
		{name: "malformed", buildinfo: "installed = glibc\n"},
		{name: "no .BUILDINFO"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			members := []testkit.TarMember{pkginfo}
			if tt.buildinfo != "" {
				members = []testkit.TarMember{{Name: ".BUILDINFO", Content: []byte(tt.buildinfo)}, pkginfo}
			}
			path := filepath.Join(t.TempDir(), "foo-1.0-1-x86_64.pkg.tar.zst")
			testkit.WriteTestPackage(t, path, members)

			got, err := Package(path).Installed()
			if (err != nil) != (tt.want == nil) || !maps.Equal(got, tt.want) {
				t.Errorf("Installed() = %v, %v, want %v", got, err, tt.want)
			}
		})
	}
}

// buriedPkginfo puts .PKGINFO one member past where we stop looking.
func buriedPkginfo() []testkit.TarMember {
	members := make([]testkit.TarMember, 0, maxPkginfoMembers+1)
	for i := range maxPkginfoMembers {
		members = append(members, testkit.TarMember{Name: "usr/share/filler" + strconv.Itoa(i), Content: []byte("x")})
	}
	return append(members, testkit.TarMember{Name: PkginfoName, Content: testkit.PkgInfo("foo", "foo")})
}

func TestPackagePkgbaseCorruptArchive(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "test-1.0-1-x86_64.pkg.tar.zst")
	if err := os.WriteFile(path, []byte("not a zstd stream"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Package(path).Pkgbase(); err == nil {
		t.Error("expected an error for a corrupt archive")
	}
}

func TestPackagePkgbaseMissingFile(t *testing.T) {
	t.Parallel()

	_, err := Package(filepath.Join(t.TempDir(), "absent-1.0-1-x86_64.pkg.tar.zst")).Pkgbase()
	if !os.IsNotExist(err) {
		t.Errorf("expected a not-exist error, got %v", err)
	}
}

// TestPackageIsDebug covers a pkgname that merely ends in -debug. ruby's debug
// package is named like the ruby-debug gem, and the name alone published one over
// the other: https://somegit.dev/ALHP/ALHP.GO/issues/282
func TestPackageIsDebug(t *testing.T) {
	t.Parallel()

	withXdata := func(pkgname, pkgbase, xdata string) []testkit.TarMember {
		body := append(testkit.PkgInfo(pkgname, pkgbase), xdata...)
		return []testkit.TarMember{{Name: PkginfoName, Content: body}}
	}

	tests := []struct {
		name     string
		filename string
		members  []testkit.TarMember
		want     bool
	}{
		{
			name:     "debug package",
			filename: "ruby-debug-3.4.3-2.1-x86_64.pkg.tar.zst",
			members:  withXdata("ruby-debug", "ruby", "xdata = pkgtype=debug\n"),
			want:     true,
		},
		{
			name:     "package named like a debug package",
			filename: "ruby-debug-1.11.1-1.1-x86_64.pkg.tar.zst",
			members:  withXdata("ruby-debug", "ruby-debug", "xdata = pkgtype=pkg\n"),
			want:     false,
		},
		{
			name:     "split package named like a debug package",
			filename: "foo-debug-1.0-1-x86_64.pkg.tar.zst",
			members:  withXdata("foo-debug", "foo", "xdata = pkgtype=split\n"),
			want:     false,
		},
		{
			name:     "no pkgtype falls back to the name",
			filename: "foo-debug-1.0-1-x86_64.pkg.tar.zst",
			members:  withXdata("foo-debug", "foo", ""),
			want:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), tt.filename)
			testkit.WriteTestPackage(t, path, tt.members)

			got, err := Package(path).IsDebug()
			if err != nil {
				t.Fatalf("IsDebug: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %t, want %t", got, tt.want)
			}
		})
	}
}

// A name without the suffix is settled without opening the archive, which is
// what keeps IsDebug cheap on every artifact it is asked about.
func TestPackageIsDebugPlainNameNotRead(t *testing.T) {
	t.Parallel()

	got, err := Package(filepath.Join(t.TempDir(), "absent-1.0-1-x86_64.pkg.tar.zst")).IsDebug()
	if err != nil || got {
		t.Errorf("got %t, %v, want false, nil", got, err)
	}
}

func TestPackageIsDebugCorruptArchive(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "foo-debug-1.0-1-x86_64.pkg.tar.zst")
	if err := os.WriteFile(path, []byte("not a zstd stream"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Package(path).IsDebug(); err == nil {
		t.Error("expected an error for a corrupt archive")
	}
}

func TestResolveByPkgbase(t *testing.T) {
	t.Parallel()

	stale := &ent.DBPackage{Pkgbase: testkit.RabbitmqBase, Packages: []string{testkit.RabbitmqBase, testkit.RabbitmqAdm}}
	owner := &ent.DBPackage{Pkgbase: testkit.RabbitmqAdm, Packages: []string{testkit.RabbitmqAdm}}

	tests := []struct {
		name       string
		candidates []*ent.DBPackage
		pkgbase    string
		want       *ent.DBPackage
		wantErr    bool
	}{
		{
			name:       "no candidates",
			candidates: nil,
			pkgbase:    testkit.RabbitmqAdm,
			wantErr:    true,
		},
		{
			name:       "single candidate matching",
			candidates: []*ent.DBPackage{owner},
			pkgbase:    testkit.RabbitmqAdm,
			want:       owner,
		},
		{
			// the production case: a stale row still claims the pkgname
			name:       "stale claimant alongside the owner",
			candidates: []*ent.DBPackage{stale, owner},
			pkgbase:    testkit.RabbitmqAdm,
			want:       owner,
		},
		{
			name:       "no candidate has the pkgbase",
			candidates: []*ent.DBPackage{stale, owner},
			pkgbase:    "something-else",
			wantErr:    true,
		},
		{
			// no unique constraint backs (pkgbase, march, repository), so this has
			// to error rather than pick: callers purge and delete on the result
			name: "two distinct rows share the pkgbase",
			candidates: []*ent.DBPackage{
				{Pkgbase: testkit.RabbitmqAdm, Packages: []string{testkit.RabbitmqAdm}},
				{Pkgbase: testkit.RabbitmqAdm, Packages: []string{testkit.RabbitmqAdm}},
			},
			pkgbase: testkit.RabbitmqAdm,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := resolveByPkgbase(tt.candidates, tt.pkgbase)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				if ent.IsNotFound(err) {
					t.Error("must not report as ent.IsNotFound: callers read that as an orphan and delete the build")
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveByPkgbase: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPackageNameVersion(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		file, name, version string
	}{
		{"/r/linux-lts-6.12.1-1.1-x86_64.pkg.tar.zst", "linux-lts", "6.12.1-1.1"},
		{"/r/rabbitmqadmin-1:2.32.0-1-any.pkg.tar.zst", testkit.RabbitmqAdm, "1:2.32.0-1"},
		{"/r/notes.pkg.tar.zst", "", ""},
		{"/r/notes-1.pkg.tar.zst", "", ""},
		{"/r/notes-1-1.pkg.tar.zst", "", ""},
		{"", "", ""},
	} {
		if got := Package(tc.file).Name(); got != tc.name {
			t.Errorf("Name(%q) = %q, want %q", tc.file, got, tc.name)
		}
		if got := Package(tc.file).Version(); got != tc.version {
			t.Errorf("Version(%q) = %q, want %q", tc.file, got, tc.version)
		}
	}
}
