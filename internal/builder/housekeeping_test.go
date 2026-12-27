package builder

import (
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

func TestStaleLevelRow(t *testing.T) {
	t.Parallel()

	const rowVer, nextVer = "1-1", "1-2"
	tests := []struct {
		name     string
		status   dbpackage.Status
		stateVer string
		stateOK  bool
		want     bool
	}{
		{"failed, no state", dbpackage.StatusFailed, "", false, true},
		{"skipped, no state", dbpackage.StatusSkipped, "", false, true},
		{"delayed, no state", dbpackage.StatusDelayed, "", false, true},
		{"failed, newer version", dbpackage.StatusFailed, nextVer, true, true},
		{"skipped, newer version", dbpackage.StatusSkipped, nextVer, true, true},
		{"delayed, newer version", dbpackage.StatusDelayed, nextVer, true, true},
		{"failed, same version", dbpackage.StatusFailed, rowVer, true, false},
		{"delayed, old tag, same version", dbpackage.StatusDelayed, rowVer, true, false},
		{"skipped (dependency) untagged, same version", dbpackage.StatusSkipped, rowVer, true, false},
		{"failed by soname, old tag, same version", dbpackage.StatusFailed, rowVer, true, false},
	}
	for _, tt := range tests {
		if got := staleLevelRow(tt.status, rowVer, tt.stateVer, tt.stateOK); got != tt.want {
			t.Errorf("%s: staleLevelRow() = %t, want %t", tt.name, got, tt.want)
		}
	}

	for _, status := range []dbpackage.Status{
		dbpackage.StatusBuilt, dbpackage.StatusBuilding, dbpackage.StatusQueued, dbpackage.StatusLatest,
	} {
		for _, state := range []struct {
			version string
			ok      bool
		}{{"", false}, {nextVer, true}, {rowVer, true}} {
			if staleLevelRow(status, rowVer, state.version, state.ok) {
				t.Errorf("%s with state %q (%t): staleLevelRow() = true, want false", status, state.version, state.ok)
			}
		}
	}
}

// not parallel: withConf mutates the package-level conf
func TestStateVersion(t *testing.T) { //nolint:paralleltest
	withConf(t)
	conf.Basedir.Work = t.TempDir()
	dir := filepath.Join(conf.Basedir.Work, "state", "core-testing-x86_64")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, testkit.Pkgbase), []byte("foo 1:2.0-3 2.0-3 abc123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken"), []byte("broken 1-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		pkgbase string
		want    string
		wantOK  bool
	}{
		{testkit.Pkgbase, "1:2.0-3", true},
		{"missing", "", false},
		{"broken", "", false},
	} {
		got, ok := stateVersion("core-testing-x86_64", tt.pkgbase)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("%s: stateVersion() = %q, %t, want %q, %t", tt.pkgbase, got, ok, tt.want, tt.wantOK)
		}
	}
}

// not parallel: conf, db, buildManager and the keyring are shared
func TestSigRecheck(t *testing.T) { //nolint:paralleltest
	withPublishDirs(t)
	withSigningKey(t)

	const stamp, requeue = `"last_verified" = `, `"tag_rev" = NULL`
	dir := t.TempDir()
	valid := signedPackage(t, dir, "foo-1.0-1.1-x86_64.pkg.tar.zst", testkit.Pkgbase)
	unsigned := signedPackage(t, dir, "foo-libs-1.0-1.1-x86_64.pkg.tar.zst", testkit.Pkgbase)
	breakSignature(t, unsigned)
	missing := filepath.Join(dir, "foo-docs-1.0-1.1-any.pkg.tar.zst")

	type file struct {
		row  int
		path string
	}
	tests := []struct {
		name  string
		files []file
		// recent: the last check of the rows was moments ago
		recent bool
		// total is the number of package files in the repo
		total   int
		stamped bool
		// purged are the ids of the rows withdrawn
		purged []int
	}{
		{name: "all valid", files: []file{{1, valid}, {1, valid}}, total: 2, stamped: true},
		{name: "second file of a split package invalid", files: []file{{1, valid}, {1, unsigned}}, total: 2, purged: []int{1}},
		{name: "not due", files: []file{{1, unsigned}}, recent: true, total: 1},
		{name: "check failed on the second file", files: []file{{1, valid}, {1, missing}}, total: 2},
		{name: "check failed, next package invalid", files: []file{{1, missing}, {2, unsigned}}, total: 2, purged: []int{2}},
		{name: "two files of one row invalid", files: []file{{1, unsigned}, {1, unsigned}}, total: 20, purged: []int{1}},
		{name: "too many invalid", files: []file{{1, unsigned}, {2, unsigned}}, total: 19},
		{name: "a tenth invalid", files: []file{{1, unsigned}, {2, unsigned}}, total: 20, purged: []int{1, 2}},
	}
	for _, tt := range tests { //nolint:paralleltest
		t.Run(tt.name, func(t *testing.T) {
			fake, b := withFakeDB(t, &ent.DBPackage{ID: 1}, &ent.DBPackage{ID: 2}), withRepoManager(t)
			sigs := newSigRecheck()
			for _, f := range tt.files {
				row, err := db.DBPackage.Get(t.Context(), f.row)
				if err != nil {
					t.Fatal(err)
				}
				if tt.recent {
					row.LastVerified = time.Now()
				}
				sigs.check(&ProtoPackage{FullRepo: publishRepo, DBPackage: row}, pkgfile.Package(f.path))
			}
			if n := len(fake.updates); n != 0 {
				t.Errorf("%d updates before the pass was over", n)
			}
			if err := sigs.finish(t.Context(), publishRepo, tt.total); err != nil {
				t.Fatal(err)
			}

			requeued := fake.updated(requeue)
			if got := len(fake.updated(stamp)) > len(requeued); got != tt.stamped {
				t.Errorf("stamped = %t, want %t: %v", got, tt.stamped, fake.updates)
			}
			close(b.repoPurge[publishRepo])
			var purged []int
			for pkgs := range b.repoPurge[publishRepo] {
				purged = append(purged, pkgs[0].DBPackage.ID)
			}
			if !slices.Equal(purged, tt.purged) || len(requeued) != len(tt.purged) {
				t.Errorf("purged %v and requeued %v, want %v", purged, requeued, tt.purged)
			}
		})
	}
}

// The file goes, but the build that waits to replace it must stay publishable.
//
// not parallel: conf, db and buildManager are shared
func TestSigRecheckKeepsStagedBuild(t *testing.T) { //nolint:paralleltest
	const requeue = `"tag_rev" = NULL`
	for _, tt := range []struct { //nolint:paralleltest
		name     string
		status   dbpackage.Status
		staged   bool
		requeued bool
	}{
		{"build staged", dbpackage.StatusBuilt, true, false},
		{"staged build lost", dbpackage.StatusBuilt, false, true},
		{"file of another status staged", dbpackage.StatusLatest, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			waiting, _, _ := withPublishDirs(t)
			row := &ent.DBPackage{ID: 1, Pkgbase: testkit.Pkgbase, Packages: []string{testkit.Pkgbase}, Status: tt.status}
			fake, b := withFakeDB(t, row), withRepoManager(t)
			if tt.staged {
				if err := os.MkdirAll(waiting, 0o755); err != nil {
					t.Fatal(err)
				}
				testkit.StagedPackage(t, waiting, "foo-1.0-1.2-x86_64.pkg.tar.zst", testkit.Pkgbase)
			}
			row, err := db.DBPackage.Get(t.Context(), row.ID)
			if err != nil {
				t.Fatal(err)
			}
			sigs := newSigRecheck()
			sigs.invalid = []*ProtoPackage{{FullRepo: publishRepo, Pkgbase: testkit.Pkgbase, DBPackage: row}}

			if err := sigs.finish(t.Context(), publishRepo, 20); err != nil {
				t.Fatal(err)
			}
			if n := len(b.repoPurge[publishRepo]); n != 1 {
				t.Errorf("%d purges, want 1", n)
			}
			if got := len(fake.updated(requeue)) == 1; got != tt.requeued {
				t.Errorf("queued again: %t, want %t: %v", got, tt.requeued, fake.updates)
			}
		})
	}
}

// A row can be deleted between the check of its files and the end of the pass.
//
// not parallel: db and buildManager are shared
func TestSigRecheckRowDeleted(t *testing.T) { //nolint:paralleltest
	fake, b := withFakeDB(t, &ent.DBPackage{ID: 1}, &ent.DBPackage{ID: 2}), withRepoManager(t)
	sigs := newSigRecheck()
	for _, row := range fake.rows {
		row, err := db.DBPackage.Get(t.Context(), row.ID)
		if err != nil {
			t.Fatal(err)
		}
		sigs.invalid = append(sigs.invalid, &ProtoPackage{FullRepo: publishRepo, DBPackage: row})
	}
	fake.rows = fake.rows[1:]

	if err := sigs.finish(t.Context(), publishRepo, 20); err != nil {
		t.Fatal(err)
	}
	close(b.repoPurge[publishRepo])
	var purged []int
	for pkgs := range b.repoPurge[publishRepo] {
		purged = append(purged, pkgs[0].DBPackage.ID)
	}
	if !slices.Equal(purged, []int{2}) {
		t.Errorf("purged %v, want the row that is left", purged)
	}
}

// not parallel: conf, db and buildManager are shared
func TestHousekeepingChecksHeldDatabase(t *testing.T) { //nolint:paralleltest
	withPublishDirs(t)
	withFakeDB(t)
	b := withRepoManager(t)
	pass := func() int {
		t.Helper()
		var wg sync.WaitGroup
		wg.Add(1)
		if err := housekeeping(t.Context(), testkit.RepoExtra, testkit.MarchV3, soname.Index{}, &wg); err != nil {
			t.Fatal(err)
		}
		return len(b.repoFix[publishRepo])
	}

	if n := pass(); n != 0 {
		t.Errorf("%d checks of a database that is fine", n)
	}
	b.announcer.hold(publishRepo)
	if n := pass(); n != 1 {
		t.Errorf("%d checks of a held database, want 1", n)
	}
}
