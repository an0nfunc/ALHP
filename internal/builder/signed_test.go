package builder

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	stdsql "database/sql"

	"entgo.io/ent/dialect"
	"entgo.io/ent/dialect/sql"
	"github.com/Jguer/go-alpm/v2"
	"github.com/prometheus/client_golang/prometheus"
	"somegit.dev/ALHP/ALHP.GO/ent"
	"somegit.dev/ALHP/ALHP.GO/ent/dbpackage"
	"somegit.dev/ALHP/ALHP.GO/internal/pkgfile"
	"somegit.dev/ALHP/ALHP.GO/internal/soname"
	"somegit.dev/ALHP/ALHP.GO/internal/testkit"
)

// fakeDB answers every query with those of rows whose id or one of whose
// packages is among its arguments, or with all rows of a repo or of a status if that
// is all it asks for. It records the updates instead of applying them, but a row
// that is created is added to rows.
type fakeDB struct {
	rows []*ent.DBPackage
	// fail makes an update that contains it fail, "" for none. Every update contains
	// dbpackage.Table.
	fail string

	mu      sync.Mutex
	updates []string
}

func (f *fakeDB) Exec(ctx context.Context, query string, args, v any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	update := fmt.Sprint(query, args)
	if f.fail != "" && strings.Contains(update, f.fail) {
		return errors.New("database gone")
	}
	f.updates = append(f.updates, update)
	if res, ok := v.(*sql.Result); ok {
		*res = driver.RowsAffected(1)
	}
	return nil
}

func (f *fakeDB) Query(_ context.Context, query string, args, v any) error {
	list, _ := args.([]any)
	if strings.HasPrefix(query, "INSERT") {
		row := &ent.DBPackage{ID: len(f.rows) + 1, Pkgbase: testkit.Pkgbase, Repository: testkit.RepoExtra, March: testkit.MarchV3}
		for _, arg := range list {
			if raw, ok := arg.(json.RawMessage); ok {
				if err := json.Unmarshal(raw, &row.Packages); err != nil {
					return err
				}
			}
		}
		f.rows = append(f.rows, row)
		*v.(*sql.Rows) = sql.Rows{ColumnScanner: &fakeID{fakeRows{rows: f.rows[len(f.rows)-1:]}}}
		return nil
	}
	found := slices.DeleteFunc(slices.Clone(f.rows), func(row *ent.DBPackage) bool {
		if len(list) == 2 && fmt.Sprint(list...) == fmt.Sprint(row.Repository, row.March) {
			return false
		}
		if len(list) == 1 && fmt.Sprint(list[0]) == string(row.Status) {
			return false
		}
		return !slices.ContainsFunc(list, func(arg any) bool {
			return arg == any(row.ID) || slices.Contains(row.Packages, strings.Trim(fmt.Sprint(arg), `"`))
		})
	})
	*v.(*sql.Rows) = sql.Rows{ColumnScanner: &fakeRows{rows: found}}
	return nil
}

func (f *fakeDB) Tx(context.Context) (dialect.Tx, error) { return dialect.NopTx(f), nil } //nolint:ireturn
func (f *fakeDB) Close() error                           { return nil }
func (f *fakeDB) Dialect() string                        { return dialect.Postgres }

// updated returns the recorded updates that name every one of parts.
func (f *fakeDB) updated(parts ...string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(f.updates), func(update string) bool {
		return slices.ContainsFunc(parts, func(part string) bool { return !strings.Contains(update, part) })
	})
}

type fakeRows struct {
	rows []*ent.DBPackage
	cur  *ent.DBPackage
}

func (*fakeRows) Close() error                               { return nil }
func (*fakeRows) ColumnTypes() ([]*stdsql.ColumnType, error) { return nil, nil }
func (*fakeRows) Err() error                                 { return nil }
func (*fakeRows) NextResultSet() bool                        { return false }

func (*fakeRows) Columns() ([]string, error) {
	return []string{
		dbpackage.FieldID, dbpackage.FieldPkgbase, dbpackage.FieldRepository, dbpackage.FieldMarch, dbpackage.FieldPackages,
		dbpackage.FieldStatus, dbpackage.FieldLastVersionBuild, dbpackage.FieldLto, dbpackage.FieldRepoVersion, dbpackage.FieldLastVerified,
		dbpackage.FieldSkipReason,
	}, nil
}

func (r *fakeRows) Next() bool {
	if len(r.rows) == 0 {
		return false
	}
	r.cur, r.rows = r.rows[0], r.rows[1:]
	return true
}

func (r *fakeRows) Scan(dest ...any) error {
	packages, err := json.Marshal(r.cur.Packages)
	if err != nil {
		return err
	}
	for i, value := range []any{
		int64(r.cur.ID), r.cur.Pkgbase, r.cur.Repository.String(), r.cur.March, packages,
		string(r.cur.Status), r.cur.LastVersionBuild, string(r.cur.Lto), r.cur.RepoVersion, r.cur.LastVerified,
		r.cur.SkipReason,
	} {
		if raw, ok := dest[i].(*[]byte); ok {
			*raw = packages
			continue
		}
		if err := dest[i].(stdsql.Scanner).Scan(value); err != nil {
			return err
		}
	}
	return nil
}

// fakeID is the answer to an INSERT, the id of the new row.
type fakeID struct{ fakeRows }

func (*fakeID) Columns() ([]string, error) { return []string{dbpackage.FieldID}, nil }

func (r *fakeID) Scan(dest ...any) error {
	*dest[0].(*int64) = int64(r.cur.ID)
	return nil
}

// withFakeDB makes db answer with rows. Callers must not run in parallel with
// each other.
func withFakeDB(t *testing.T, rows ...*ent.DBPackage) *fakeDB {
	t.Helper()

	prev, fake := db, &fakeDB{rows: rows}
	db = ent.NewClient(ent.Driver(fake))
	t.Cleanup(func() { db = prev })
	return fake
}

// dbRow reads a row from db, since only a row that was read can be updated.
func dbRow(t *testing.T, id int) *ent.DBPackage {
	t.Helper()

	row, err := db.DBPackage.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

// newHandle returns a handle on dbPath without sync databases.
func newHandle(t *testing.T, dbPath string) *alpm.Handle {
	t.Helper()

	h, err := alpm.Initialize(t.TempDir(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Release() })
	return h
}

// withHandle makes h alpmHandle. Callers must not run in parallel with each other.
func withHandle(t *testing.T, h *alpm.Handle) {
	t.Helper()

	prev := alpmHandle
	alpmHandle = h
	t.Cleanup(func() { alpmHandle = prev })
}

// withSyncDB makes alpmHandle and the soname index those of an extra repo with
// packages at 1.0-1, each its own pkgbase. The keys are their names, the values what
// they provide. Callers need withPublishDirs and withRepoManager first.
func withSyncDB(t *testing.T, packages map[string]string) *alpm.Handle {
	t.Helper()

	entries := make(map[string]string, len(packages))
	for name, provides := range packages {
		desc := "%NAME%\n" + name + "\n\n%BASE%\n" + name + "\n\n%VERSION%\n1.0-1\n\n%ARCH%\nx86_64\n\n"
		if provides != "" {
			desc += "%PROVIDES%\n" + provides + "\n\n"
		}
		entries[name+"-1.0-1"] = desc
	}
	dbPath := t.TempDir()
	syncDir := filepath.Join(dbPath, "sync")
	if err := os.MkdirAll(syncDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeRepoDB(t, publishRepo, entries)
	if err := os.Rename(repoDBPath(publishRepo), filepath.Join(syncDir, testkit.RepoExtra+".db")); err != nil {
		t.Fatal(err)
	}
	h := newHandle(t, dbPath)
	if _, err := h.RegisterSyncDB(testkit.RepoExtra, 0); err != nil {
		t.Fatal(err)
	}
	withHandle(t, h)
	index, err := soname.CollectIndex(h, syncDir, "test")
	if err != nil {
		t.Fatal(err)
	}
	buildManager.sonameIndex = index
	return h
}

// withRepoManager gives buildManager the channels and metrics of publishRepo.
func withRepoManager(t *testing.T) *BuildManager {
	t.Helper()

	prev := buildManager
	b := &BuildManager{
		repoAdd:   map[string]chan repoAddRequest{publishRepo: make(chan repoAddRequest, 1)},
		repoFix:   map[string]chan repoDBFix{publishRepo: make(chan repoDBFix, 1)},
		repoPurge: map[string]chan []*ProtoPackage{publishRepo: make(chan []*ProtoPackage, 10)},
		alpmMutex: new(sync.RWMutex),
	}
	b.metrics.waitingUnmovable = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "waiting", Help: "waiting"},
		[]string{labelRepository, "reason"})
	buildManager = b
	t.Cleanup(func() { buildManager = prev })
	return b
}

// withSigningKey loads a new throwaway key that is not gpg's default one. Callers
// must not run in parallel with each other.
func withSigningKey(t *testing.T) {
	t.Helper()

	testkit.Keyring(t)
	testkit.NewKey(t, "default", "never")
	if err := pkgfile.LoadSigningKeys([]string{testkit.NewKey(t, "alhp", "never")}); err != nil {
		t.Fatal(err)
	}
}

// signedPackage writes a package of pkgbase that matches its file name, and signs
// it.
func signedPackage(t *testing.T, dir, file, pkgbase string, lines ...string) string {
	t.Helper()

	pkg := pkgfile.Package(file)
	lines = append([]string{"pkgname = " + pkg.Name(), "pkgbase = " + pkgbase, "pkgver = " + pkg.Version(),
		"arch = " + *pkg.Arch()}, lines...)
	return signedArchive(t, dir, file, strings.Join(lines, "\n")+"\n",
		testkit.TarMember{Name: ".BUILDINFO", Content: []byte("installed = filesystem-1.0-1-any\n")})
}

// signedArchive writes a signed package with the given .PKGINFO and other members.
func signedArchive(t *testing.T, dir, file, pkginfo string, members ...testkit.TarMember) string {
	t.Helper()

	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, file)
	testkit.WriteTestPackage(t, path, append(members, testkit.TarMember{Name: pkgfile.PkginfoName, Content: []byte(pkginfo)}))
	if err := pkgfile.Sign(path, path+".sig"); err != nil {
		t.Fatal(err)
	}
	return path
}

// breakSignature replaces the signature of path with that of other content.
func breakSignature(t *testing.T, path string) {
	t.Helper()

	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".sig"); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := pkgfile.Sign(other, path+".sig"); err != nil {
		t.Fatal(err)
	}
}

// breakGPG points gpg at a keyring that does not exist, so no check can run. It
// takes a path like the helpers that harm a file, so a test table can hold both.
func breakGPG(t *testing.T, _ string) {
	t.Helper()
	t.Setenv("GNUPGHOME", filepath.Join(t.TempDir(), "absent"))
}

// shadowTool puts a script first in PATH that runs before and then tool. before
// can exit to keep tool from running.
func shadowTool(t *testing.T, tool, before string) {
	t.Helper()

	path, err := exec.LookPath(tool)
	if err != nil {
		t.Fatal(err)
	}
	stubTool(t, tool, before+"\nexec '"+path+"' \"$@\"")
}

// stubTool puts a script first in PATH as tool, which need not be installed.
func stubTool(t *testing.T, tool, script string) {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, tool), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil { //nolint:gosec
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// dirNames lists the files in dir, which may be missing.
func dirNames(t *testing.T, dir string) []string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// withSig lists each file with its signature, sorted.
func withSig(files ...string) []string {
	names := make([]string, 0, 2*len(files))
	for _, file := range files {
		names = append(names, file, file+".sig")
	}
	slices.Sort(names)
	return names
}
