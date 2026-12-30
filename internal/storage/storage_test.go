package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/rules"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

var ctx = context.Background()

func open(t testing.TB, dir string, l Limits) *Store {
	t.Helper()
	s, err := Open(ctx, dir, l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func fresh(t testing.TB) (*Store, string) {
	dir := filepath.Join(t.TempDir(), "state %41?#é") // the path must not be parsed as a URL
	return open(t, dir, Limits{}), dir
}

func sample(title string, n int) assessment.Assessment {
	a := assessment.Assessment{SchemaVersion: 1, Kind: assessment.Script, Title: title, CreatedAt: time.Now().UTC(), Artifact: &assessment.Artifact{Name: title, SHA256: "ab"},
		Findings: []rules.Finding{{ID: "fd-1", RuleID: "X-1", RuleVersion: 1, Level: rules.Review, Category: "c", Title: "t", EvidenceIDs: []string{"ev"}}}}
	for i := range n {
		a.Evidence = append(a.Evidence, evidence.Evidence{Class: evidence.Predicted, Category: "file.write", Subject: evidence.Subject{Kind: "path", Value: fmt.Sprintf("/etc/%s/%05d", title, i)}, Explanation: "x"})
	}
	evidence.AssignIDs(a.Evidence)
	return a
}

func snap(name string, keys ...string) *snapshot.Snapshot {
	s := &snapshot.Snapshot{Meta: snapshot.Meta{Name: name, CreatedAt: time.Now().UTC(), Status: snapshot.Complete}, Items: map[snapshot.Component][]snapshot.Item{}}
	for _, k := range keys {
		s.Items[snapshot.Filesystem] = append(s.Items[snapshot.Filesystem], snapshot.Item{Key: k, State: snapshot.Present, Attrs: map[string]string{"type": "file"}})
	}
	s.Meta.Coverage = []snapshot.Coverage{{Component: snapshot.Filesystem, Status: snapshot.Complete, Count: len(keys)}}
	return s
}

func save(t testing.TB, s *Store, a assessment.Assessment) assessment.Assessment {
	t.Helper()
	if err := s.SaveAssessment(ctx, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func saveSnap(t testing.TB, s *Store, x *snapshot.Snapshot) string {
	t.Helper()
	if err := s.SaveSnapshot(ctx, x); err != nil {
		t.Fatal(err)
	}
	return x.Meta.ID
}

func keys(t testing.TB, s *Store, ref string) []string {
	t.Helper()
	side, err := s.Side(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i, err := range side.Items(snapshot.Filesystem) {
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, i.Key)
	}
	return out
}

func TestStateDirRefusals(t *testing.T) {
	base := t.TempDir()
	mk := func(name string, mode os.FileMode) string {
		d := filepath.Join(base, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	real := mk("real", 0o700)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dblink := mk("dblink", 0o700)
	if err := os.Symlink(file, filepath.Join(dblink, "instra.db")); err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]string{"symlink": link, "group-writable": mk("gw", 0o770), "world-readable": mk("wr", 0o755), "file": file, "symlinked database": dblink, "relative": "x"} {
		if s, err := Open(ctx, d, Limits{}); err == nil {
			s.Close()
			t.Errorf("%s accepted", name)
		}
	}
	if st, _ := os.Stat(filepath.Join(base, "wr")); st.Mode().Perm() != 0o755 {
		t.Error("changed the permissions of a directory it did not create")
	}
	fi, _ := os.Lstat(real)
	if err := checkDir(fi, os.Geteuid()+1); err == nil || !strings.Contains(err.Error(), "another user") {
		t.Errorf("foreign owner: %v", err)
	}
}

func TestPermissions(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	s, dir := fresh(t)
	save(t, s, sample("a", 3))
	if err := s.Backup(ctx, filepath.Join(dir, "b.db")); err != nil {
		t.Fatal(err)
	}
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		n++
		if want := map[bool]os.FileMode{true: 0o700, false: 0o600}[d.IsDir()]; fi.Mode().Perm() != want {
			t.Errorf("%s has mode %v", p, fi.Mode().Perm())
		}
		return nil
	})
	if err != nil || n < 5 {
		t.Errorf("%d files, %v", n, err)
	}
}

func TestAssessmentRoundTrip(t *testing.T) {
	s, _ := fresh(t)
	a := save(t, s, sample("a", 3))
	if a.ID != "assessment-001" || a.EvidenceTotal != 3 {
		t.Fatalf("%s %d", a.ID, a.EvidenceTotal)
	}
	got, err := s.Assessment(ctx, a.ID)
	if err != nil || !reflect.DeepEqual(got, a) {
		t.Errorf("%v\n%+v\n%+v", err, got, a)
	}
	head, err := s.AssessmentHead(ctx, "assessment-1")
	if err != nil || head.Evidence != nil || head.EvidenceTotal != 3 || len(head.Findings) != 1 {
		t.Errorf("%+v %v", head, err)
	}
	for _, id := range []string{"assessment-999", "nope", "snapshot-001", "assessment--1", "assessment-001x", ""} {
		if _, err := s.Assessment(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
}

func TestIDsAreNotReused(t *testing.T) {
	s, _ := fresh(t)
	a := save(t, s, sample("a", 1))
	if err := s.DeleteAssessment(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if b := save(t, s, sample("b", 1)); b.ID != "assessment-002" {
		t.Errorf("reused: %s", b.ID)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM evidence WHERE assessment = 1").Scan(&n); err != nil || n != 0 {
		t.Errorf("orphans: %d %v", n, err)
	}
	if err := s.DeleteAssessment(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

func TestHostileNamesAreData(t *testing.T) {
	s, _ := fresh(t)
	name := "'; DROP TABLE assessments;--\x00%_"
	save(t, s, sample(name, 1))
	raw := "/etc/\xff\n\x1b[31m'; DROP TABLE snapshots;--"
	id := saveSnap(t, s, snap("x", raw))
	if k := keys(t, s, id); len(k) != 1 || k[0] != raw {
		t.Errorf("%q", k)
	}
	got, _, err := s.ListAssessments(ctx, AssessmentQuery{Text: "'; DROP"})
	if err != nil || len(got) != 1 || got[0].Title != name {
		t.Errorf("%+v %v", got, err)
	}
	if got, _, _ := s.ListAssessments(ctx, AssessmentQuery{Text: "zz%"}); len(got) != 0 {
		t.Error("wildcards must be literal")
	}
}

func TestListing(t *testing.T) {
	t.Parallel()
	s, _ := fresh(t)
	for i := range 7 {
		save(t, s, sample(fmt.Sprintf("a%d", i), 25))
	}
	var seen []string
	cursor := int64(0)
	for {
		page, next, err := s.ListAssessments(ctx, AssessmentQuery{Limit: 3, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range page {
			seen = append(seen, a.ID)
		}
		if next == 0 {
			break
		}
		cursor = next
	}
	if len(seen) != 7 || seen[0] != "assessment-007" || seen[6] != "assessment-001" {
		t.Errorf("%v", seen)
	}
	ev, next, total, err := s.Evidence(ctx, "assessment-002", EvidenceQuery{Text: "/0001", Limit: 4})
	if err != nil || len(ev) != 4 || total != 10 || next == 0 {
		t.Errorf("%d %d %d %v", len(ev), next, total, err)
	}
	rest, next, _, _ := s.Evidence(ctx, "assessment-002", EvidenceQuery{Text: "/0001", Limit: 100, Cursor: next})
	if len(rest) != 6 || next != 0 {
		t.Errorf("%d %d", len(rest), next)
	}
	if ev, _, _, _ := s.Evidence(ctx, "assessment-002", EvidenceQuery{IDs: []string{ev[0].ID}}); len(ev) != 1 {
		t.Error("lookup by ID")
	}
	if ev, _, _, _ := s.Evidence(ctx, "assessment-002", EvidenceQuery{Class: "OBSERVED"}); len(ev) != 0 {
		t.Error("class filter")
	}
	f, _, err := s.Findings(ctx, FindingQuery{Level: "review", Limit: 5})
	if err != nil || len(f) != 5 || f[0].Assessment != "assessment-007" || f[0].RuleID != "X-1" {
		t.Errorf("%+v %v", f, err)
	}
}

func TestSnapshots(t *testing.T) {
	t.Parallel()
	s, _ := fresh(t)
	id := saveSnap(t, s, snap("before", "/a", "/b"))
	if err := s.SaveSnapshot(ctx, snap("before")); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate name: %v", err)
	}
	if err := s.NameAvailable(ctx, "before"); !errors.Is(err, ErrExists) {
		t.Errorf("%v", err)
	}
	m, err := s.Snapshot(ctx, "before")
	if err != nil || m.ID != id || id != "snapshot-001" {
		t.Errorf("%+v %v", m, err)
	}
	items, next, total, err := s.Items(ctx, id, ItemQuery{Component: snapshot.Filesystem, Limit: 1})
	if err != nil || len(items) != 1 || total != 2 || next == nil {
		t.Errorf("%v %v %d %v", items, next, total, err)
	}
	items, next, _, _ = s.Items(ctx, id, ItemQuery{Component: snapshot.Filesystem, Limit: 1, After: next})
	if len(items) != 1 || items[0].Key != "/b" || next != nil {
		t.Errorf("%v %v", items, next)
	}
	for _, bad := range []string{"", "a b", "../x", "snapshot-9", strings.Repeat("a", 65), "-x", "x\n"} {
		if err := s.SaveSnapshot(ctx, snap(bad)); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
}

func TestDeletedSnapshotIsNotReadAsEmpty(t *testing.T) {
	s, _ := fresh(t)
	id := saveSnap(t, s, snap("a", "/a", "/b"))
	side, err := s.Side(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteSnapshot(ctx, id); err != nil {
		t.Fatal(err)
	}
	failed := false
	for _, err := range side.Items(snapshot.Filesystem) {
		failed = failed || err != nil
	}
	if !failed {
		t.Fatal("a snapshot deleted during a comparison would look like removed files")
	}
}

func TestDeleteReferencedSnapshotRefused(t *testing.T) {
	s, _ := fresh(t)
	x, y := saveSnap(t, s, snap("x", "/a")), saveSnap(t, s, snap("y", "/a"))
	a := sample("cmp", 1)
	a.Kind = assessment.Comparison
	a.Comparison = &assessment.Compared{Before: assessment.SnapshotInfo{ID: x}, After: assessment.SnapshotInfo{ID: y}}
	a = save(t, s, a)
	_, err := s.DeleteSnapshot(ctx, "x")
	var ref *ReferencedError
	if !errors.As(err, &ref) || ref.Assessments[0] != a.ID {
		t.Fatalf("%v", err)
	}
	if _, err := s.DeleteSnapshot(ctx, "x", "assessment-999"); !errors.As(err, &ref) {
		t.Error("an unconfirmed comparison would be deleted")
	}
	gone, err := s.DeleteSnapshot(ctx, "x", a.ID)
	if err != nil || len(gone) != 1 || gone[0] != a.ID {
		t.Fatalf("%v %v", gone, err)
	}
	if _, err := s.Assessment(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

func TestAbortLeavesNoRows(t *testing.T) {
	t.Parallel()
	s, _ := fresh(t)
	c, cancel := context.WithCancel(ctx)
	var many []string
	for i := range 50_000 {
		many = append(many, fmt.Sprintf("/%06d", i))
	}
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if err := s.SaveSnapshot(c, snap("x", many...)); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	var n int
	if err := s.db.QueryRow("SELECT (SELECT count(*) FROM snapshots) + (SELECT count(*) FROM snapshot_items)").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d %v", n, err)
	}
	if err := s.SaveSnapshot(ctx, snap("x", "/a")); err != nil {
		t.Errorf("unusable afterwards: %v", err)
	}
}

func fill(t *testing.T, s *Store) (last string) {
	t.Helper()
	for i := range 1000 {
		x := sample(fmt.Sprintf("f%d", i), 2000)
		err := s.SaveAssessment(ctx, &x)
		if errors.Is(err, ErrFull) {
			return last
		}
		if err != nil {
			t.Fatal(err)
		}
		last = x.ID
	}
	t.Fatal("limit never reached")
	return ""
}

func TestDatabaseLimitAndDeleteAtLimit(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "s")
	s := open(t, dir, Limits{MaxBytes: 6 << 20})
	last := fill(t, s)
	if err := s.DeleteAssessment(ctx, last); err != nil {
		t.Fatalf("deletion must work at the limit: %v", err)
	}
	save(t, s, sample("again", 100))
	if st, err := s.Stats(ctx); err != nil || st.Bytes > 6<<20 || st.MaxBytes != 6<<20 {
		t.Errorf("%+v %v", st, err)
	}
}

func TestJournalBounded(t *testing.T) {
	t.Parallel()
	s, dir := fresh(t)
	rounds := 12
	if testing.Short() {
		rounds = 4 // still twice the size asserted below
	}
	for i := range rounds {
		a := save(t, s, sample(fmt.Sprint(i), 5000))
		if err := s.DeleteAssessment(ctx, a.ID); err != nil {
			t.Fatal(err)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "instra.db-wal")); err == nil && fi.Size() > 65<<20 {
		t.Errorf("journal is %d MiB", fi.Size()>>20)
	}
	if st, _ := s.Stats(ctx); st.Bytes > 4<<20 {
		t.Errorf("freed pages were not returned: %d KiB", st.Bytes>>10)
	}
}

func TestBackupRestores(t *testing.T) {
	t.Parallel()
	s, dir := fresh(t)
	a := save(t, s, sample("a", 10))
	b := filepath.Join(dir, "copy.db")
	if err := s.Backup(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(ctx, b); err == nil {
		t.Error("overwrote a file")
	}
	other := filepath.Join(t.TempDir(), "o")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "instra.db"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, other, Limits{}).Assessment(ctx, a.ID); err != nil || len(got.Evidence) != 10 {
		t.Error(err)
	}
}

func TestNewerSchemaRefused(t *testing.T) {
	s, dir := fresh(t)
	if _, err := s.db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(ctx, dir, Limits{}); !errors.Is(err, ErrNewerSchema) {
		t.Fatal(err)
	}
}

func TestMigrateRollsBackAndBacksUp(t *testing.T) {
	t.Parallel()
	s, dir := fresh(t)
	a := save(t, s, sample("a", 2))
	good := append([]string{}, migrations()...)
	if err := s.migrate(ctx, append(good, "CREATE TABLE extra (x); INSERT INTO nowhere VALUES (1)")); err == nil {
		t.Fatal("broken migration succeeded")
	}
	var v, n int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 1 {
		t.Errorf("version %d %v", v, err)
	}
	if s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name = 'extra'").Scan(&n); n != 0 {
		t.Error("half-applied migration")
	}
	if err := s.migrate(ctx, append(good, "CREATE TABLE extra (x)")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "backup.db")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("no backup: %v", err)
	}
	if _, err := s.Assessment(ctx, a.ID); err != nil {
		t.Error(err)
	}
}

func TestPrune(t *testing.T) {
	t.Parallel()
	s, _ := fresh(t)
	for i := range 5 {
		a := sample(fmt.Sprint(i), 1)
		a.CreatedAt = time.Now().Add(-time.Duration(5-i) * 24 * time.Hour)
		save(t, s, a)
	}
	x := saveSnap(t, s, snap("keep", "/a"))
	if _, err := s.Prune(ctx, Policy{}, true); err == nil {
		t.Error("an empty policy must not mean 'delete everything'")
	}
	ids, err := s.Prune(ctx, Policy{KeepLast: 2}, true)
	if err != nil || len(ids) != 3 {
		t.Fatalf("%v %v", ids, err)
	}
	if l, _, _ := s.ListAssessments(ctx, AssessmentQuery{}); len(l) != 5 {
		t.Fatal("a dry run deleted data")
	}
	if ids, err := s.Prune(ctx, Policy{KeepLast: 2, Only: []string{}}, false); err != nil || len(ids) != 0 {
		t.Fatalf("unconfirmed assessments were deleted: %v %v", ids, err)
	}
	if ids, err = s.Prune(ctx, Policy{MaxAge: 60 * time.Hour, KeepLast: 1}, false); err != nil || len(ids) != 3 {
		t.Fatalf("%v %v", ids, err)
	}
	if _, err := s.Snapshot(ctx, x); err != nil {
		t.Error("pruning assessments must not remove snapshots")
	}
}

// TestTwoProcessesReadAndWrite re-executes this test binary as the second
// process.
func TestTwoProcessesReadAndWrite(t *testing.T) {
	t.Parallel()
	const n = 25
	if dir := os.Getenv("INSTRA_STORAGE_CHILD"); dir != "" {
		s := open(t, dir, Limits{})
		for i := range n {
			save(t, s, sample(fmt.Sprint("child", i), 50))
		}
		return
	}
	s, dir := fresh(t)
	cmd := exec.Command(os.Args[0], "-test.run=TestTwoProcessesReadAndWrite$")
	cmd.Env = append(os.Environ(), "INSTRA_STORAGE_CHILD="+dir)
	done := make(chan error, 1)
	go func() {
		out, err := cmd.CombinedOutput()
		if err != nil {
			err = fmt.Errorf("%w: %s", err, out)
		}
		done <- err
	}()
	for i := range n {
		save(t, s, sample(fmt.Sprint("parent", i), 50))
		if _, _, err := s.ListAssessments(ctx, AssessmentQuery{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if l, _, _ := s.ListAssessments(ctx, AssessmentQuery{Limit: 200}); len(l) != 2*n {
		t.Errorf("%d rows", len(l))
	}
	if err := s.Check(ctx); err != nil {
		t.Error(err)
	}
}

func TestCorruptDatabaseReported(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "instra.db"), []byte(strings.Repeat("not a database ", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(ctx, dir, Limits{}); err == nil {
		s.Close()
		t.Fatal("opened garbage")
	}
}

func TestOverviewAndCounts(t *testing.T) {
	t.Parallel()
	s, _ := fresh(t)
	for i := range 3 {
		save(t, s, sample(fmt.Sprint(i), 4))
	}
	o, err := s.Overview(ctx)
	if err != nil || o.Categories["c"] != 3 || o.Levels["review"] != 3 || o.Kinds["script"] != 3 || len(o.Days) != 1 || o.Days[0].Count != 3 {
		t.Errorf("%+v %v", o, err)
	}
	c, err := s.EvidenceCounts(ctx, "assessment-001")
	if err != nil || c.Class["PREDICTED"] != 4 || c.Category["file.write"] != 4 {
		t.Errorf("%+v %v", c, err)
	}
}

func TestSimultaneousFirstStart(t *testing.T) {
	t.Parallel()
	for range 40 {
		d := filepath.Join(t.TempDir(), "state")
		errs := make(chan error, 4)
		for range cap(errs) {
			go func() {
				s, err := Open(ctx, d, Limits{})
				if err == nil {
					err = s.Close()
				}
				errs <- err
			}()
		}
		for range cap(errs) {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Deleted data must not stay readable in the database files. Fresh review
// finding M-2.
func TestDeletedDataIsErased(t *testing.T) {
	s, dir := fresh(t)
	kept := save(t, s, sample("KEPTWOMBAT", 50))
	contains := func(text string) (n int) {
		for _, name := range []string{"instra.db", "instra.db-wal"} {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			n += strings.Count(string(b), text)
		}
		return n
	}
	var names []string
	for i := range 3000 {
		names = append(names, fmt.Sprintf("/opt/GONEWOMBAT-%05d", i))
	}
	sn := saveSnap(t, s, snap("GONEWOMBAT", names...))
	var gone []string
	for range 3 {
		gone = append(gone, save(t, s, sample("GONEWOMBAT", 200)).ID)
	}
	if contains("GONEWOMBAT") == 0 {
		t.Fatal("the test looks for text that is never stored readably")
	}
	for _, id := range gone {
		if err := s.DeleteAssessment(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DeleteSnapshot(ctx, sn); err != nil {
		t.Fatal(err)
	}
	if n := contains("GONEWOMBAT"); n > 0 {
		t.Errorf("%d copies of deleted text are left", n)
	}
	if _, err := s.Assessment(ctx, kept.ID); err != nil || contains("KEPTWOMBAT") == 0 {
		t.Error("other data was lost", err)
	}
}

// Another process that reads the database must not hold up a deletion for
// long, and the journal is emptied once it can be.
func TestReaderDelaysErasureOnlyBriefly(t *testing.T) {
	s, dir := fresh(t)
	gone := save(t, s, sample("GONEWOMBAT", 200)).ID
	other := open(t, dir, Limits{})
	tx, err := other.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM assessments").Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	start := time.Now()
	if err := s.DeleteAssessment(ctx, gone); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("deleting took %v", d)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	save(t, s, sample("KEPT", 1))
	for _, name := range []string{"instra.db", "instra.db-wal"} {
		if b, _ := os.ReadFile(filepath.Join(dir, name)); strings.Contains(string(b), "GONEWOMBAT") {
			t.Errorf("%s still holds deleted text", name)
		}
	}
}
