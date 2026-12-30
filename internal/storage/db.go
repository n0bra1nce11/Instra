// Package storage keeps assessments and snapshots in a private SQLite
// database. It is ordinary local storage and is not tamper-proof.
package storage

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Errors that callers distinguish.
var (
	ErrNotFound    = errors.New("not found")
	ErrExists      = errors.New("already exists")
	ErrFull        = errors.New("the database has reached its size limit; delete old assessments or snapshots, or raise storage.max_mib")
	ErrNewerSchema = errors.New("the database was created by a newer version of Instra")
)

const (
	pageSize       = 4096
	deleteReserve  = 64 << 20
	journalLimit   = 64 << 20
	maxDocument    = 1 << 30
	defaultMaxSize = 2 << 30
	busyTimeout    = "10000" // milliseconds
)

// Limits bounds the database file. Zero means the default.
type Limits struct{ MaxBytes int64 }

// Store is an open database. It is safe for concurrent use, also by several
// processes.
type Store struct {
	db, del *sql.DB // del may use the space reserved for deletion
	dir     string
	max     int64
	// journal is set while the journal may still hold deleted data.
	journal atomic.Bool
}

//go:embed migrations/*.sql
var migrationFiles embed.FS

func migrations() []string {
	names, _ := fs.Glob(migrationFiles, "migrations/*.sql") // sorted
	out := make([]string, len(names))
	for i, n := range names {
		b, err := migrationFiles.ReadFile(n)
		if err != nil {
			panic("storage: " + err.Error()) // embedded at build time
		}
		out[i] = string(b)
	}
	return out
}

func checkDir(fi os.FileInfo, uid int) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return errors.New("it is a symbolic link")
	case !fi.IsDir():
		return errors.New("it is not a directory")
	case ok && int(st.Uid) != uid:
		return errors.New("it belongs to another user")
	case fi.Mode().Perm()&0o077 != 0:
		return errors.New("other users can access it; run chmod 700 on it, or choose another directory")
	}
	return nil
}

func checkFile(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || ok && int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("refusing to use %s: it must be a regular file that only you can access", path)
	}
	return nil
}

// Open opens or creates the database in dir, which must be private to the
// user.
func Open(ctx context.Context, dir string, l Limits) (*Store, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("the state directory must be an absolute path")
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return nil, fmt.Errorf("cannot create the state directory: %w", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("cannot create the state directory: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if err := checkDir(fi, os.Geteuid()); err != nil {
		return nil, fmt.Errorf("refusing to use the state directory %s: %w", dir, err)
	}
	path := filepath.Join(dir, "instra.db")
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := checkFile(path + suffix); err != nil {
			return nil, err
		}
	}
	// SQLite gives its journal files the permissions of the database file.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot create the database: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	// Creating and upgrading the database is serialised between processes,
	// because SQLite can refuse to wait while the journal mode changes.
	unlock, err := lockDir(ctx, dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s := &Store{dir: dir, max: l.MaxBytes}
	if s.max <= 0 {
		s.max = defaultMaxSize
	}
	if s.db, err = connect(path, s.max, 8); err != nil {
		return nil, err
	}
	if s.del, err = connect(path, s.max+deleteReserve, 1); err != nil {
		s.db.Close()
		return nil, err
	}
	if err := s.migrate(ctx, migrations()); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func lockDir(ctx context.Context, dir string) (unlock func(), err error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	for start := time.Now(); ; {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) || time.Since(start) > 10*time.Second {
			f.Close()
			return nil, fmt.Errorf("another Instra process is starting; try again: %w", err)
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func connect(path string, limit int64, conns int) (*sql.DB, error) {
	q := url.Values{"_txlock": {"immediate"}, "_pragma": {"busy_timeout(" + busyTimeout + ")", "auto_vacuum(2)", "journal_mode(WAL)", "foreign_keys(1)", "trusted_schema(0)", "secure_delete(1)",
		"journal_size_limit(" + strconv.Itoa(journalLimit) + ")", "max_page_count(" + strconv.FormatInt(limit/pageSize, 10) + ")"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(conns)
	db.SetMaxIdleConns(2)
	return db, nil
}

// Close closes the database.
func (s *Store) Close() error { return errors.Join(s.del.Close(), s.db.Close()) }

// Dir returns the state directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) migrate(ctx context.Context, list []string) error {
	var v int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return fmt.Errorf("cannot read the database %s: %w", filepath.Join(s.dir, "instra.db"), explain(err))
	}
	if v > len(list) {
		return fmt.Errorf("%w (schema %d, this version knows %d)", ErrNewerSchema, v, len(list))
	}
	if v == len(list) {
		return nil
	}
	if v > 0 {
		tmp := filepath.Join(s.dir, "backup.tmp")
		if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := s.Backup(ctx, tmp); err != nil {
			return fmt.Errorf("cannot back up the database before upgrading it: %w", err)
		}
		if err := os.Rename(tmp, filepath.Join(s.dir, "backup.db")); err != nil {
			return err
		}
	}
	for {
		done := false
		err := s.write(ctx, s.db, func(tx *sql.Tx) error {
			var now int // another process may have migrated meanwhile
			if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&now); err != nil {
				return err
			}
			if now >= len(list) {
				done = true
				return nil
			}
			if _, err := tx.ExecContext(ctx, list[now]); err != nil {
				return fmt.Errorf("database upgrade to schema %d failed: %w", now+1, err)
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", now+1))
			return err
		})
		if err != nil || done {
			return err
		}
	}
}

// write runs f in a transaction that holds the write lock from the start.
func (s *Store) write(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return explain(cancelled(ctx, err))
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if err := f(tx); err != nil {
		return explain(cancelled(ctx, err))
	}
	if err := tx.Commit(); err != nil {
		return explain(cancelled(ctx, err))
	}
	if s.journal.Load() {
		s.emptyJournal(ctx)
	}
	return nil
}

func cancelled(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func explain(err error) error {
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return err
	}
	switch e.Code() & 0xff {
	case sqlite3.SQLITE_FULL:
		return fmt.Errorf("%w (%w)", ErrFull, err)
	case sqlite3.SQLITE_BUSY:
		return fmt.Errorf("another Instra process is using the database; try again: %w", err)
	case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
		return fmt.Errorf("the database is damaged; see 'instra doctor' for recovery: %w", err)
	}
	return err
}

// Backup writes a consistent copy to a new file.
func (s *Store) Backup(ctx context.Context, path string) error {
	st, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	var free syscall.Statfs_t
	if err := syscall.Statfs(filepath.Dir(path), &free); err != nil {
		return err
	}
	if need := uint64(st.Bytes) + 64<<20; free.Bavail*uint64(free.Bsize) < need {
		return fmt.Errorf("not enough free space: %d MiB needed", need>>20)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		os.Remove(path) //nolint:errcheck // our own unfinished file
		return explain(cancelled(ctx, err))
	}
	return nil
}

// Stats describes the database.
type Stats struct {
	Path         string `json:"path"`
	Bytes        int64  `json:"bytes"`
	JournalBytes int64  `json:"journal_bytes"`
	MaxBytes     int64  `json:"max_bytes"`
	Schema       int    `json:"schema"`
	Assessments  int    `json:"assessments"`
	Snapshots    int    `json:"snapshots"`
}

// Stats returns the current size and row counts.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	st := Stats{Path: filepath.Join(s.dir, "instra.db"), MaxBytes: s.max}
	err := s.db.QueryRowContext(ctx, "SELECT page_count * page_size, user_version FROM pragma_page_count, pragma_page_size, pragma_user_version").Scan(&st.Bytes, &st.Schema)
	if err != nil {
		return st, explain(err)
	}
	if st.Schema > 0 {
		err = s.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM assessments), (SELECT count(*) FROM snapshots)").Scan(&st.Assessments, &st.Snapshots)
	}
	if fi, e := os.Stat(st.Path + "-wal"); e == nil {
		st.JournalBytes = fi.Size()
	}
	return st, explain(err)
}

// Check runs SQLite's integrity and foreign-key checks.
func (s *Store) Check(ctx context.Context) error {
	var r string
	if err := s.db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&r); err != nil {
		return explain(err)
	}
	if r != "ok" {
		return fmt.Errorf("integrity check failed: %s", r)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM pragma_foreign_key_check").Scan(&n); err != nil {
		return explain(err)
	}
	if n > 0 {
		return fmt.Errorf("%d rows refer to missing data", n)
	}
	return nil
}

// reclaim returns freed pages to the file system, and empties the journal, which
// still holds deleted data.
func (s *Store) reclaim(ctx context.Context) {
	rows, err := s.del.QueryContext(ctx, "PRAGMA incremental_vacuum")
	if err != nil {
		return
	}
	for rows.Next() { // the pragma frees one page per step
	}
	rows.Close()
	s.journal.Store(true)
	s.emptyJournal(ctx)
}

// emptyJournal moves the journal into the database. A reader in another process
// can prevent that; it is tried again after the next change, and SQLite does it
// when the last process closes the database.
func (s *Store) emptyJournal(ctx context.Context) {
	c, err := s.del.Conn(ctx)
	if err != nil {
		return
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, "PRAGMA busy_timeout(250)"); err != nil {
		return
	}
	defer c.ExecContext(context.WithoutCancel(ctx), "PRAGMA busy_timeout("+busyTimeout+")") //nolint:errcheck // the next connection sets it again
	var busy, pages, moved int
	if err := c.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &pages, &moved); err == nil && busy == 0 {
		s.journal.Store(false)
	}
}

func pack(v any) ([]byte, error) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := json.NewEncoder(z).Encode(v); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func unpack(b []byte, v any) error {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err == nil {
		err = json.NewDecoder(io.LimitReader(z, maxDocument)).Decode(v)
	}
	if err != nil {
		return fmt.Errorf("a stored document is damaged: %w", err)
	}
	return nil
}

var idPattern = regexp.MustCompile(`^(assessment|snapshot)-([0-9]{1,18})$`)

func parseID(kind, id string) (int64, bool) {
	m := idPattern.FindStringSubmatch(id)
	if m == nil || m[1] != kind {
		return 0, false
	}
	n, err := strconv.ParseInt(m[2], 10, 64)
	return n, err == nil && n > 0
}

func makeID(kind string, n int64) string { return fmt.Sprintf("%s-%03d", kind, n) }

func notFound(kind, ref string) error { return fmt.Errorf("%w: %s %q", ErrNotFound, kind, ref) }
