package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/n0bra1nce11/instra/internal/diff"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

var snapshotName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ReferencedError means assessments still use a snapshot.
type ReferencedError struct {
	Snapshot    string
	Assessments []string
}

func (e *ReferencedError) Error() string {
	return fmt.Sprintf("%s is used by %s", e.Snapshot, strings.Join(e.Assessments, ", "))
}

// ValidName checks a snapshot name.
func ValidName(name string) error {
	if !snapshotName.MatchString(name) || idPattern.MatchString(name) {
		return errors.New("a snapshot name needs 1 to 64 letters, digits, dots, dashes or underscores, must start with a letter or digit, and must not look like a snapshot ID")
	}
	return nil
}

// NameAvailable reports whether a new snapshot may use a name.
func (s *Store) NameAvailable(ctx context.Context, name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM snapshots WHERE name = ?", name).Scan(&n); err != nil {
		return explain(err)
	}
	if n > 0 {
		return fmt.Errorf("%w: a snapshot named %q", ErrExists, name)
	}
	return nil
}

// SaveSnapshot stores a snapshot in one transaction and sets its ID.
func (s *Store) SaveSnapshot(ctx context.Context, x *snapshot.Snapshot) error {
	if err := ValidName(x.Meta.Name); err != nil {
		return err
	}
	return s.write(ctx, s.db, func(tx *sql.Tx) error {
		var taken int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM snapshots WHERE name = ?", x.Meta.Name).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return fmt.Errorf("%w: a snapshot named %q", ErrExists, x.Meta.Name)
		}
		total := 0
		for _, items := range x.Items {
			total += len(items)
		}
		r, err := tx.ExecContext(ctx, "INSERT INTO snapshots (name, created_at, status, items_n, doc) VALUES (?,?,?,?,x'')", x.Meta.Name, x.Meta.CreatedAt.UnixNano(), string(x.Meta.Status), total)
		if err != nil {
			return err
		}
		n, err := r.LastInsertId()
		if err != nil {
			return err
		}
		m := x.Meta
		m.ID = makeID("snapshot", n)
		raw, err := pack(m)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE snapshots SET doc = ? WHERE n = ?", raw, n); err != nil {
			return err
		}
		ins, err := tx.PrepareContext(ctx, "INSERT INTO snapshot_items (snapshot, component, key, state, attrs) VALUES (?,?,?,?,?)")
		if err != nil {
			return err
		}
		defer ins.Close()
		for _, c := range snapshot.AllComponents {
			for _, i := range x.Items[c] {
				j, err := json.Marshal(i.Attrs)
				if err != nil {
					return err
				}
				if _, err := ins.ExecContext(ctx, n, string(c), []byte(i.Key), i.State, string(j)); err != nil {
					return err
				}
			}
		}
		x.Meta.ID = m.ID
		return nil
	})
}

func (s *Store) snapshotNumber(ctx context.Context, ref string) (int64, error) {
	var n int64
	id, isID := parseID("snapshot", ref)
	err := s.db.QueryRowContext(ctx, "SELECT n FROM snapshots WHERE (?1 AND n = ?2) OR (NOT ?1 AND name = ?3)", isID, id, ref).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, notFound("snapshot", ref)
	}
	return n, explain(err)
}

// Snapshot loads a snapshot's metadata by ID or name.
func (s *Store) Snapshot(ctx context.Context, ref string) (snapshot.Meta, error) {
	var m snapshot.Meta
	n, err := s.snapshotNumber(ctx, ref)
	if err != nil {
		return m, err
	}
	var doc []byte
	if err := s.db.QueryRowContext(ctx, "SELECT doc FROM snapshots WHERE n = ?", n).Scan(&doc); err != nil {
		return m, explain(err)
	}
	return m, unpack(doc, &m)
}

// Side opens a snapshot for comparison. Its items are streamed in key order.
// Reading fails, rather than ending early, if items are missing.
func (s *Store) Side(ctx context.Context, ref string) (diff.Side, error) {
	m, err := s.Snapshot(ctx, ref)
	if err != nil {
		return diff.Side{}, err
	}
	n, _ := parseID("snapshot", m.ID)
	return diff.Side{Meta: m, Items: func(c snapshot.Component) iter.Seq2[snapshot.Item, error] {
		return func(yield func(snapshot.Item, error) bool) {
			count := 0
			rows, err := s.db.QueryContext(ctx, "SELECT key, state, attrs FROM snapshot_items WHERE snapshot = ? AND component = ? ORDER BY key", n, string(c))
			if err != nil {
				yield(snapshot.Item{}, explain(cancelled(ctx, err)))
				return
			}
			defer rows.Close()
			for rows.Next() {
				i, err := scanItem(rows)
				count++
				if !yield(i, err) || err != nil {
					return
				}
			}
			if err := rows.Err(); err != nil {
				yield(snapshot.Item{}, explain(cancelled(ctx, err)))
			} else if want := m.For(c).Count; count != want {
				yield(snapshot.Item{}, fmt.Errorf("%s has %d of %d %s items; it was deleted or damaged while being read", m.ID, count, want, c))
			}
		}
	}}, nil
}

func scanItem(rows *sql.Rows) (snapshot.Item, error) {
	var i snapshot.Item
	var key, attrs []byte
	if err := rows.Scan(&key, &i.State, &attrs); err != nil {
		return i, err
	}
	i.Key = string(key)
	return i, json.Unmarshal(attrs, &i.Attrs)
}

// ItemQuery filters a snapshot's items. After is the last key already seen.
type ItemQuery struct {
	Component snapshot.Component
	Text      string
	After     []byte
	Limit     int
}

// Items returns one page of items, the key to continue after or nil, and the
// number of matches.
func (s *Store) Items(ctx context.Context, ref string, q ItemQuery) (out []snapshot.Item, next []byte, total int, err error) {
	n, err := s.snapshotNumber(ctx, ref)
	if err != nil {
		return nil, nil, 0, err
	}
	const where = " FROM snapshot_items WHERE snapshot = ?1 AND component = ?2 AND (length(?3) = 0 OR instr(key, ?3) > 0)"
	text := []byte(q.Text)
	if text == nil {
		text = []byte{}
	}
	if err := s.db.QueryRowContext(ctx, "SELECT count(*)"+where, n, string(q.Component), text).Scan(&total); err != nil {
		return nil, nil, 0, explain(err)
	}
	after := q.After
	if after == nil {
		after = []byte{}
	}
	limit := pageLimit(q.Limit)
	rows, err := s.db.QueryContext(ctx, "SELECT key, state, attrs"+where+" AND key > ?4 ORDER BY key LIMIT ?5", n, string(q.Component), text, after, limit+1)
	if err != nil {
		return nil, nil, 0, explain(err)
	}
	defer rows.Close()
	out = []snapshot.Item{}
	for rows.Next() {
		i, err := scanItem(rows)
		if err != nil {
			return nil, nil, 0, err
		}
		if len(out) == limit {
			return out, []byte(out[limit-1].Key), total, nil
		}
		out = append(out, i)
	}
	return out, nil, total, explain(rows.Err())
}

// SnapshotSummary is one row of the snapshot list.
type SnapshotSummary struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	CreatedAt time.Time       `json:"created_at"`
	Status    snapshot.Status `json:"status"`
	Items     int             `json:"items"`
}

// ListSnapshots returns one page, newest first, and the next cursor or 0.
func (s *Store) ListSnapshots(ctx context.Context, cursor int64, limit int) ([]SnapshotSummary, int64, error) {
	limit = pageLimit(limit)
	rows, err := s.db.QueryContext(ctx, "SELECT n, name, created_at, status, items_n FROM snapshots WHERE ?1 = 0 OR n < ?1 ORDER BY n DESC LIMIT ?2", cursor, limit+1)
	if err != nil {
		return nil, 0, explain(err)
	}
	defer rows.Close()
	out := []SnapshotSummary{}
	var last int64
	for rows.Next() {
		var x SnapshotSummary
		var n, at int64
		if err := rows.Scan(&n, &x.Name, &at, &x.Status, &x.Items); err != nil {
			return nil, 0, err
		}
		if len(out) == limit {
			return out, last, nil
		}
		x.ID, x.CreatedAt = makeID("snapshot", n), time.Unix(0, at).UTC()
		out, last = append(out, x), n
	}
	return out, 0, explain(rows.Err())
}

// DeleteSnapshot removes a snapshot. If assessments use it, it fails with a
// ReferencedError unless with names all of them, and then removes them too and
// returns their IDs.
func (s *Store) DeleteSnapshot(ctx context.Context, ref string, with ...string) ([]string, error) {
	n, err := s.snapshotNumber(ctx, ref)
	if err != nil {
		return nil, err
	}
	var users []string
	err = s.write(ctx, s.del, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT assessment FROM comparison_snapshots WHERE snapshot = ? ORDER BY assessment", n)
		if err != nil {
			return err
		}
		defer rows.Close()
		var ns []int64
		for rows.Next() {
			var a int64
			if err := rows.Scan(&a); err != nil {
				return err
			}
			ns, users = append(ns, a), append(users, makeID("assessment", a))
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if slices.ContainsFunc(users, func(u string) bool { return !slices.Contains(with, u) }) {
			return &ReferencedError{makeID("snapshot", n), users}
		}
		for _, a := range ns {
			if err := deleteRow(ctx, tx, "assessment", a, ""); err != nil {
				return err
			}
		}
		return deleteRow(ctx, tx, "snapshot", n, ref)
	})
	if err != nil {
		return nil, err
	}
	s.reclaim(ctx)
	return users, nil
}
