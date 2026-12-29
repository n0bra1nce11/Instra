package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/rules"
)

const maxPage = 500

func pageLimit(n int) int {
	if n <= 0 {
		return 50
	}
	return min(n, maxPage)
}

// SaveAssessment stores a new assessment and sets its ID.
func (s *Store) SaveAssessment(ctx context.Context, a *assessment.Assessment) error {
	a.CreatedAt = a.CreatedAt.UTC().Round(0)
	a.EvidenceTotal = len(a.Evidence)
	return s.write(ctx, s.db, func(tx *sql.Tx) error {
		var artifact, sum string
		if a.Artifact != nil {
			artifact, sum = a.Artifact.Name, a.Artifact.SHA256
		}
		levels := a.CountByLevel()
		r, err := tx.ExecContext(ctx, `INSERT INTO assessments (kind, title, created_at, artifact, sha256, incomplete, evidence_n, n_info, n_review, n_issue, doc) VALUES (?,?,?,?,?,?,?,?,?,?,x'')`,
			string(a.Kind), a.Title, a.CreatedAt.UnixNano(), artifact, sum, a.Incomplete, len(a.Evidence), levels[rules.Info], levels[rules.Review], levels[rules.Issue])
		if err != nil {
			return err
		}
		n, err := r.LastInsertId()
		if err != nil {
			return err
		}
		doc := *a
		doc.ID, doc.Evidence = makeID("assessment", n), nil
		raw, err := pack(doc)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE assessments SET doc = ? WHERE n = ?", raw, n); err != nil {
			return err
		}
		ins, err := tx.PrepareContext(ctx, "INSERT INTO evidence (assessment, seq, id, class, category, subject, doc) VALUES (?,?,?,?,?,?,?)")
		if err != nil {
			return err
		}
		defer ins.Close()
		for i, e := range a.Evidence {
			j, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if _, err := ins.ExecContext(ctx, n, i+1, e.ID, string(e.Class), e.Category, e.Subject.Value, string(j)); err != nil {
				return err
			}
		}
		for i, f := range a.Findings {
			j, err := json.Marshal(f)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO findings (assessment, seq, rule, rule_version, category, level, title, doc) VALUES (?,?,?,?,?,?,?,?)",
				n, i+1, f.RuleID, f.RuleVersion, f.Category, string(f.Level), f.Title, string(j)); err != nil {
				return err
			}
		}
		if a.Comparison != nil {
			for _, id := range []string{a.Comparison.Before.ID, a.Comparison.After.ID} {
				sn, ok := parseID("snapshot", id)
				if !ok {
					return notFound("snapshot", id)
				}
				if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO comparison_snapshots (assessment, snapshot) VALUES (?,?)", n, sn); err != nil {
					return err
				}
			}
		}
		a.ID = doc.ID
		return nil
	})
}

// AssessmentHead loads an assessment without its evidence.
func (s *Store) AssessmentHead(ctx context.Context, id string) (assessment.Assessment, error) {
	var a assessment.Assessment
	n, ok := parseID("assessment", id)
	if !ok {
		return a, notFound("assessment", id)
	}
	var doc []byte
	err := s.db.QueryRowContext(ctx, "SELECT doc FROM assessments WHERE n = ?", n).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return a, notFound("assessment", id)
	}
	if err != nil {
		return a, explain(err)
	}
	return a, unpack(doc, &a)
}

// Assessment loads a complete assessment.
func (s *Store) Assessment(ctx context.Context, id string) (assessment.Assessment, error) {
	a, err := s.AssessmentHead(ctx, id)
	if err != nil {
		return a, err
	}
	n, _ := parseID("assessment", id)
	rows, err := s.db.QueryContext(ctx, "SELECT doc FROM evidence WHERE assessment = ? ORDER BY seq", n)
	if err != nil {
		return a, explain(err)
	}
	defer rows.Close()
	for rows.Next() {
		var j []byte
		var e evidence.Evidence
		if err := rows.Scan(&j); err != nil {
			return a, err
		}
		if err := json.Unmarshal(j, &e); err != nil {
			return a, err
		}
		a.Evidence = append(a.Evidence, e)
	}
	if err := rows.Err(); err != nil {
		return a, explain(err)
	}
	if len(a.Evidence) != a.EvidenceTotal {
		return a, notFound("assessment", id) // deleted between the two reads
	}
	return a, nil
}

// DeleteAssessment removes an assessment and everything that belongs to it.
func (s *Store) DeleteAssessment(ctx context.Context, id string) error {
	n, ok := parseID("assessment", id)
	if !ok {
		return notFound("assessment", id)
	}
	err := s.write(ctx, s.del, func(tx *sql.Tx) error { return deleteRow(ctx, tx, "assessment", n, id) })
	if err == nil {
		s.reclaim(ctx)
	}
	return err
}

func deleteRow(ctx context.Context, tx *sql.Tx, kind string, n int64, ref string) error {
	r, err := tx.ExecContext(ctx, "DELETE FROM "+kind+"s WHERE n = ?", n) // kind is a constant
	if err != nil {
		return err
	}
	if c, err := r.RowsAffected(); err != nil || c == 0 {
		return errors.Join(err, notFound(kind, ref))
	}
	return nil
}

// AssessmentSummary is one row of the history.
type AssessmentSummary struct {
	ID         string              `json:"id"`
	Kind       assessment.Kind     `json:"kind"`
	Title      string              `json:"title"`
	CreatedAt  time.Time           `json:"created_at"`
	Artifact   string              `json:"artifact,omitempty"`
	SHA256     string              `json:"sha256,omitempty"`
	Incomplete bool                `json:"incomplete"`
	Evidence   int                 `json:"evidence_total"`
	Findings   map[rules.Level]int `json:"findings"`
}

// AssessmentQuery filters the history. Results are newest first.
type AssessmentQuery struct {
	Kind   string // a kind, or "artifact" for everything but comparisons
	Text   string
	Cursor int64
	Limit  int
}

// ListAssessments returns one page and the cursor of the next, or 0.
func (s *Store) ListAssessments(ctx context.Context, q AssessmentQuery) ([]AssessmentSummary, int64, error) {
	limit := pageLimit(q.Limit)
	rows, err := s.db.QueryContext(ctx, `SELECT n, kind, title, created_at, artifact, sha256, incomplete, evidence_n, n_info, n_review, n_issue FROM assessments
		WHERE (?1 = 0 OR n < ?1) AND (?2 = '' OR kind = ?2 OR ?2 = 'artifact' AND kind <> 'comparison') AND (?3 = '' OR instr(lower(title), lower(?3)) > 0 OR sha256 = lower(?3)) ORDER BY n DESC LIMIT ?4`, q.Cursor, q.Kind, q.Text, limit+1)
	if err != nil {
		return nil, 0, explain(err)
	}
	defer rows.Close()
	out := []AssessmentSummary{}
	var ns []int64
	for rows.Next() {
		var a AssessmentSummary
		var n, at int64
		var i, r, x int
		if err := rows.Scan(&n, &a.Kind, &a.Title, &at, &a.Artifact, &a.SHA256, &a.Incomplete, &a.Evidence, &i, &r, &x); err != nil {
			return nil, 0, err
		}
		a.ID, a.CreatedAt = makeID("assessment", n), time.Unix(0, at).UTC()
		a.Findings = map[rules.Level]int{rules.Info: i, rules.Review: r, rules.Issue: x}
		out, ns = append(out, a), append(ns, n)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, explain(err)
	}
	if len(out) > limit {
		return out[:limit], ns[limit-1], nil
	}
	return out, 0, nil
}

// EvidenceQuery filters evidence within one assessment.
type EvidenceQuery struct {
	Class, Category, Text string
	IDs                   []string
	Cursor                int64
	Limit                 int
}

// Evidence returns one page, the next cursor or 0, and the number of matches.
func (s *Store) Evidence(ctx context.Context, id string, q EvidenceQuery) (out []evidence.Evidence, next int64, total int, err error) {
	n, ok := parseID("assessment", id)
	if !ok {
		return nil, 0, 0, notFound("assessment", id)
	}
	where := " FROM evidence WHERE assessment = ? AND (? = '' OR class = ?) AND (? = '' OR category = ?) AND (? = '' OR instr(lower(subject), lower(?)) > 0 OR instr(category, lower(?)) > 0" +
		" OR instr(lower(coalesce(json_extract(doc, '$.source.file'), json_extract(doc, '$.source.artifact'), '') || ':' || coalesce(json_extract(doc, '$.source.line'), '')), lower(?)) > 0" +
		" OR instr(lower(json_extract(doc, '$.explanation')), lower(?)) > 0)"
	args := []any{n, q.Class, q.Class, q.Category, q.Category, q.Text, q.Text, q.Text, q.Text, q.Text}
	if len(q.IDs) > 0 {
		ids := q.IDs[:min(len(q.IDs), maxPage)]
		where += " AND id IN (?" + strings.Repeat(",?", len(ids)-1) + ")"
		for _, x := range ids {
			args = append(args, x)
		}
	}
	if err := s.db.QueryRowContext(ctx, "SELECT count(*)"+where, args...).Scan(&total); err != nil {
		return nil, 0, 0, explain(err)
	}
	limit := pageLimit(q.Limit)
	rows, err := s.db.QueryContext(ctx, "SELECT seq, doc"+where+" AND seq > ? ORDER BY seq LIMIT ?", append(slices.Clone(args), q.Cursor, limit+1)...)
	if err != nil {
		return nil, 0, 0, explain(err)
	}
	defer rows.Close()
	out = []evidence.Evidence{}
	var last int64
	for rows.Next() {
		var seq int64
		var j []byte
		var e evidence.Evidence
		if err := rows.Scan(&seq, &j); err != nil {
			return nil, 0, 0, err
		}
		if len(out) == limit {
			return out, last, total, nil
		}
		if err := json.Unmarshal(j, &e); err != nil {
			return nil, 0, 0, err
		}
		out, last = append(out, e), seq
	}
	return out, 0, total, explain(rows.Err())
}

// FindingRow is a finding with the assessment it belongs to.
type FindingRow struct {
	Assessment string `json:"assessment"`
	Subject    string `json:"assessment_title"`
	rules.Finding
}

// FindingQuery filters findings across all assessments, newest first.
type FindingQuery struct {
	Level, Category, Text string
	Cursor                int64
	Limit                 int
}

// Findings returns one page and the next cursor, or 0.
func (s *Store) Findings(ctx context.Context, q FindingQuery) ([]FindingRow, int64, error) {
	limit := pageLimit(q.Limit)
	const span = 100_000 // more findings than rules can exist per assessment
	rows, err := s.db.QueryContext(ctx, `SELECT f.assessment, f.seq, a.title, f.doc FROM findings f JOIN assessments a ON a.n = f.assessment
		WHERE (?1 = 0 OR f.assessment < ?1 / ?6 OR (f.assessment = ?1 / ?6 AND f.seq > ?1 % ?6)) AND (?2 = '' OR f.level = ?2) AND (?3 = '' OR f.category = ?3)
		AND (?4 = '' OR instr(lower(f.title), lower(?4)) > 0 OR instr(lower(a.title), lower(?4)) > 0 OR instr(lower(f.rule), lower(?4)) > 0)
		ORDER BY f.assessment DESC, f.seq LIMIT ?5`, q.Cursor, q.Level, q.Category, q.Text, limit+1, span)
	if err != nil {
		return nil, 0, explain(err)
	}
	defer rows.Close()
	out := []FindingRow{}
	var last int64
	for rows.Next() {
		var n, seq int64
		var j []byte
		var f FindingRow
		if err := rows.Scan(&n, &seq, &f.Subject, &j); err != nil {
			return nil, 0, err
		}
		if len(out) == limit {
			return out, last, nil
		}
		if err := json.Unmarshal(j, &f.Finding); err != nil {
			return nil, 0, err
		}
		f.Assessment = makeID("assessment", n)
		out, last = append(out, f), n*span+seq
	}
	return out, 0, explain(rows.Err())
}

// Policy selects assessments to prune. Those among the newest KeepLast are
// always kept; the rest are pruned if older than MaxAge, or at any age if
// MaxAge is 0.
type Policy struct {
	KeepLast int
	MaxAge   time.Duration
	Only     []string // if not nil, IDs the user confirmed; no other is deleted
}

// Prune deletes assessments and returns their IDs. A dry run only lists them.
// Snapshots are never pruned.
func (s *Store) Prune(ctx context.Context, p Policy, dryRun bool) ([]string, error) {
	if p.KeepLast <= 0 && p.MaxAge <= 0 {
		return nil, errors.New("choose how many assessments to keep, or a maximum age")
	}
	cutoff := int64(1<<63 - 1)
	if p.MaxAge > 0 {
		cutoff = time.Now().Add(-p.MaxAge).UnixNano()
	}
	var ids []string
	err := s.write(ctx, s.del, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT n FROM assessments WHERE created_at < ?1 AND n NOT IN (SELECT n FROM assessments ORDER BY n DESC LIMIT ?2) ORDER BY n", cutoff, p.KeepLast)
		if err != nil {
			return err
		}
		defer rows.Close()
		var ns []int64
		for rows.Next() {
			var n int64
			if err := rows.Scan(&n); err != nil {
				return err
			}
			ns = append(ns, n)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		confirmed := map[string]bool{}
		for _, id := range p.Only {
			confirmed[id] = true
		}
		for _, n := range ns {
			id := makeID("assessment", n)
			if p.Only != nil && !confirmed[id] {
				continue
			}
			ids = append(ids, id)
			if !dryRun {
				if err := deleteRow(ctx, tx, "assessment", n, ""); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !dryRun && len(ids) > 0 {
		s.reclaim(ctx)
	}
	return ids, nil
}
