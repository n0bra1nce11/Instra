package storage

import (
	"context"
	"time"
)

// Overview holds totals across all stored assessments.
type Overview struct {
	Kinds      map[string]int `json:"kinds"`
	Levels     map[string]int `json:"findings_by_level"`
	Categories map[string]int `json:"findings_by_category"`
	Days       []Day          `json:"assessments_by_day"` // days with at least one, last 30 days
}

// Day counts the assessments of one UTC day.
type Day struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
}

func (s *Store) counts(ctx context.Context, query string, args ...any) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, explain(err)
	}
	defer rows.Close()
	m := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		m[k] = n
	}
	return m, explain(rows.Err())
}

// Overview computes the totals.
func (s *Store) Overview(ctx context.Context) (Overview, error) {
	var o Overview
	var err error
	if o.Kinds, err = s.counts(ctx, "SELECT kind, count(*) FROM assessments GROUP BY kind"); err != nil {
		return o, err
	}
	if o.Levels, err = s.counts(ctx, "SELECT level, count(*) FROM findings GROUP BY level"); err != nil {
		return o, err
	}
	if o.Categories, err = s.counts(ctx, "SELECT category, count(*) FROM findings GROUP BY category"); err != nil {
		return o, err
	}
	since := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -29).UnixNano()
	rows, err := s.db.QueryContext(ctx, "SELECT date(created_at / 1000000000, 'unixepoch') AS d, count(*) FROM assessments WHERE created_at >= ? GROUP BY d ORDER BY d", since)
	if err != nil {
		return o, explain(err)
	}
	defer rows.Close()
	o.Days = []Day{}
	for rows.Next() {
		var d Day
		if err := rows.Scan(&d.Date, &d.Count); err != nil {
			return o, err
		}
		o.Days = append(o.Days, d)
	}
	return o, explain(rows.Err())
}

// Counts groups an assessment's evidence.
type Counts struct {
	Class    map[string]int `json:"class"`
	Category map[string]int `json:"category"`
}

// EvidenceCounts counts an assessment's evidence by class and category.
func (s *Store) EvidenceCounts(ctx context.Context, id string) (Counts, error) {
	var c Counts
	n, ok := parseID("assessment", id)
	if !ok {
		return c, notFound("assessment", id)
	}
	var err error
	if c.Class, err = s.counts(ctx, "SELECT class, count(*) FROM evidence WHERE assessment = ? GROUP BY class", n); err != nil {
		return c, err
	}
	c.Category, err = s.counts(ctx, "SELECT category, count(*) FROM evidence WHERE assessment = ? GROUP BY category", n)
	return c, err
}
