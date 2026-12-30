package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/n0bra1nce11/instra/internal/app"
	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/auth"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/report"
	"github.com/n0bra1nce11/instra/internal/rules"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/snapshot"
	"github.com/n0bra1nce11/instra/internal/storage"
	"github.com/n0bra1nce11/instra/internal/version"
)

type object = map[string]any

func (s *Server) signIn(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Token string `json:"token"`
	}
	if err := read(w, r, &in); err != nil {
		return err
	}
	old := ""
	if c, err := r.Cookie(s.cookie); err == nil {
		old = c.Value
	}
	x, err := s.auth.Exchange(in.Token, old)
	if errors.Is(err, auth.ErrLimited) {
		return &problem{http.StatusTooManyRequests, "too_many_attempts", err.Error(), nil}
	}
	if err != nil {
		return &problem{http.StatusUnauthorized, "invalid_token", err.Error(), nil}
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: x.Cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode}) //nolint:gosec // loopback HTTP cannot use Secure
	return respond(w, http.StatusOK, object{"key": x.Key})
}

func (s *Server) session(w http.ResponseWriter, _ *http.Request) error {
	return respond(w, http.StatusOK, object{"signed_in": true, "idle_minutes": s.app.Config.UI.IdleMinutes, "version": version.Version})
}

func (s *Server) signOut(w http.ResponseWriter, r *http.Request) error {
	if c, err := r.Cookie(s.cookie); err == nil {
		s.auth.Revoke(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode}) //nolint:gosec // see signIn
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) error {
	st, err := s.app.Store.Stats(r.Context())
	if err != nil {
		return err
	}
	totals, err := s.app.Store.Overview(r.Context())
	if err != nil {
		return err
	}
	recent, _, err := s.app.Store.ListAssessments(r.Context(), storage.AssessmentQuery{Limit: 6})
	if err != nil {
		return err
	}
	snaps, _, err := s.app.Store.ListSnapshots(r.Context(), 0, 4)
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"database": st, "totals": totals, "recent": recent, "snapshots": snaps})
}

func (s *Server) accepted(w http.ResponseWriter, v jobView, err error) error {
	if err != nil {
		return err
	}
	return respond(w, http.StatusAccepted, v)
}

func (s *Server) inspect(w http.ResponseWriter, r *http.Request) error {
	name := r.URL.Query().Get("name")
	if name == "" || len(name) > 1024 {
		return invalid("The file needs a name.")
	}
	release, err := s.jobs.reserve("inspection")
	if err != nil {
		return err
	}
	f, remove, err := s.uploads.receive(w, r, s.app.Config.Inspect.MaxPackageMiB<<20)
	if err != nil {
		release()
		return err
	}
	done := func() { remove(); release() }
	label, _ := sanitize.Path(name)
	v, err := s.jobs.start(r, "inspection", label, done, func(ctx context.Context, _ func(string, int)) (map[string]any, error) {
		a, err := s.app.Inspect(ctx, name, f, app.InspectOptions{})
		return object{"id": a.ID, "kind": a.Kind}, err
	})
	if err != nil {
		done()
	}
	return s.accepted(w, v, err)
}

func (s *Server) listAssessments(w http.ResponseWriter, r *http.Request) error {
	cursor, limit, err := page(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	kind := q.Get("kind")
	if kind != "" && kind != "artifact" && !slices.Contains(assessment.Kinds, assessment.Kind(kind)) {
		return invalid("Unknown kind.")
	}
	l, next, err := s.app.Store.ListAssessments(r.Context(), storage.AssessmentQuery{Kind: kind, Text: q.Get("q"), Cursor: cursor, Limit: limit})
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"assessments": l, "next": next})
}

func (s *Server) assessment(w http.ResponseWriter, r *http.Request) error {
	a, err := s.app.Store.AssessmentHead(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	counts, err := s.app.Store.EvidenceCounts(r.Context(), a.ID)
	if err != nil {
		return err
	}
	files := 0
	if a.Package != nil {
		files, a.Package.Files = len(a.Package.Files), nil
	}
	return respond(w, http.StatusOK, object{"assessment": a, "evidence_counts": counts, "file_count": files})
}

func (s *Server) packageFiles(w http.ResponseWriter, r *http.Request) error {
	cursor, limit, err := page(r)
	if err != nil {
		return err
	}
	a, err := s.app.Store.AssessmentHead(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	if limit == 0 {
		limit = 100
	}
	out, total, next := []any{}, 0, 0
	if a.Package != nil {
		text := strings.ToLower(r.URL.Query().Get("q"))
		for i, f := range a.Package.Files {
			if !strings.Contains(strings.ToLower(f.Path), text) {
				continue
			}
			total++
			if i < int(cursor) {
				continue
			}
			if len(out) < limit {
				out = append(out, f)
			} else if next == 0 {
				next = i
			}
		}
	}
	return respond(w, http.StatusOK, object{"files": out, "total": total, "next": next})
}

func (s *Server) evidence(w http.ResponseWriter, r *http.Request) error {
	cursor, limit, err := page(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	class := q.Get("class")
	if class != "" && !slices.Contains(evidence.Classes, evidence.Class(class)) {
		return invalid("Unknown evidence class.")
	}
	query := storage.EvidenceQuery{Class: class, Category: q.Get("category"), Text: q.Get("q"), Cursor: cursor, Limit: limit}
	if ids := q.Get("ids"); ids != "" {
		query.IDs = strings.Split(ids, ",")
	}
	l, next, total, err := s.app.Store.Evidence(r.Context(), r.PathValue("id"), query)
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"evidence": l, "next": next, "total": total})
}

func confirmed(confirm, id string) error {
	if confirm != id {
		return &problem{http.StatusBadRequest, "confirmation_required", "Confirm the deletion by repeating the ID.", nil}
	}
	return nil
}

func (s *Server) deleteAssessment(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Confirm string `json:"confirm"`
	}
	if err := read(w, r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := confirmed(in.Confirm, id); err != nil {
		return err
	}
	if err := s.app.Store.DeleteAssessment(r.Context(), id); err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"deleted": []string{id}})
}

func (s *Server) prune(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		KeepLast int      `json:"keep_last"`
		Days     int      `json:"older_than_days"`
		DryRun   bool     `json:"dry_run"`
		Confirm  bool     `json:"confirm"`
		IDs      []string `json:"ids"` // the list the user confirmed
	}
	if err := read(w, r, &in); err != nil {
		return err
	}
	if in.KeepLast < 0 || in.Days < 0 || in.Days > 36500 || in.KeepLast == 0 && in.Days == 0 {
		return invalid("Choose how many assessments to keep, an age in days, or both.")
	}
	if !in.DryRun && (!in.Confirm || in.IDs == nil) {
		return &problem{http.StatusBadRequest, "confirmation_required", "Confirm the deletion.", nil}
	}
	ids, err := s.app.Store.Prune(r.Context(), storage.Policy{KeepLast: in.KeepLast, MaxAge: time.Duration(in.Days) * 24 * time.Hour, Only: in.IDs}, in.DryRun)
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"deleted": append([]string{}, ids...), "dry_run": in.DryRun})
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) error {
	cursor, limit, err := page(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	if l := q.Get("level"); l != "" {
		if _, err := rules.ParseLevel(l); err != nil {
			return invalid("Unknown level.")
		}
	}
	l, next, err := s.app.Store.Findings(r.Context(), storage.FindingQuery{Level: q.Get("level"), Category: q.Get("category"), Text: q.Get("q"), Cursor: cursor, Limit: limit})
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"findings": l, "next": next})
}

type snapshotRequest struct {
	Name        string   `json:"name"`
	Components  []string `json:"components"`
	Roots       []string `json:"roots"`
	Exclude     []string `json:"exclude"`
	For         string   `json:"for"`
	Approve     []string `json:"approve"`
	HashTargets *bool    `json:"hash_targets"`
}

func (q snapshotRequest) options() app.SnapshotOptions {
	return app.SnapshotOptions{Name: q.Name, Components: q.Components, Roots: q.Roots, Exclude: q.Exclude, For: q.For, Approve: q.Approve, HashTargets: q.HashTargets}
}

// checkScope resolves the scope and reports a bad one as the user's mistake.
func (s *Server) checkScope(r *http.Request, q snapshotRequest) (snapshot.Scope, error) {
	x, err := s.app.Scope(r.Context(), q.options())
	if err != nil && !errors.Is(err, storage.ErrNotFound) && r.Context().Err() == nil {
		err = invalid("%s", sanitize.Terminal(err.Error()))
	}
	return x, err
}

const shownTargets = 200 // per status

func summarizeTargets(all []snapshot.Target) ([]snapshot.Target, map[snapshot.TargetStatus]int) {
	n := map[snapshot.TargetStatus]int{}
	out := []snapshot.Target{}
	for _, t := range all {
		if n[t.Status]++; n[t.Status] <= shownTargets {
			out = append(out, t)
		}
	}
	return out, n
}

func (s *Server) scope(w http.ResponseWriter, r *http.Request) error {
	var q snapshotRequest
	if err := read(w, r, &q); err != nil {
		return err
	}
	x, err := s.checkScope(r, q)
	if err != nil {
		return err
	}
	x = x.Public()
	shown, counts := summarizeTargets(x.Targets)
	x.Targets = nil
	return respond(w, http.StatusOK, object{"scope": x, "targets": shown, "target_counts": counts})
}

func (s *Server) createSnapshot(w http.ResponseWriter, r *http.Request) error {
	var q snapshotRequest
	if err := read(w, r, &q); err != nil {
		return err
	}
	if err := s.app.Store.NameAvailable(r.Context(), q.Name); err != nil {
		if !errors.Is(err, storage.ErrExists) && storage.ValidName(q.Name) != nil {
			err = invalid("%s", err)
		}
		return err
	}
	if _, err := s.checkScope(r, q); err != nil {
		return err
	}
	release, err := s.jobs.reserve("snapshot")
	if err != nil {
		return err
	}
	v, err := s.jobs.start(r, "snapshot", q.Name, release, func(ctx context.Context, progress func(string, int)) (map[string]any, error) {
		m, err := s.app.CreateSnapshot(ctx, q.options(), func(p snapshot.Progress) { progress(string(p.Component), p.Done) })
		return object{"id": m.ID, "name": m.Name, "status": m.Status}, err
	})
	if err != nil {
		release()
	}
	return s.accepted(w, v, err)
}

func (s *Server) listSnapshots(w http.ResponseWriter, r *http.Request) error {
	cursor, limit, err := page(r)
	if err != nil {
		return err
	}
	l, next, err := s.app.Store.ListSnapshots(r.Context(), cursor, limit)
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"snapshots": l, "next": next})
}

func (s *Server) snapshot(w http.ResponseWriter, r *http.Request) error {
	m, err := s.app.Store.Snapshot(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	m = m.Public()
	shown, counts := summarizeTargets(m.Scope.Targets)
	m.Scope.Targets = nil
	m.Coverage = assessment.InfoOf(m).Coverage // shortened issue lists with exact totals
	return respond(w, http.StatusOK, object{"snapshot": m, "targets": shown, "target_counts": counts, "incomplete_reasons": append([]string{}, app.SnapshotIncomplete(m)...)})
}

func (s *Server) items(w http.ResponseWriter, r *http.Request) error {
	_, limit, err := page(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	c, err := snapshot.ParseComponents([]string{q.Get("component")})
	if err != nil {
		return invalid("Unknown component.")
	}
	after, err := base64.RawURLEncoding.DecodeString(q.Get("after"))
	if err != nil {
		return invalid("Bad page position.")
	}
	l, next, total, err := s.app.Store.Items(r.Context(), r.PathValue("id"), storage.ItemQuery{Component: c[0], Text: q.Get("q"), After: after, Limit: limit})
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"items": app.ViewItems(l), "next": base64.RawURLEncoding.EncodeToString(next), "total": total})
}

func (s *Server) deleteSnapshot(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Confirm string   `json:"confirm"`
		With    []string `json:"with_assessments"` // IDs the user was shown
	}
	if err := read(w, r, &in); err != nil {
		return err
	}
	m, err := s.app.Store.Snapshot(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	if err := confirmed(in.Confirm, m.ID); err != nil {
		return err
	}
	gone, err := s.app.Store.DeleteSnapshot(r.Context(), m.ID, in.With...)
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"deleted": append([]string{m.ID}, gone...)})
}

func (s *Server) compare(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Before            string `json:"before"`
		After             string `json:"after"`
		Against           string `json:"against"`
		AllowIncompatible bool   `json:"allow_incompatible"`
	}
	if err := read(w, r, &in); err != nil {
		return err
	}
	if in.Before == "" || in.After == "" {
		return invalid("Choose two snapshots.")
	}
	release, err := s.jobs.reserve("comparison")
	if err != nil {
		return err
	}
	v, err := s.jobs.start(r, "comparison", sanitize.Terminal(sanitize.Clip(in.Before+" → "+in.After, 200)), release, func(ctx context.Context, _ func(string, int)) (map[string]any, error) {
		a, err := s.app.Compare(ctx, in.Before, in.After, app.CompareOptions{Against: in.Against, AllowIncompatible: in.AllowIncompatible})
		return object{"id": a.ID, "kind": a.Kind}, err
	})
	if err != nil {
		release()
	}
	return s.accepted(w, v, err)
}

func (s *Server) rules(w http.ResponseWriter, _ *http.Request) error {
	return respond(w, http.StatusOK, object{"rules": s.app.Rules.Rules})
}

func (s *Server) validateRules(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		YAML string `json:"yaml"`
	}
	if err := read(w, r, &in); err != nil {
		return err
	}
	set, problems := rules.Load(strings.NewReader(in.YAML))
	return respond(w, http.StatusOK, object{"valid": len(problems) == 0, "count": len(set.Rules), "problems": append([]rules.Problem{}, problems...)})
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	f, err := report.ParseFormat(q.Get("format"))
	if err != nil {
		return invalid("%s", err)
	}
	a, err := s.app.Store.Assessment(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := report.Render(&b, f, a, report.Options{IncludeHost: q.Get("include_host") == "true"}); err != nil {
		return err
	}
	// Always a download: the report is never a page on this origin.
	w.Header().Set("Content-Type", map[report.Format]string{report.JSON: "application/json", report.HTML: "text/html", report.Markdown: "text/markdown"}[f]+"; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fmt.Sprintf("instra-%s.%s", a.ID, f.Extension())}))
	_, _ = w.Write(b.Bytes())
	return nil
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) error {
	st, err := s.app.Store.Stats(r.Context())
	if err != nil {
		return err
	}
	x, err := s.app.Scope(r.Context(), app.SnapshotOptions{})
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, object{"version": version.Get(), "config": s.app.Config, "database": st, "address": s.host, "default_scope": x.Public()})
}

func (s *Server) doctor(w http.ResponseWriter, r *http.Request) error {
	return respond(w, http.StatusOK, s.app.Doctor(r.Context()))
}

func (s *Server) listJobs(w http.ResponseWriter, _ *http.Request) error {
	return respond(w, http.StatusOK, object{"jobs": s.jobs.list()})
}

func (s *Server) job(w http.ResponseWriter, r *http.Request) error {
	v, err := s.jobs.get(r.PathValue("id"), false)
	if err != nil {
		return err
	}
	return respond(w, http.StatusOK, v)
}

func (s *Server) cancelJob(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.jobs.get(r.PathValue("id"), true); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
