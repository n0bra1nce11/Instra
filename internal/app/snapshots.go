package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/config"
	"github.com/n0bra1nce11/instra/internal/correlation"
	"github.com/n0bra1nce11/instra/internal/diff"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/rules"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/snapshot"
	"github.com/n0bra1nce11/instra/internal/version"
)

// SnapshotOptions selects what a snapshot records. Empty values mean the
// configured defaults.
type SnapshotOptions struct {
	Name        string
	Components  []string
	Roots       []string
	Exclude     []string
	For         string                 // ID of an assessment whose paths to include
	ForArtifact *assessment.Assessment // an unsaved assessment, instead of For
	Approve     []string               // locations approved for artifact paths
	HashTargets *bool                  // nil means the configured default
	KeepPartial bool
}

func paths(in ...[]string) []snapshot.Path {
	var out []snapshot.Path
	for _, l := range in {
		for _, p := range l {
			out = append(out, snapshot.Path(p))
		}
	}
	return out
}

func orDefault(v, def []string) []string {
	if len(v) > 0 {
		return v
	}
	return def
}

// stateDir returns the real location of the state directory if the fixed
// exclusions do not already cover it.
func (a *App) stateDir() string {
	if a.Store == nil {
		return ""
	}
	dir, err := filepath.Abs(a.Store.Dir())
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	if snapshot.Protect(dir) == snapshot.Excluded {
		return ""
	}
	return dir
}

// Scope resolves the options into an exact scope without reading any file it
// names. It is also the preview shown before a snapshot.
func (a *App) Scope(ctx context.Context, o SnapshotOptions) (snapshot.Scope, error) {
	c := a.Config.Snapshot
	id, err := a.Host.Identity()
	if err != nil {
		return snapshot.Scope{}, err
	}
	s := snapshot.Scope{Roots: paths(orDefault(o.Roots, c.Roots)), Exclude: paths(c.Exclude, o.Exclude), HashTargets: c.HashTargets,
		Limits: snapshot.Limits{Entries: c.MaxEntries, Depth: c.MaxDepth, FileHashBytes: c.MaxFileHashMiB << 20, TotalHashBytes: c.MaxTotalHashMiB << 20, Duration: config.Seconds(c.MaxSeconds)}}
	if own := a.stateDir(); own != "" { // otherwise Instra would report its own database as changed
		s.Exclude = append(s.Exclude, snapshot.Path(own))
	}
	if o.HashTargets != nil {
		s.HashTargets = *o.HashTargets
	}
	if s.Components, err = snapshot.ParseComponents(orDefault(o.Components, c.Components)); err != nil {
		return s, err
	}
	aliases := a.Host.RootAliases()
	if s, err = s.Normalize(id.Home, aliases); err != nil {
		return s, err
	}
	art := o.ForArtifact
	if o.For != "" {
		x, err := a.artifact(ctx, o.For)
		if err != nil {
			return s, err
		}
		art = &x
	}
	if art == nil {
		return s, nil
	}
	approved, err := snapshot.Scope{Roots: paths(c.ApprovedTargets, o.Approve)}.ApprovedLocations(id.Home, aliases)
	if err != nil {
		return s, err
	}
	raw := targetPaths(*art)
	if len(raw) > snapshot.MaxTargets {
		s.TargetsOmitted = len(raw) - snapshot.MaxTargets
		raw = raw[:snapshot.MaxTargets]
	}
	s.TargetsFor = art.ID
	if s.TargetsFor == "" {
		s.TargetsFor = art.Title
	}
	s.Targets = snapshot.AuthorizeTargets(raw, snapshot.TargetPolicy{Home: id.Home, Aliases: aliases, Roots: s.Roots, Approved: approved, HashTargets: s.HashTargets})
	return s, nil
}

// ErrNotArtifact means that an assessment is not of an inspected file.
var ErrNotArtifact = errors.New("choose the assessment of a script or package")

// artifact loads a script or package assessment.
func (a *App) artifact(ctx context.Context, id string) (assessment.Assessment, error) {
	x, err := a.Store.Assessment(ctx, id)
	if err == nil && x.Kind == assessment.Comparison {
		err = fmt.Errorf("%s is a comparison; %w", id, ErrNotArtifact)
	}
	return x, err
}

// targetPaths lists the raw paths an artifact names, evidence first.
func targetPaths(a assessment.Assessment) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range correlation.FromEvidence(a.Evidence) {
		if p.Kind != "path" || p.Certainty == evidence.Unresolved || p.Redacted {
			continue
		}
		add(p.Value)
		if p.Child != "" {
			add(strings.TrimSuffix(p.Value, "/") + "/" + p.Child)
		}
	}
	if a.Package != nil {
		for _, f := range a.Package.Files {
			if raw, err := sanitize.DecodePath(f.Path); err == nil && !f.Redacted && f.Type != "directory" {
				add(string(raw))
			}
		}
	}
	return out
}

// CreateSnapshot collects and stores a snapshot. Cancelling leaves nothing
// behind unless KeepPartial is set.
func (a *App) CreateSnapshot(ctx context.Context, o SnapshotOptions, progress func(snapshot.Progress)) (snapshot.Meta, error) {
	if err := a.Store.NameAvailable(ctx, o.Name); err != nil {
		return snapshot.Meta{}, err
	}
	s, err := a.Scope(ctx, o)
	if err != nil {
		return snapshot.Meta{}, err
	}
	e := snapshot.Engine{Host: a.Host, Version: version.Version, KeepPartial: o.KeepPartial}
	x, err := e.Create(ctx, o.Name, s, progress)
	if err != nil {
		return snapshot.Meta{}, err
	}
	if o.KeepPartial {
		ctx = context.WithoutCancel(ctx)
	}
	if err := a.Store.SaveSnapshot(ctx, &x); err != nil {
		return snapshot.Meta{}, err
	}
	a.Log.Debug("snapshot stored", "id", x.Meta.ID, "status", x.Meta.Status, "duration", x.Meta.FinishedAt.Sub(x.Meta.CreatedAt).Round(time.Millisecond))
	return x.Meta, nil
}

// SnapshotIncomplete lists why a snapshot does not cover its scope. Paths that
// an unprivileged user can never read are reported in coverage, not here.
func SnapshotIncomplete(m snapshot.Meta) []string {
	var out []string
	for _, c := range m.Coverage {
		if c.Status == snapshot.Unavailable {
			out = append(out, fmt.Sprintf("the %s component is unavailable (%s)", c.Component, strings.ReplaceAll(c.Reason, "_", " ")))
		}
		if c.Truncated || len(c.LimitsHit) > 0 {
			out = append(out, fmt.Sprintf("a limit was reached in the %s component (%s)", c.Component, strings.Join(c.LimitsHit, ", ")))
		}
		if len(c.Missing) > 0 {
			out = append(out, fmt.Sprintf("part of the %s component is unavailable", c.Component))
		}
	}
	return out
}

// CompareOptions adjusts a comparison.
type CompareOptions struct {
	Against           string // ID of a script or package assessment
	AllowIncompatible bool
	NoSave            bool
}

// Compare compares two stored snapshots and, if asked, relates the differences
// to an inspected artifact.
func (a *App) Compare(ctx context.Context, before, after string, o CompareOptions) (assessment.Assessment, error) {
	var r assessment.Assessment
	sys, err := a.system()
	if err != nil {
		return r, err
	}
	x, err := a.Store.Side(ctx, before)
	if err != nil {
		return r, err
	}
	y, err := a.Store.Side(ctx, after)
	if err != nil {
		return r, err
	}
	var art assessment.Assessment
	if o.Against != "" {
		if art, err = a.artifact(ctx, o.Against); err != nil {
			return r, err
		}
	}
	d, err := diff.Compare(ctx, x, y, diff.Options{AllowIncompatible: o.AllowIncompatible})
	if err != nil {
		return r, err
	}
	r = assessment.Assessment{SchemaVersion: assessment.SchemaVersion, Kind: assessment.Comparison, Title: x.Meta.Name + " → " + y.Meta.Name, CreatedAt: time.Now(), AppVersion: version.Version, System: sys,
		Limitations: d.Limitations, Reasons: d.Reasons}
	r.Comparison = &assessment.Compared{Before: assessment.InfoOf(x.Meta), After: assessment.InfoOf(y.Meta), Against: o.Against, Changes: map[string]int{}, NotCompared: d.NotComparedCount,
		Incompatible: x.Meta.Host.HostID != y.Meta.Host.HostID || x.Meta.Host.UID != y.Meta.Host.UID}
	for _, c := range d.Changes {
		if c.Evidence.Class == evidence.Observed {
			r.Comparison.Changes[c.Evidence.Category]++
		} else {
			r.Comparison.Unknown++
		}
	}
	r.Evidence = d.Evidence()
	if o.Against != "" {
		r.Title += " (" + art.Title + ")"
		res, err := correlation.Correlate(ctx, append(correlation.FromEvidence(art.Evidence), declaredFiles(art)...), d, correlation.Context{Before: x.Meta, After: y.Meta})
		if err != nil {
			return r, err
		}
		if res.Incomplete != "" {
			r.Reasons = append(r.Reasons, res.Incomplete)
		}
		r.Evidence = append(append(art.Evidence, r.Evidence...), res.Evidence...)
		r.Comparison.Outcomes = map[string]int{}
		for k, n := range res.Counts {
			r.Comparison.Outcomes[string(k)] = n
		}
		for _, l := range append(res.Limitations, art.Limitations...) {
			if l != diff.Causation {
				r.Limitations = append(r.Limitations, l)
			}
		}
		for _, reason := range art.Reasons {
			r.Reasons = append(r.Reasons, "artifact inspection: "+reason)
		}
		r.Artifact, r.Script, r.Package = art.Artifact, art.Script, art.Package
		if r.Package != nil {
			r.Package.Files = nil // kept with the package's own assessment
		}
	}
	return r, a.finish(ctx, &r, o.NoSave)
}

// declaredFiles turns a package's file list into predictions.
func declaredFiles(a assessment.Assessment) []correlation.Prediction {
	if a.Package == nil {
		return nil
	}
	var out []correlation.Prediction
	for _, f := range a.Package.Files {
		p := correlation.Prediction{Class: evidence.Declared, Category: "package.file", Kind: "path", Effect: "create", SHA256: f.SHA256, Size: strconv.FormatInt(f.Size, 10), Certainty: evidence.Explicit, Confidence: evidence.High, Bulk: true}
		switch f.Type {
		case "file":
		case "hardlink":
			p.SHA256, p.Size = "", ""
		case "symlink":
			p.Effect, p.SHA256 = "link", ""
		default:
			continue // directories are shared between packages
		}
		raw, err := sanitize.DecodePath(f.Path)
		p.Value, p.Redacted = string(raw), f.Redacted || err != nil
		if p.Redacted {
			p.Value = f.Path
		}
		out = append(out, p)
	}
	return out
}

// trim keeps the first limit items and any others that findings refer to.
func trim(ev []evidence.Evidence, findings []rules.Finding, limit int) (kept []evidence.Evidence, dropped int) {
	if len(ev) <= limit {
		return ev, 0
	}
	used := map[string]bool{}
	for _, f := range findings {
		for _, id := range f.EvidenceIDs {
			used[id] = true
		}
	}
	kept = ev[:limit:limit]
	for _, e := range ev[limit:] {
		if used[e.ID] {
			kept = append(kept, e)
		}
	}
	return kept, len(ev) - len(kept)
}

// ErrNoStore is returned when a use case needs the database.
var ErrNoStore = errors.New("no database is open")

// ItemView is a snapshot item in display-safe form.
type ItemView struct {
	Key      string            `json:"key"`
	Redacted bool              `json:"redacted,omitempty"`
	State    string            `json:"state"`
	Attrs    map[string]string `json:"attrs,omitempty"`
}

// ViewItems converts items for display.
func ViewItems(items []snapshot.Item) []ItemView {
	out := make([]ItemView, len(items))
	for i, x := range items {
		k, redacted := sanitize.Path(x.Key)
		out[i] = ItemView{k, redacted, x.State, x.Attrs}
	}
	return out
}
