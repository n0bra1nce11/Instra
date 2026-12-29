// Package assessment defines the result that users see, store and export.
package assessment

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/n0bra1nce11/instra/internal/analyzer"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/packages"
	"github.com/n0bra1nce11/instra/internal/rules"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

// SchemaVersion identifies the JSON layout of assessments and reports.
const SchemaVersion = 1

// Kind is the type of an assessment.
type Kind string

// Assessment kinds.
const (
	Script     Kind = "script"
	Package    Kind = "package"
	Comparison Kind = "comparison"
)

// Kinds lists all kinds.
var Kinds = []Kind{Script, Package, Comparison}

// Assessment is one complete analysis.
type Assessment struct {
	SchemaVersion int               `json:"schema_version"`
	ID            string            `json:"id"`
	Kind          Kind              `json:"kind"`
	Title         string            `json:"title"`
	CreatedAt     time.Time         `json:"created_at"`
	AppVersion    string            `json:"instra_version"`
	System        System            `json:"system"`
	Artifact      *Artifact         `json:"artifact,omitempty"`
	Script        *analyzer.Result  `json:"script,omitempty"`
	Package       *packages.Package `json:"package,omitempty"`
	Comparison    *Compared         `json:"comparison,omitempty"`
	Summary       string            `json:"summary"`
	Incomplete    bool              `json:"incomplete"`
	Reasons       []string          `json:"incomplete_reasons,omitempty"`
	Limitations   []string          `json:"limitations"`
	Findings      []rules.Finding   `json:"findings"`
	EvidenceTotal int               `json:"evidence_total"`
	// Evidence is omitted from stored documents and loaded separately.
	Evidence []evidence.Evidence `json:"evidence,omitempty"`
}

// System is where the assessment was made.
type System struct {
	OS       string `json:"os"`
	Kernel   string `json:"kernel"`
	Hostname string `json:"hostname,omitempty"`
	User     string `json:"user,omitempty"`
	Home     string `json:"home,omitempty"`
}

// Artifact identifies the inspected file.
type Artifact struct {
	Name   string `json:"name"`
	Kind   Kind   `json:"kind"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Compared summarises a comparison.
type Compared struct {
	Before       SnapshotInfo   `json:"before"`
	After        SnapshotInfo   `json:"after"`
	Against      string         `json:"against,omitempty"`
	Changes      map[string]int `json:"changes"`
	Unknown      int            `json:"unknown"` // places where the snapshots could not be compared
	Outcomes     map[string]int `json:"outcomes,omitempty"`
	NotCompared  int            `json:"content_not_compared"`
	Incompatible bool           `json:"incompatible_contexts,omitempty"`
}

// SnapshotInfo is the part of a snapshot's description kept with a comparison.
type SnapshotInfo struct {
	ID          string                        `json:"id"`
	Name        string                        `json:"name"`
	CreatedAt   time.Time                     `json:"created_at"`
	Status      snapshot.Status               `json:"status"`
	Components  []snapshot.Component          `json:"components"`
	Roots       []snapshot.RootInfo           `json:"roots"`
	Exclude     []snapshot.Path               `json:"exclude,omitempty"`
	TargetsFor  string                        `json:"targets_for,omitempty"`
	Targets     map[snapshot.TargetStatus]int `json:"targets,omitempty"`
	Coverage    []snapshot.Coverage           `json:"coverage"`
	HashTargets bool                          `json:"hash_targets,omitempty"`
}

const keptIssues = 200

// InfoOf shortens and redacts a snapshot's metadata. Totals are kept exactly.
func InfoOf(m snapshot.Meta) SnapshotInfo {
	m = m.Public()
	i := SnapshotInfo{ID: m.ID, Name: m.Name, CreatedAt: m.CreatedAt, Status: m.Status, Components: m.Scope.Components, Roots: m.Roots, Exclude: m.Scope.Exclude,
		TargetsFor: m.Scope.TargetsFor, HashTargets: m.Scope.HashTargets, Coverage: slices.Clone(m.Coverage)}
	for k := range i.Coverage {
		c := &i.Coverage[k]
		c.Issues = c.Issues[:min(len(c.Issues), keptIssues)]
	}
	for _, t := range m.Scope.Targets {
		if i.Targets == nil {
			i.Targets = map[snapshot.TargetStatus]int{}
		}
		i.Targets[t.Status]++
	}
	return i
}

// Highest returns the highest finding level, or "" without findings.
func (a Assessment) Highest() rules.Level {
	var top rules.Level
	for _, f := range a.Findings {
		if top == "" || f.Level.AtLeast(top) {
			top = f.Level
		}
	}
	return top
}

// CountByLevel counts findings per level.
func (a Assessment) CountByLevel() map[rules.Level]int {
	m := map[rules.Level]int{}
	for _, f := range a.Findings {
		m[f.Level]++
	}
	return m
}

// CountByClass counts evidence per class.
func (a Assessment) CountByClass() map[evidence.Class]int {
	m := map[evidence.Class]int{}
	for _, e := range a.Evidence {
		m[e.Class]++
	}
	return m
}

// Summarize writes the neutral one-paragraph summary.
func (a *Assessment) Summarize() {
	what := map[Kind]string{Script: "shell script", Package: "Debian package", Comparison: "comparison of two snapshots"}[a.Kind]
	n := a.CountByLevel()
	s := fmt.Sprintf("This %s produced %d evidence items and %d findings: %d to be aware of, %d to review and %d established issues.",
		what, a.EvidenceTotal, len(a.Findings), n[rules.Info], n[rules.Review], n[rules.Issue])
	if a.Kind == Comparison && a.Comparison != nil {
		total := 0
		for _, c := range a.Comparison.Changes {
			total += c
		}
		s += fmt.Sprintf(" The snapshots show %d differences.", total)
		if a.Comparison.Unknown > 0 {
			s += fmt.Sprintf(" In %d further places they could not be compared.", a.Comparison.Unknown)
		}
	}
	if a.Incomplete {
		s += " Some evidence is incomplete, so parts of the result are unknown."
	}
	a.Summary = s + " Findings are reasons to look closer. They do not show that software is harmful, and their absence does not show that it is trustworthy."
}

// SortReasons removes duplicates while keeping a stable order.
func SortReasons(list []string) []string {
	out := slices.Clone(list)
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(a, b) })
	return slices.Compact(out)
}
