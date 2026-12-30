package cli

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/n0bra1nce11/instra/internal/app"
	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/config"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/rules"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/snapshot"
	"github.com/n0bra1nce11/instra/internal/storage"
)

// printer builds one text result. All values pass through sanitize.Terminal,
// so only the printer itself can emit escape sequences.
type printer struct {
	bytes.Buffer
	color bool
}

func (c *command) printer() *printer {
	return &printer{color: !c.noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && isTerminal(c.out)}
}

func (p *printer) paint(code, s string) string {
	if !p.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// textf formats text and cleans every value, but not the layout itself.
func textf(format string, args ...any) string {
	for i, a := range args {
		if _, isErr := a.(error); isErr || reflect.ValueOf(a).Kind() == reflect.String {
			args[i] = sanitize.Terminal(fmt.Sprint(a))
		} else if s, ok := a.(fmt.Stringer); ok {
			args[i] = sanitize.Terminal(s.String())
		}
	}
	return fmt.Sprintf(format, args...)
}

func (p *printer) heading(format string, args ...any) {
	fmt.Fprintf(p, "\n%s\n", p.paint("1", textf(format, args...)))
}

func (p *printer) line(format string, args ...any) {
	fmt.Fprintln(p, textf(format, args...))
}

func (p *printer) fields(rows [][2]string) {
	for _, r := range rows {
		if r[1] != "" {
			fmt.Fprintf(p, "  %-18s %s\n", r[0], sanitize.Terminal(r[1]))
		}
	}
}

func (p *printer) table(head []string, rows [][]string) {
	var b bytes.Buffer
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, r := range append([][]string{head}, rows...) {
		cells := make([]string, len(r))
		for i, x := range r {
			cells[i] = sanitize.Terminal(x)
		}
		fmt.Fprintf(w, "  %s\n", strings.Join(cells, "\t"))
	}
	w.Flush() //nolint:errcheck // writes to memory
	first, rest, _ := strings.Cut(b.String(), "\n")
	fmt.Fprintf(p, "%s\n%s", p.paint("2", first), rest)
}

func (c *command) flush(p *printer) error {
	_, err := c.out.Write(p.Bytes())
	return err
}

type object = map[string]any

func (c *command) list(key string, v any, next bool) error {
	return c.writeJSON(object{"schema_version": assessment.SchemaVersion, key: v, "more": next})
}

func local(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05") }

var levelColor = map[rules.Level]string{rules.Info: "36", rules.Review: "33", rules.Issue: "31"}

func words(s string) string { return strings.ReplaceAll(s, "_", " ") }

// showAssessment prints an assessment with up to n evidence items. A negative n
// prints all of them with explanations.
func (c *command) showAssessment(a assessment.Assessment, n int) error {
	if c.json {
		return c.writeJSON(a)
	}
	p := c.printer()
	levels := a.CountByLevel()
	if c.quiet {
		p.line("%s\t%d info, %d review, %d issue\tcomplete: %t", orDash(a.ID), levels[rules.Info], levels[rules.Review], levels[rules.Issue], !a.Incomplete)
		return c.flush(p)
	}
	head := map[assessment.Kind]string{assessment.Script: "Script inspection (the file was read, not run)", assessment.Package: "Package inspection (nothing was installed, unpacked or run)", assessment.Comparison: "Snapshot comparison"}[a.Kind]
	fmt.Fprintln(p, p.paint("1", head))
	rows := [][2]string{{"Assessment", or(a.ID, "not saved")}, {"Subject", a.Title}, {"Date", local(a.CreatedAt)}}
	if a.Artifact != nil {
		rows = append(rows, [2]string{"SHA-256", a.Artifact.SHA256}, [2]string{"Size", app.Size(a.Artifact.Size)})
	}
	if s := a.Script; s != nil {
		rows = append(rows, [2]string{"Language", s.Dialect}, [2]string{"Syntax", string(s.Syntax)}, [2]string{"Behaviour understood", s.Coverage.Summary()})
	}
	if x := a.Package; x != nil {
		var deps, scripts []string
		for _, d := range x.Dependencies {
			deps = append(deps, d.Value)
		}
		for _, s := range x.Scripts {
			scripts = append(scripts, s.Name)
		}
		rows = append(rows, [2]string{"Package", x.Name + " " + x.Version + " (" + x.Architecture + ")"}, [2]string{"Maintainer", x.Maintainer + " (declared, not verified)"},
			[2]string{"Depends on", sanitize.Clip(strings.Join(deps, ", "), 300)}, [2]string{"Maintainer scripts", strings.Join(scripts, ", ")})
		if len(x.Files) > 0 {
			rows = append(rows, [2]string{"Files", fmt.Sprint(len(x.Files))})
		}
	}
	p.fields(rows)
	if x := a.Comparison; x != nil {
		p.heading("Differences")
		counts(p, x.Changes, "none recorded")
		if x.Unknown > 0 {
			p.line("  In %d further places the snapshots could not be compared.", x.Unknown)
		}
		if x.NotCompared > 0 {
			p.line("  The content of %d files could not be compared.", x.NotCompared)
		}
		if x.Outcomes != nil {
			p.heading("Relation to %s", x.Against)
			counts(p, x.Outcomes, "nothing to relate")
		}
	}
	p.heading("Findings (%d)", len(a.Findings))
	if len(a.Findings) == 0 {
		p.line("  No rule matched. That says nothing about behaviour Instra cannot see.")
	}
	source := map[string]string{}
	for _, e := range a.Evidence {
		source[e.ID] = place(e) + "  " + e.Subject.Value
	}
	for _, f := range a.Findings {
		fmt.Fprintf(p, "  %s  %s  %s\n", p.paint(levelColor[f.Level], fmt.Sprintf("%-6s", strings.ToUpper(string(f.Level)))), sanitize.Terminal(f.RuleID), sanitize.Terminal(f.Title))
		p.line("          %s", f.Explanation)
		p.line("          Next step: %s", f.Recommendation)
		for i, id := range f.EvidenceIDs {
			if i == 3 && n >= 0 {
				p.line("          ... and %d more", f.Total-3)
				break
			}
			p.line("          - %s  %s", id, source[id])
		}
	}
	p.heading("Evidence (%d)", a.EvidenceTotal)
	classes := a.CountByClass()
	var parts []string
	for _, k := range evidence.Classes {
		if classes[k] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", k, classes[k]))
		}
	}
	p.line("  %s", or(strings.Join(parts, ", "), "none"))
	if n < 0 {
		for _, e := range a.Evidence {
			p.line("  %s  %s  %s  %s", e.ID, e.Class, e.Category, e.Subject.Value)
			p.line("      %s  certainty: %s, confidence: %s", place(e), e.Certainty, e.Confidence)
			p.line("      %s", e.Explanation)
			for _, l := range e.Limitations {
				p.line("      Limitation: %s", l)
			}
		}
	} else if len(a.Evidence) > 0 {
		show := a.Evidence
		if a.Kind == assessment.Comparison { // the artifact's evidence comes first in storage
			related := a.Comparison.Outcomes != nil // then correlation covers every observed difference
			show = slices.DeleteFunc(slices.Clone(show), func(e evidence.Evidence) bool {
				return e.Source.Module != "correlation" && (e.Source.Module != "diff" || related && e.Class == evidence.Observed)
			})
			rank := func(e evidence.Evidence) int { return slices.Index(outcomeOrder, e.Attr("outcome")) }
			slices.SortStableFunc(show, func(x, y evidence.Evidence) int { return rank(x) - rank(y) })
		}
		var rows [][]string
		for _, e := range show[:min(n, len(show))] {
			rows = append(rows, []string{string(e.Class), or(words(e.Attr("outcome")), e.Category), sanitize.Clip(e.Subject.Value, 90), string(e.Certainty), place(e)})
		}
		p.table([]string{"CLASS", "WHAT", "SUBJECT", "CERTAINTY", "SOURCE"}, rows)
		if len(show) > n {
			p.line("  ... %d more; use 'instra assessment show %s --evidence' or --json", len(show)-n, or(a.ID, "ID"))
		}
	}
	if len(a.Reasons) > 0 {
		p.heading("Incomplete evidence")
		for _, r := range a.Reasons {
			p.line("  - %s", r)
		}
	}
	p.heading("Limitations")
	for _, l := range a.Limitations {
		p.line("  - %s", l)
	}
	p.line("\n%s", a.Summary)
	return c.flush(p)
}

var outcomeOrder = []string{"conflicting", "consistent", "unmatched", "not_observed", "insufficient", "incompatible_scope"}

func counts(p *printer, m map[string]int, none string) {
	if len(m) == 0 {
		p.line("  %s", none)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		p.line("  %-22s %d", words(k), m[k])
	}
}

func or(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func orDash(s string) string { return or(s, "-") }

func place(e evidence.Evidence) string {
	if e.Source.File == "" {
		return e.Source.Module
	}
	if e.Source.Line > 0 {
		return fmt.Sprintf("%s:%d", e.Source.File, e.Source.Line)
	}
	return e.Source.File
}

func (c *command) showHistory(l []storage.AssessmentSummary, next int64) error {
	if c.json {
		return c.list("assessments", l, next > 0)
	}
	p := c.printer()
	if len(l) == 0 {
		p.line("No assessments. Start with: instra inspect FILE")
		return c.flush(p)
	}
	var rows [][]string
	for _, a := range l {
		rows = append(rows, []string{a.ID, local(a.CreatedAt), string(a.Kind), fmt.Sprintf("%d/%d/%d", a.Findings[rules.Info], a.Findings[rules.Review], a.Findings[rules.Issue]), map[bool]string{true: "incomplete", false: "complete"}[a.Incomplete], a.Title})
	}
	p.table([]string{"ID", "DATE", "KIND", "INFO/REVIEW/ISSUE", "EVIDENCE", "SUBJECT"}, rows)
	if next > 0 {
		p.line("  ... more; raise --limit to see older ones")
	}
	return c.flush(p)
}

func (c *command) showSnapshots(l []storage.SnapshotSummary, next int64) error {
	if c.json {
		return c.list("snapshots", l, next > 0)
	}
	p := c.printer()
	if len(l) == 0 {
		p.line("No snapshots. Start with: instra snapshot create --name before")
		return c.flush(p)
	}
	var rows [][]string
	for _, s := range l {
		rows = append(rows, []string{s.ID, s.Name, local(s.CreatedAt), string(s.Status), fmt.Sprint(s.Items)})
	}
	p.table([]string{"ID", "NAME", "DATE", "STATUS", "ITEMS"}, rows)
	return c.flush(p)
}

func (c *command) showSnapshot(m snapshot.Meta, items []app.ItemView, total int) error {
	if c.json {
		m = m.Public()
		out := object{"schema_version": assessment.SchemaVersion, "snapshot": m}
		if items != nil {
			out["items"], out["items_total"] = items, total
		}
		return c.writeJSON(out)
	}
	p := c.printer()
	if c.quiet {
		p.line("%s\t%s\t%s", m.ID, m.Name, m.Status)
		return c.flush(p)
	}
	fmt.Fprintln(p, p.paint("1", "Snapshot "+sanitize.Terminal(m.Name)))
	p.fields([][2]string{{"ID", m.ID}, {"Date", local(m.CreatedAt)}, {"Duration", m.FinishedAt.Sub(m.CreatedAt).Round(time.Millisecond).String()}, {"Status", string(m.Status)}, {"System", m.Host.OS}, {"Includes paths of", m.Scope.TargetsFor}})
	var rows [][]string
	for _, x := range m.Coverage {
		note := words(x.Reason)
		if len(x.LimitsHit) > 0 {
			note = strings.TrimSpace(note + " limits reached: " + strings.Join(x.LimitsHit, ", "))
		}
		rows = append(rows, []string{string(x.Component), string(x.Status), fmt.Sprint(x.Count), fmt.Sprint(x.IssueTotal), note})
	}
	p.heading("Components")
	p.table([]string{"COMPONENT", "STATUS", "ITEMS", "NOT COLLECTED", "NOTE"}, rows)
	const maxReasons = 10
	for _, x := range m.Coverage {
		for i, issue := range x.Issues {
			if i == maxReasons && !c.verbose {
				p.line("  ... %d more not collected; use --verbose or --json", x.IssueTotal-i)
				break
			}
			p.line("  not collected: %s (%s)", issue.Path, words(issue.Reason))
		}
	}
	if items != nil {
		p.heading("Items (%d of %d)", len(items), total)
		for _, i := range items {
			var kv []string
			for _, k := range slices.Sorted(maps.Keys(i.Attrs)) {
				kv = append(kv, k+"="+i.Attrs[k])
			}
			p.line("  %s  %s", i.Key, or(strings.Join(kv, " "), i.State))
		}
	}
	return c.flush(p)
}

func (c *command) showScope(s snapshot.Scope) error {
	if c.json {
		return c.writeJSON(object{"schema_version": assessment.SchemaVersion, "scope": s.Public()})
	}
	p := c.printer()
	fmt.Fprintln(p, p.paint("1", "Snapshot scope (preview; no file was read)"))
	for _, x := range s.Components {
		p.line("  component  %s", x)
	}
	for _, r := range s.Roots {
		p.line("  root       %s", r)
	}
	for _, r := range s.Exclude {
		p.line("  excluded   %s", r)
	}
	if s.TargetsFor != "" {
		n := map[snapshot.TargetStatus]int{}
		for _, t := range s.Targets {
			n[t.Status]++
		}
		p.heading("Paths named by %s", s.TargetsFor)
		p.line("  %d accepted, %d need approval, %d protected, %d rejected, %d beyond the limit", n[snapshot.TargetAccepted], n[snapshot.TargetUnapproved], n[snapshot.TargetProtected], n[snapshot.TargetRejected], s.TargetsOmitted)
		shown := 0
		for _, status := range []snapshot.TargetStatus{snapshot.TargetUnapproved, snapshot.TargetProtected, snapshot.TargetRejected, snapshot.TargetAccepted} {
			for _, t := range s.Targets {
				if t.Status != status {
					continue
				}
				if shown++; shown > 100 && !c.verbose {
					continue
				}
				note := t.Reason
				if status == snapshot.TargetAccepted {
					note = map[bool]string{true: "metadata and checksum", false: "metadata only"}[t.Hash]
				}
				p.line("  %-14s %s  (%s)", words(string(t.Status)), t.Path, note)
			}
		}
		if shown > 100 && !c.verbose {
			p.line("  ... %d more; use --verbose or --json", shown-100)
		}
	}
	return c.flush(p)
}

func (c *command) deleted(ids []string, dry bool) error {
	if ids == nil {
		ids = []string{}
	}
	if c.json {
		return c.writeJSON(object{"schema_version": assessment.SchemaVersion, "dry_run": dry, "deleted": ids})
	}
	p := c.printer()
	switch {
	case len(ids) == 0:
		p.line("Nothing to delete.")
	case dry:
		p.line("Would delete %s", strings.Join(ids, ", "))
	default:
		p.line("Deleted %s", strings.Join(ids, ", "))
	}
	return c.flush(p)
}

func (c *command) showRules(s rules.Set) error {
	if c.json {
		return c.writeJSON(object{"schema_version": assessment.SchemaVersion, "rules": s.Rules})
	}
	p := c.printer()
	var rows [][]string
	for _, r := range s.Rules {
		rows = append(rows, []string{r.ID, fmt.Sprint(r.Version), string(r.Level), r.Category, r.Source, r.Title})
	}
	p.table([]string{"ID", "VERSION", "LEVEL", "CATEGORY", "SOURCE", "TITLE"}, rows)
	return c.flush(p)
}

func (c *command) showValidation(s rules.Set, problems []rules.Problem) error {
	if problems == nil {
		problems = []rules.Problem{}
	}
	if c.json {
		if err := c.writeJSON(object{"schema_version": assessment.SchemaVersion, "valid": len(problems) == 0, "rules": len(s.Rules), "problems": problems}); err != nil {
			return err
		}
	} else {
		p := c.printer()
		for _, x := range problems {
			p.line("%s", x)
		}
		if len(problems) == 0 {
			p.line("Valid: %d rules", len(s.Rules))
		}
		if err := c.flush(p); err != nil {
			return err
		}
	}
	if len(problems) > 0 {
		return &exitError{ExitError, nil}
	}
	return nil
}

func (c *command) showDiagnosis(d app.Diagnosis) error {
	if c.json {
		return c.writeJSON(object{"schema_version": assessment.SchemaVersion, "ok": d.OK, "checks": d.Checks})
	}
	p := c.printer()
	for _, x := range d.Checks {
		color := map[string]string{"ok": "32", "warning": "33", "failed": "31"}[x.Status]
		fmt.Fprintf(p, "%s  %-17s %s\n", p.paint(color, fmt.Sprintf("%-7s", x.Status)), x.Name, sanitize.Terminal(x.Detail))
	}
	return c.flush(p)
}

func (c *command) showConfig(cfg config.Config, dir string) error {
	if c.json {
		return c.writeJSON(object{"schema_version": assessment.SchemaVersion, "state_dir": dir, "config": cfg})
	}
	p := c.printer()
	p.line("# state directory: %s", dir)
	p.line("# configuration file: %s", or(cfg.Path, "none; these are the defaults"))
	var b bytes.Buffer
	enc := toml.NewEncoder(&b)
	enc.Indent = ""
	if err := enc.Encode(cfg); err != nil {
		return err
	}
	p.Write(b.Bytes()) // values were validated and TOML escapes control characters
	return c.flush(p)
}
