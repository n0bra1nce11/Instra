// Package report renders an assessment as JSON, Markdown or HTML. Every value
// that came from an artifact or from the system is treated as hostile.
package report

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/snapshot"
	"github.com/n0bra1nce11/instra/internal/version"
)

// Format is a report format.
type Format string

// Report formats.
const (
	JSON     Format = "json"
	Markdown Format = "markdown"
	HTML     Format = "html"
)

// Formats lists all formats.
var Formats = []Format{JSON, Markdown, HTML}

// ParseFormat validates a format name.
func ParseFormat(s string) (Format, error) {
	if s == "md" {
		s = "markdown"
	}
	if !slices.Contains(Formats, Format(s)) {
		return "", fmt.Errorf("unknown format %q; choose json, html or markdown", s)
	}
	return Format(s), nil
}

// Extension returns the usual file extension.
func (f Format) Extension() string {
	return map[Format]string{JSON: "json", Markdown: "md", HTML: "html"}[f]
}

// Options adjusts a report.
type Options struct {
	IncludeHost bool // keep host name, user name and home directory
	Now         time.Time
}

// maxListed bounds the evidence table of human-readable reports.
const maxListed = 2000

var notices = []string{
	"This report lists evidence, not a verdict. Findings are reasons to look closer, and the absence of findings does not mean that software can be trusted.",
	"Predictions come from reading source text without running it. Static analysis can miss behaviour or predict behaviour that never happens.",
	"Known secret formats are redacted on a best effort basis. Read the report before you share it.",
}

// Document is the JSON report.
type Document struct {
	SchemaVersion int                   `json:"schema_version"`
	GeneratedAt   time.Time             `json:"generated_at"`
	GeneratedBy   string                `json:"generated_by"`
	HostDetails   bool                  `json:"host_details_included"`
	Notices       []string              `json:"notices"`
	Assessment    assessment.Assessment `json:"assessment"`
}

// Render writes a report.
func Render(w io.Writer, f Format, a assessment.Assessment, o Options) error {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	d := Document{SchemaVersion: assessment.SchemaVersion, GeneratedAt: o.Now.UTC().Round(time.Second), GeneratedBy: "Instra " + version.Version, HostDetails: o.IncludeHost, Notices: notices, Assessment: a}
	if !o.IncludeHost {
		var err error
		if d.Assessment, err = private(a); err != nil {
			return err
		}
	}
	switch f {
	case JSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	case HTML:
		return page.Execute(w, build(d))
	case Markdown:
		_, err := io.WriteString(w, markdown(build(d)))
		return err
	}
	return errors.New("unknown report format")
}

// Shorter names also occur as ordinary parts of paths and packages.
const minName = 3

// private returns a copy without host and user names, and with the home
// directory shortened to "~" wherever it appears.
func private(a assessment.Assessment) (assessment.Assessment, error) {
	home, names := a.System.Home, [][2]string{{a.System.User, "[user]"}, {a.System.Hostname, "[host]"}}
	a.System.Hostname, a.System.User, a.System.Home = "", "", ""
	short := false
	for _, n := range names {
		short = short || n[0] != "" && len(n[0]) < minName
	}
	if short {
		a.Limitations = append(slices.Clone(a.Limitations), "The user or host name is too short to be removed reliably. It can still appear in this report.")
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return a, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return a, err
	}
	re := regexp.MustCompile(regexp.QuoteMeta(home) + `($|[^A-Za-z0-9._-])`)
	var walk func(any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case string:
			if len(home) > 1 {
				v = re.ReplaceAllString(v, "~$1")
			}
			for _, n := range names {
				if len(n[0]) >= minName && !generic(n[0], a.System.OS) {
					v = replaceName(v, n[0], n[1])
				}
			}
			return v
		case []any:
			for i := range v {
				v[i] = walk(v[i])
			}
		case map[string]any:
			for k := range v {
				if !fixed[k] {
					v[k] = walk(v[k])
				}
			}
		}
		return v
	}
	if raw, err = json.Marshal(walk(tree)); err != nil {
		return a, err
	}
	var out assessment.Assessment
	return out, json.Unmarshal(raw, &out)
}

// fixed lists fields with a fixed vocabulary, which can never hold a name.
var fixed = map[string]bool{"id": true, "class": true, "category": true, "kind": true, "status": true, "level": true, "certainty": true, "confidence": true,
	"availability": true, "component": true, "module": true, "rule_id": true, "state": true, "related": true, "evidence_ids": true}

// generic reports names that identify nobody and also occur in packages and
// paths, such as the default host name "kali".
func generic(name, os string) bool {
	switch name = strings.ToLower(name); name {
	case "root", "user", "localhost", "linux", "debian", "ubuntu", "kali", "fedora", "arch", "raspberrypi":
		return true
	}
	return slices.Contains(strings.Fields(strings.ToLower(os)), name)
}

// replaceName replaces a name where it stands alone, not inside a longer word.
func replaceName(s, name, with string) string {
	word := func(c byte) bool {
		return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	var b strings.Builder
	for {
		i := strings.Index(s, name)
		if i < 0 {
			return b.String() + s
		}
		end := i + len(name)
		if i > 0 && word(s[i-1]) || end < len(s) && word(s[end]) {
			b.WriteString(s[:i+1])
			s = s[i+1:]
			continue
		}
		b.WriteString(s[:i] + with)
		s = s[end:]
	}
}

// row is a label with a value.
type row struct{ Key, Value string }

type table struct {
	Title, Note string
	Head        []string
	Rows        [][]string
}

type finding struct {
	Level, Title string
	Rows         []row
	Evidence     []string // IDs
}

type view struct {
	Title    string
	Notices  []string
	Summary  string
	Limits   []string
	Identity []row
	Tables   []table
	Findings []finding
	Evidence []item
	More     int
	CSS      template.CSS
	CSP      string
	By       string
}

type item struct {
	ID, Class, Category, Subject, Source, Text, Excerpt string
}

func clean(s string) string { return sanitize.Terminal(s) }

func when(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

func add(rows *[]row, key, value string) {
	if value != "" {
		*rows = append(*rows, row{key, clean(value)})
	}
}

func yes(b bool) string { return map[bool]string{true: "yes", false: "no"}[b] }

func build(d Document) view {
	a := d.Assessment
	v := view{Title: clean(a.Title), Notices: d.Notices, Summary: clean(a.Summary), By: d.GeneratedBy + ", " + when(d.GeneratedAt)}
	for _, r := range a.Reasons {
		v.Limits = append(v.Limits, "Incomplete: "+clean(r)+".")
	}
	for _, l := range a.Limitations {
		v.Limits = append(v.Limits, clean(l))
	}
	add(&v.Identity, "Assessment", a.ID)
	add(&v.Identity, "Type", string(a.Kind))
	add(&v.Identity, "Date", when(a.CreatedAt))
	add(&v.Identity, "Instra version", a.AppVersion)
	add(&v.Identity, "Operating system", a.System.OS)
	add(&v.Identity, "Kernel", a.System.Kernel)
	add(&v.Identity, "Host", a.System.Hostname)
	add(&v.Identity, "User", a.System.User)
	if a.Artifact != nil {
		add(&v.Identity, "Artifact", a.Artifact.Name)
		add(&v.Identity, "Artifact type", string(a.Artifact.Kind))
		add(&v.Identity, "Artifact size", strconv.FormatInt(a.Artifact.Size, 10)+" bytes")
		add(&v.Identity, "SHA-256", a.Artifact.SHA256)
	}
	complete := yes(!a.Incomplete)
	if n := a.CountByClass()[evidence.Unknown]; n > 0 && !a.Incomplete {
		complete = fmt.Sprintf("yes, except for %d items marked UNKNOWN", n)
	}
	add(&v.Identity, "Evidence complete", complete)
	v.comparison(a)
	v.pkg(a)
	if s := a.Script; s != nil {
		v.Tables = append(v.Tables, table{Title: "Script analysis", Head: []string{"Property", "Value"}, Rows: [][]string{
			{"Language", clean(s.Dialect)}, {"Syntax", string(s.Syntax)}, {"Lines", strconv.Itoa(s.Lines)}, {"Statements", strconv.Itoa(s.Statements)}, {"Limit reached", yes(s.Truncated)}, {"Syntax message", clean(s.SyntaxError)},
			{"Behaviour understood", s.Coverage.Summary()}, {"Not understood", clean(strings.Join(s.Coverage.Reasons, "; "))}}})
	}
	classes := a.CountByClass()
	t := table{Title: "Evidence by class", Head: []string{"Class", "Meaning", "Items"}}
	for _, c := range evidence.Classes {
		t.Rows = append(t.Rows, []string{string(c), meaning[c], strconv.Itoa(classes[c])})
	}
	v.Tables = append(v.Tables, t)
	for _, f := range a.Findings {
		x := finding{Level: string(f.Level), Title: clean(f.Title), Evidence: f.EvidenceIDs}
		add(&x.Rows, "Rule", fmt.Sprintf("%s, version %d", f.RuleID, f.RuleVersion))
		add(&x.Rows, "Category", f.Category)
		add(&x.Rows, "Confidence", string(f.Confidence))
		add(&x.Rows, "Explanation", f.Explanation)
		add(&x.Rows, "Recommendation", f.Recommendation)
		add(&x.Rows, "Possible false positives", f.FalsePositives)
		add(&x.Rows, "Limitations", strings.Join(f.Limitations, " "))
		add(&x.Rows, "Matching evidence", strconv.Itoa(f.Total))
		const shown = 20
		if len(x.Evidence) > shown {
			x.Evidence = x.Evidence[:shown]
		}
		v.Findings = append(v.Findings, x)
	}
	for i, e := range a.Evidence {
		if i == maxListed {
			v.More = len(a.Evidence) - maxListed
			break
		}
		v.Evidence = append(v.Evidence, describe(e))
	}
	return v
}

var meaning = map[evidence.Class]string{
	evidence.Declared:   "stated by the package itself",
	evidence.Predicted:  "derived from source text that was not run",
	evidence.Observed:   "a difference between two snapshots",
	evidence.Correlated: "a relationship between the classes above; not proof of a cause",
	evidence.Unknown:    "could not be determined",
}

func (v *view) comparison(a assessment.Assessment) {
	c := a.Comparison
	if c == nil {
		return
	}
	if c.Against != "" {
		add(&v.Identity, "Compared with artifact assessment", c.Against)
	}
	scope := table{Title: "Snapshot scope and availability", Head: []string{"Snapshot", "Component", "Status", "Items", "Not collected", "Detail"}}
	missing := table{Title: "Unavailable information", Head: []string{"Snapshot", "Location", "Reason"}}
	for _, s := range []assessment.SnapshotInfo{c.Before, c.After} {
		label := clean(s.ID + " (" + s.Name + ", " + when(s.CreatedAt) + ")")
		for _, cov := range s.Coverage {
			var detail []string
			if cov.Reason != "" {
				detail = append(detail, strings.ReplaceAll(cov.Reason, "_", " "))
			}
			if len(cov.LimitsHit) > 0 {
				detail = append(detail, "limits reached: "+strings.Join(cov.LimitsHit, ", "))
			}
			if cov.Component == snapshot.Filesystem {
				var roots []string
				for _, r := range s.Roots {
					roots = append(roots, r.Path.String())
				}
				detail = append(detail, "roots: "+strings.Join(roots, ", "))
				if len(s.Exclude) > 0 {
					var left []string
					for _, x := range s.Exclude {
						left = append(left, x.String())
					}
					detail = append(detail, "excluded by choice: "+strings.Join(left, ", "))
				}
				for _, k := range slices.Sorted(maps.Keys(s.Targets)) {
					detail = append(detail, fmt.Sprintf("artifact paths %s: %d", strings.ReplaceAll(string(k), "_", " "), s.Targets[k]))
				}
			}
			scope.Rows = append(scope.Rows, []string{label, string(cov.Component), string(cov.Status), strconv.Itoa(cov.Count), strconv.Itoa(cov.IssueTotal), clean(strings.Join(detail, "; "))})
			for i, x := range cov.Issues {
				if i == 50 {
					missing.Rows = append(missing.Rows, []string{s.ID, fmt.Sprintf("%d more in %s", cov.IssueTotal-i, cov.Component), ""})
					break
				}
				missing.Rows = append(missing.Rows, []string{s.ID, x.Path.String(), strings.ReplaceAll(x.Reason, "_", " ")})
			}
		}
	}
	changes := table{Title: "Differences between the snapshots", Head: []string{"Category", "Count"}, Note: fmt.Sprintf("In %d further places the snapshots could not be compared. The content of %d files could not be compared.", c.Unknown, c.NotCompared)}
	for _, k := range slices.Sorted(maps.Keys(c.Changes)) {
		changes.Rows = append(changes.Rows, []string{k, strconv.Itoa(c.Changes[k])})
	}
	v.Tables = append(v.Tables, scope, changes)
	if len(c.Outcomes) > 0 {
		t := table{Title: "Correlation with the artifact", Note: "A match means that a prediction and a difference agree. It is not proof of the cause.", Head: []string{"Outcome", "Count"}}
		for _, k := range slices.Sorted(maps.Keys(c.Outcomes)) {
			t.Rows = append(t.Rows, []string{strings.ReplaceAll(k, "_", " "), strconv.Itoa(c.Outcomes[k])})
		}
		v.Tables = append(v.Tables, t)
	}
	if len(missing.Rows) > 0 {
		v.Tables = append(v.Tables, missing)
	}
}

func (v *view) pkg(a assessment.Assessment) {
	p := a.Package
	if p == nil {
		return
	}
	var deps, scripts []string
	for _, d := range p.Dependencies {
		deps = append(deps, d.Kind+": "+d.Value)
	}
	for _, s := range p.Scripts {
		scripts = append(scripts, fmt.Sprintf("%s (syntax: %s; behaviour understood: %s)", s.Name, s.Syntax, s.Coverage.Summary()))
	}
	t := table{Title: "Declared package metadata", Note: "The builder of the package states these values. They do not prove its origin.", Head: []string{"Field", "Value"}}
	for _, r := range [][2]string{{"Package", p.Name}, {"Version", p.Version}, {"Architecture", p.Architecture}, {"Maintainer", p.Maintainer}, {"Section", p.Section}, {"Homepage", p.Homepage}, {"Description", p.Description},
		{"Dependencies", strings.Join(deps, "; ")}, {"Maintainer scripts", strings.Join(scripts, ", ")}, {"Configuration files", strings.Join(p.Conffiles, ", ")}} {
		if r[1] != "" {
			t.Rows = append(t.Rows, []string{r[0], clean(sanitize.Clip(r[1], 4000))})
		}
	}
	if len(p.Files) > 0 {
		t.Rows = append(t.Rows, []string{"Files", strconv.Itoa(len(p.Files))})
	}
	v.Tables = append(v.Tables, t)
}

func describe(e evidence.Evidence) item {
	src := e.Source.Module
	if e.Source.File != "" {
		src = e.Source.File
		if e.Source.Line > 0 {
			src += ":" + strconv.Itoa(e.Source.Line)
		}
	}
	text := []string{e.Explanation}
	for _, m := range []struct {
		name string
		m    map[string]string
	}{{"Before", e.Before}, {"After", e.After}} {
		var kv []string
		for _, k := range slices.Sorted(maps.Keys(m.m)) {
			kv = append(kv, k+"="+m.m[k])
		}
		if len(kv) > 0 {
			text = append(text, m.name+": "+strings.Join(kv, ", ")+".")
		}
	}
	text = append(text, fmt.Sprintf("Certainty: %s. Confidence: %s.", e.Certainty, e.Confidence))
	if e.Availability != evidence.Available && e.Availability != "" {
		text = append(text, "Availability: "+string(e.Availability)+".")
	}
	text = append(text, e.Limitations...)
	if n := len(e.Related); n > 0 {
		rel := "Related evidence: " + strings.Join(e.Related[:min(n, 10)], ", ")
		if n > 10 {
			rel += fmt.Sprintf(" and %d more", n-10)
		}
		text = append(text, rel+".")
	}
	return item{e.ID, string(e.Class), e.Category, clean(e.Subject.Value), clean(src), clean(strings.Join(text, " ")), clean(e.Excerpt)}
}

func markdown(v view) string {
	var b strings.Builder
	md := sanitize.Markdown
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	line := func(cells []string) {
		p("|")
		for _, c := range cells {
			p(" %s |", md(c))
		}
		p("\n")
	}
	grid := func(head []string, rows [][]string) {
		line(head)
		p("|%s\n", strings.Repeat(" --- |", len(head)))
		for _, r := range rows {
			line(r)
		}
		p("\n")
	}
	pairs := func(rows []row) (out [][]string) {
		for _, r := range rows {
			out = append(out, []string{r.Key, r.Value})
		}
		return out
	}
	p("# Instra report: %s\n\n", md(v.Title))
	for _, n := range v.Notices {
		p("> %s\n>\n", md(n))
	}
	p("\n## Summary\n\n%s\n\n", md(v.Summary))
	grid([]string{"Property", "Value"}, pairs(v.Identity))
	p("## Limitations\n\n")
	for _, l := range v.Limits {
		p("- %s\n", md(l))
	}
	p("\n## Findings\n\n")
	if len(v.Findings) == 0 {
		p("No rule matched the evidence. This says nothing about behaviour that Instra cannot see.\n\n")
	}
	for _, f := range v.Findings {
		p("### %s: %s\n\n", md(f.Level), md(f.Title))
		grid([]string{"Property", "Value"}, append(pairs(f.Rows), []string{"Evidence", strings.Join(f.Evidence, ", ")}))
	}
	for _, t := range v.Tables {
		p("## %s\n\n", md(t.Title))
		if t.Note != "" {
			p("%s\n\n", md(t.Note))
		}
		if len(t.Rows) == 0 {
			p("None.\n\n")
			continue
		}
		grid(t.Head, t.Rows)
	}
	p("## Evidence\n\n")
	rows := make([][]string, len(v.Evidence))
	for i, e := range v.Evidence {
		rows[i] = []string{e.ID, e.Class, e.Category, e.Subject, e.Source, e.Text, e.Excerpt}
	}
	if len(rows) == 0 {
		p("None.\n\n")
	} else {
		grid([]string{"ID", "Class", "Category", "Subject", "Source", "Explanation", "Excerpt"}, rows)
	}
	if v.More > 0 {
		p("%d more evidence items are not listed here. The JSON report contains all of them.\n\n", v.More)
	}
	p("%s\n", md("Generated by "+v.By))
	return b.String()
}

//go:embed report.html
var pageSource string

//go:embed report.css
var css string

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"css": func() template.CSS { return template.CSS(css) }, //nolint:gosec // embedded at build time
	"csp": func() string {
		return "default-src 'none'; style-src " + StyleHash() + "; base-uri 'none'; form-action 'none'"
	},
}).Parse(pageSource))

// StyleHash returns the policy source that allows exactly the report's own
// style sheet.
func StyleHash() string {
	sum := sha256.Sum256([]byte(css))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}
