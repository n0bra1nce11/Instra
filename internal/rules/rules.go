// Package rules evaluates declarative rules against evidence. Rules can only
// compare recorded values: they cannot run code or read files.
package rules

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	defaultrules "github.com/n0bra1nce11/instra/rules"
)

const (
	maxFile       = 256 << 10
	maxRules      = 1000
	maxDepth      = 8
	maxConditions = 200
	maxEvidence   = 500
	maxText       = 2000
)

// Level is the review priority of a finding.
type Level string

// Levels, lowest first.
const (
	Info   Level = "info"   // worth knowing
	Review Level = "review" // worth checking
	Issue  Level = "issue"  // a weakness that evidence establishes directly
)

// Levels lists all levels, lowest first.
var Levels = []Level{Info, Review, Issue}

// AtLeast reports whether l is as high as other.
func (l Level) AtLeast(other Level) bool {
	return slices.Index(Levels, l) >= slices.Index(Levels, other)
}

// ParseLevel validates a level name.
func ParseLevel(s string) (Level, error) {
	if !slices.Contains(Levels, Level(s)) {
		return "", fmt.Errorf("unknown level %q; choose info, review or issue", s)
	}
	return Level(s), nil
}

// Rule is one validated rule.
type Rule struct {
	ID             string              `yaml:"id" json:"id"`
	Version        int                 `yaml:"version" json:"version"`
	Title          string              `yaml:"title" json:"title"`
	Category       string              `yaml:"category" json:"category"`
	Level          Level               `yaml:"level" json:"level"`
	Confidence     evidence.Confidence `yaml:"confidence" json:"confidence"`
	Explanation    string              `yaml:"explanation" json:"explanation"`
	Recommendation string              `yaml:"recommendation" json:"recommendation"`
	FalsePositives string              `yaml:"false_positives" json:"false_positives"`
	Match          *Condition          `yaml:"match" json:"match"`
	Source         string              `yaml:"-" json:"source"`

	line int
}

// Condition is a tree of comparisons.
type Condition struct {
	Field  string       `json:"field,omitempty"`
	Equals *string      `json:"equals,omitempty"`
	In     []string     `json:"in,omitempty"`
	Prefix *string      `json:"prefix,omitempty"`
	Glob   *string      `json:"glob,omitempty"`
	Regex  *string      `json:"regex,omitempty"`
	Exists *bool        `json:"exists,omitempty"`
	All    []*Condition `json:"all,omitempty"`
	Any    []*Condition `json:"any,omitempty"`
	Not    *Condition   `json:"not,omitempty"`

	re   *regexp.Regexp
	line int
}

// Problem is a reason a rule file was rejected.
type Problem struct {
	Line    int    `json:"line,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Message string `json:"message"`
}

func (p Problem) String() string {
	s := p.Message
	if p.Rule != "" {
		s = p.Rule + ": " + s
	}
	if p.Line > 0 {
		s = fmt.Sprintf("line %d: %s", p.Line, s)
	}
	return s
}

// Set is a collection of valid rules.
type Set struct{ Rules []Rule }

// Default returns the embedded rules.
func Default() (Set, error) {
	s, problems := Load(bytes.NewReader(defaultrules.YAML))
	if len(problems) > 0 {
		return Set{}, fmt.Errorf("built-in rules are invalid: %s", problems[0])
	}
	return s.WithSource("built-in"), nil
}

// WithSource labels every rule with its origin.
func (s Set) WithSource(name string) Set {
	for i := range s.Rules {
		s.Rules[i].Source = name
	}
	return s
}

// Merge adds other's rules and rejects duplicate IDs.
func (s Set) Merge(other Set) (Set, error) {
	out := slices.Clone(s.Rules)
	for _, r := range other.Rules {
		if slices.ContainsFunc(out, func(x Rule) bool { return x.ID == r.ID }) {
			return Set{}, fmt.Errorf("rule %s is defined more than once", r.ID)
		}
		out = append(out, r)
	}
	return Set{out}, nil
}

type loader struct{ problems []Problem }

func (l *loader) fail(line int, rule, format string, args ...any) {
	if len(l.problems) < 100 {
		l.problems = append(l.problems, Problem{line, rule, sanitize.Terminal(sanitize.Clip(fmt.Sprintf(format, args...), 500))})
	}
}

var yamlLine = regexp.MustCompile(`line (\d+)`)

// Load reads and validates a rule file. Any problem rejects the whole file.
func Load(r io.Reader) (Set, []Problem) {
	l := &loader{}
	raw, err := io.ReadAll(io.LimitReader(r, maxFile+1))
	switch {
	case err != nil:
		return Set{}, []Problem{{Message: "cannot read the rule file: " + err.Error()}}
	case len(raw) > maxFile:
		return Set{}, []Problem{{Message: fmt.Sprintf("the rule file is too large; the limit is %d KiB", maxFile>>10)}}
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return Set{}, []Problem{{Message: "the rule file is empty"}}
		}
		line := 1
		if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
			_, _ = fmt.Sscan(m[1], &line)
		}
		l.fail(line, "", "invalid YAML: %v", err)
		return Set{}, l.problems
	}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		l.fail(max(1, extra.Line), "", "only one YAML document is allowed")
	}
	if n := findAlias(&doc); n != nil {
		l.fail(n.Line, "", "YAML anchors and aliases are not allowed")
		return Set{}, l.problems
	}
	top := l.mapping(doc.Content[0], "", "schema", "rules")
	if v := top["schema"]; v == nil || v.Value != "1" {
		l.fail(doc.Content[0].Line, "", "schema must be 1")
	}
	var s Set
	if list := top["rules"]; list == nil || list.Kind != yaml.SequenceNode {
		l.fail(doc.Content[0].Line, "", "rules must be a list")
	} else if len(list.Content) > maxRules {
		l.fail(list.Line, "", "too many rules")
	} else {
		for _, n := range list.Content {
			s.Rules = append(s.Rules, l.rule(n))
		}
	}
	seen := map[string]int{}
	for _, r := range s.Rules {
		if first, dup := seen[r.ID]; dup {
			l.fail(r.line, r.ID, "this ID is already used on line %d", first)
		}
		seen[r.ID] = r.line
	}
	if len(l.problems) > 0 {
		return Set{}, l.problems
	}
	return s, nil
}

func findAlias(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return n
	}
	for _, c := range n.Content {
		if a := findAlias(c); a != nil {
			return a
		}
	}
	return nil
}

func (l *loader) mapping(n *yaml.Node, rule string, known ...string) map[string]*yaml.Node {
	out := map[string]*yaml.Node{}
	if n.Kind != yaml.MappingNode {
		l.fail(n.Line, rule, "expected a mapping")
		return out
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		switch {
		case !slices.Contains(known, k.Value):
			l.fail(k.Line, rule, "unknown key %q", k.Value)
		case out[k.Value] != nil:
			l.fail(k.Line, rule, "key %q appears twice", k.Value)
		default:
			out[k.Value] = n.Content[i+1]
		}
	}
	return out
}

var (
	ruleID     = regexp.MustCompile(`^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$`)
	safetyTalk = regexp.MustCompile(`(?i)\b(is|are|completely|totally|perfectly|entirely|100%|guaranteed|proven) (safe|certified|harmless|secure|free (from|of) (vulnerabilities|malware))\b|\bsafe (software|programs?|packages?|scripts?|installers?|to (use|install|run))\b`)
)

func (l *loader) rule(n *yaml.Node) Rule {
	r := Rule{line: n.Line}
	m := l.mapping(n, "", "id", "version", "title", "category", "level", "confidence", "match", "explanation", "recommendation", "false_positives")
	str := func(key string) string {
		v := m[key]
		if v == nil {
			l.fail(n.Line, r.ID, "missing %s", key)
			return ""
		}
		if v.Kind != yaml.ScalarNode || strings.TrimSpace(v.Value) == "" || len(v.Value) > maxText {
			l.fail(v.Line, r.ID, "%s must be a non-empty text of at most %d bytes", key, maxText)
			return ""
		}
		if safetyTalk.MatchString(v.Value) {
			l.fail(v.Line, r.ID, "%s must not claim that software is safe", key)
		}
		return sanitize.Terminal(v.Value)
	}
	r.ID = str("id")
	if r.ID != "" && !ruleID.MatchString(r.ID) {
		l.fail(m["id"].Line, r.ID, "id must look like ABC-123")
	}
	if v := m["version"]; v == nil || v.Decode(&r.Version) != nil || r.Version < 1 {
		l.fail(n.Line, r.ID, "version must be a whole number from 1")
	}
	r.Title, r.Category = str("title"), str("category")
	r.Explanation, r.Recommendation, r.FalsePositives = str("explanation"), str("recommendation"), str("false_positives")
	if lv := str("level"); lv != "" {
		var err error
		if r.Level, err = ParseLevel(lv); err != nil {
			l.fail(m["level"].Line, r.ID, "%v", err)
		}
	}
	r.Confidence = evidence.Confidence(str("confidence"))
	if r.Confidence != "" && !slices.Contains(evidence.Confidences, r.Confidence) {
		l.fail(m["confidence"].Line, r.ID, "confidence must be high, medium or low")
	}
	if m["match"] == nil {
		l.fail(n.Line, r.ID, "missing match")
		return r
	}
	count := 0
	r.Match = l.condition(m["match"], r.ID, 0, &count)
	if r.Level == Issue && !provenOnly(r.Match) {
		l.fail(r.line, r.ID, "an issue rule must require class OBSERVED or DECLARED, because predictions do not establish an issue")
	}
	return r
}

// provenOnly reports whether every match must be observed or declared.
func provenOnly(c *Condition) bool {
	switch {
	case c == nil:
		return false
	case c.Field == "class":
		vals := c.In
		if c.Equals != nil {
			vals = []string{*c.Equals}
		}
		return len(vals) > 0 && !slices.ContainsFunc(vals, func(v string) bool { return v != string(evidence.Observed) && v != string(evidence.Declared) })
	case len(c.All) > 0:
		return slices.ContainsFunc(c.All, provenOnly)
	case len(c.Any) > 0:
		return !slices.ContainsFunc(c.Any, func(x *Condition) bool { return !provenOnly(x) })
	}
	return false
}

var fields = []string{"class", "category", "certainty", "confidence", "availability", "subject.kind", "subject.value", "module", "source.file"}

func texts[T ~string](list ...T) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = string(v)
	}
	return out
}

// vocabulary lists the only values that some fields can have.
var vocabulary = map[string][]string{
	"class":        texts(evidence.Classes...),
	"certainty":    texts(evidence.Explicit, evidence.Inferred, evidence.Unresolved),
	"confidence":   texts(evidence.Confidences...),
	"availability": texts(evidence.Availabilities...),
}

func validField(f string) bool {
	if slices.Contains(fields, f) {
		return true
	}
	prefix, key, ok := strings.Cut(f, ".")
	return ok && key != "" && len(key) < 100 && (prefix == "attr" || prefix == "before" || prefix == "after")
}

func (l *loader) condition(n *yaml.Node, rule string, depth int, count *int) *Condition {
	c := &Condition{line: n.Line}
	if *count++; depth > maxDepth || *count > maxConditions {
		if *count <= maxConditions+1 {
			l.fail(n.Line, rule, "the match is too complex")
		}
		return c
	}
	m := l.mapping(n, rule, "field", "equals", "in", "prefix", "glob", "regex", "exists", "all", "any", "not")
	if len(m) == 0 {
		l.fail(n.Line, rule, "empty condition")
		return c
	}
	group := 0
	for _, k := range []string{"all", "any"} {
		v := m[k]
		if v == nil {
			continue
		}
		group++
		if v.Kind != yaml.SequenceNode || len(v.Content) == 0 {
			l.fail(v.Line, rule, "%s must be a non-empty list", k)
			continue
		}
		var list []*Condition
		for _, x := range v.Content {
			list = append(list, l.condition(x, rule, depth+1, count))
		}
		if k == "all" {
			c.All = list
		} else {
			c.Any = list
		}
	}
	if v := m["not"]; v != nil {
		group++
		c.Not = l.condition(v, rule, depth+1, count)
	}
	if group > 0 {
		if len(m) != 1 {
			l.fail(n.Line, rule, "all, any and not cannot be combined with other keys")
		}
		return c
	}
	if len(m) != 2 || m["field"] == nil {
		l.fail(n.Line, rule, "a comparison needs a field and exactly one operator")
		return c
	}
	if c.Field = m["field"].Value; !validField(c.Field) {
		l.fail(m["field"].Line, rule, "unknown field %q", c.Field)
	}
	text := func(k string) *string {
		if v := m[k]; v != nil {
			if v.Kind != yaml.ScalarNode || v.Tag == "!!null" || len(v.Value) > maxText {
				l.fail(v.Line, rule, "%s must be a short text", k)
			}
			return &v.Value
		}
		return nil
	}
	c.Equals, c.Prefix, c.Glob, c.Regex = text("equals"), text("prefix"), text("glob"), text("regex")
	if v := m["in"]; v != nil && (v.Decode(&c.In) != nil || len(c.In) == 0) {
		l.fail(v.Line, rule, "in must be a non-empty list of texts")
	}
	if v := m["exists"]; v != nil && (v.Decode(&c.Exists) != nil || c.Exists == nil) {
		l.fail(v.Line, rule, "exists must be true or false")
	}
	if c.Regex != nil {
		var err error
		if c.re, err = regexp.Compile(*c.Regex); err != nil {
			l.fail(m["regex"].Line, rule, "invalid regex: %v", err)
		}
	}
	if c.Glob != nil {
		if _, err := path.Match(*c.Glob, ""); err != nil {
			l.fail(m["glob"].Line, rule, "invalid glob: %v", err)
		}
	}
	if known := vocabulary[c.Field]; known != nil {
		vals := slices.Clone(c.In)
		if c.Equals != nil {
			vals = append(vals, *c.Equals)
		}
		for _, v := range vals {
			if !slices.Contains(known, v) {
				l.fail(n.Line, rule, "%s is never %q; choose from %s", c.Field, v, strings.Join(known, ", "))
			}
		}
	}
	return c
}

func value(e *evidence.Evidence, field string) (string, bool) {
	var s string
	switch field {
	case "class":
		s = string(e.Class)
	case "category":
		s = e.Category
	case "certainty":
		s = string(e.Certainty)
	case "confidence":
		s = string(e.Confidence)
	case "availability":
		s = string(e.Availability)
	case "subject.kind":
		s = e.Subject.Kind
	case "subject.value":
		s = e.Subject.Value
	case "module":
		s = e.Source.Module
	case "source.file":
		s = e.Source.File
	default:
		prefix, key, _ := strings.Cut(field, ".")
		m := map[string]map[string]string{"attr": e.Attributes, "before": e.Before, "after": e.After}[prefix]
		v, ok := m[key]
		return v, ok
	}
	return s, s != ""
}

func (c *Condition) matches(e *evidence.Evidence) bool {
	switch {
	case len(c.All) > 0:
		return !slices.ContainsFunc(c.All, func(x *Condition) bool { return !x.matches(e) })
	case len(c.Any) > 0:
		return slices.ContainsFunc(c.Any, func(x *Condition) bool { return x.matches(e) })
	case c.Not != nil:
		return !c.Not.matches(e)
	}
	v, ok := value(e, c.Field)
	if c.Exists != nil {
		return ok == *c.Exists
	}
	if !ok {
		return false
	}
	switch {
	case c.Equals != nil:
		return v == *c.Equals
	case len(c.In) > 0:
		return slices.Contains(c.In, v)
	case c.Prefix != nil:
		return strings.HasPrefix(v, *c.Prefix)
	case c.Glob != nil:
		ok, _ := path.Match(*c.Glob, v)
		return ok
	case c.re != nil:
		return c.re.MatchString(v)
	}
	return false
}

// Finding is one rule's result with the evidence behind it.
type Finding struct {
	ID             string                `json:"id"`
	RuleID         string                `json:"rule_id"`
	RuleVersion    int                   `json:"rule_version"`
	Title          string                `json:"title"`
	Category       string                `json:"category"`
	Level          Level                 `json:"level"`
	Confidence     evidence.Confidence   `json:"confidence"`
	Availability   evidence.Availability `json:"availability"`
	Explanation    string                `json:"explanation"`
	Recommendation string                `json:"recommendation"`
	FalsePositives string                `json:"false_positives"`
	Limitations    []string              `json:"limitations,omitempty"`
	EvidenceIDs    []string              `json:"evidence_ids"`
	Total          int                   `json:"total"` // matching evidence, including any not listed
}

// Evaluate returns one finding per matching rule, most important first.
func (s Set) Evaluate(items []evidence.Evidence) []Finding {
	out := []Finding{}
	for _, r := range s.Rules {
		f := Finding{RuleID: r.ID, RuleVersion: r.Version, Title: r.Title, Category: r.Category, Level: r.Level, Availability: evidence.Available,
			Explanation: r.Explanation, Recommendation: r.Recommendation, FalsePositives: r.FalsePositives}
		best := evidence.Low
		sum := sha256.New()
		for i := range items {
			e := &items[i]
			if !r.Match.matches(e) {
				continue
			}
			f.Total++
			io.WriteString(sum, e.ID)
			if evidence.MinConfidence(best, e.Confidence) == best {
				best = e.Confidence
			}
			if e.Availability != evidence.Available {
				f.Availability = evidence.Partial
			}
			for _, l := range e.Limitations {
				if len(f.Limitations) < 10 && !slices.Contains(f.Limitations, l) {
					f.Limitations = append(f.Limitations, l)
				}
			}
			if len(f.EvidenceIDs) < maxEvidence {
				f.EvidenceIDs = append(f.EvidenceIDs, e.ID)
			}
		}
		if f.Total == 0 {
			continue
		}
		f.Confidence = evidence.MinConfidence(r.Confidence, best)
		f.ID = "fd-" + strings.ToLower(r.ID) + "-" + hex.EncodeToString(sum.Sum(nil)[:4])
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		return cmp.Or(slices.Index(Levels, b.Level)-slices.Index(Levels, a.Level), cmp.Compare(a.RuleID, b.RuleID))
	})
	return out
}
