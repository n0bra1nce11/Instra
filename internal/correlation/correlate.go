// Package correlation relates what an artifact declares or could do to what
// two snapshots show. A match means the two agree. It is never proof that the
// artifact made the change.
package correlation

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/n0bra1nce11/instra/internal/diff"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

// Outcome is the relationship between a prediction and the snapshots.
type Outcome string

// Outcomes; see docs/ARCHITECTURE.md §9.
const (
	Consistent        Outcome = "consistent"
	Conflicting       Outcome = "conflicting"
	NotObserved       Outcome = "not_observed"
	Unmatched         Outcome = "unmatched"
	Insufficient      Outcome = "insufficient"
	IncompatibleScope Outcome = "incompatible_scope"
)

// Outcomes lists every outcome in display order.
var Outcomes = []Outcome{Consistent, Conflicting, NotObserved, Unmatched, Insufficient, IncompatibleScope}

const (
	maxUnmatched = 5000
	maxConflicts = 500
	maxSamples   = 20
)

// Prediction is one declared or predicted operation.
type Prediction struct {
	EvidenceID  string
	Class       evidence.Class
	Category    string
	Kind, Value string // Value is raw for paths
	Effect      string
	Certainty   evidence.Certainty
	Confidence  evidence.Confidence
	Conditional bool
	Recursive   bool
	Child       string
	Mode        string
	Manager     string
	Version     string
	SHA256      string
	Redacted    bool // the name was altered, so it cannot be matched
	Bulk        bool // summarised instead of reported one by one
}

// Context supplies the scopes of both snapshots.
type Context struct{ Before, After snapshot.Meta }

// Result is the outcome of a correlation.
type Result struct {
	Evidence    []evidence.Evidence `json:"evidence"`
	Counts      map[Outcome]int     `json:"counts"`
	Limitations []string            `json:"limitations"`
}

// FromEvidence converts analysis evidence into predictions. Observations and
// correlations are ignored: they are never input to a correlation.
func FromEvidence(items []evidence.Evidence) []Prediction {
	var out []Prediction
	for _, e := range items {
		if e.Class != evidence.Predicted && e.Class != evidence.Declared {
			continue
		}
		p := Prediction{EvidenceID: e.ID, Class: e.Class, Category: e.Category, Kind: e.Subject.Kind, Value: e.Subject.Value, Effect: e.Attr("effect"),
			Certainty: e.Certainty, Confidence: e.Confidence, Conditional: e.Attr("conditional") == "true" || strings.Contains(e.Attr("context"), "function:"),
			Recursive: e.Attr("recursive") == "true", Child: e.Attr("child"), Mode: e.Attr("mode"), Manager: e.Attr("manager"), Version: e.Attr("version")}
		if p.Kind == "path" && p.Certainty != evidence.Unresolved {
			if raw, err := sanitize.DecodePath(p.Value); err != nil || strings.Contains(p.Value, sanitize.Marker) {
				p.Redacted = true
			} else {
				p.Value = string(raw)
			}
		}
		out = append(out, p)
	}
	return out
}

type engine struct {
	d         diff.Result
	ctx       Context
	cb, ca    *snapshot.Cover
	byPath    map[string][]int
	paths     []string // sorted keys of byPath
	byPackage map[string][]int
	byUnit    map[string][]int
	used      map[int]bool
	res       Result
	bulk      map[Outcome]*summary
	unseen    summary
	conflicts int
}

type summary struct {
	n       int
	samples []string
	related []string
	reasons map[string]int
	conf    evidence.Confidence
}

func (s *summary) add(value, id, reason string) {
	s.n++
	if len(s.samples) < maxSamples {
		s.samples = append(s.samples, value)
	}
	if id != "" && len(s.related) < 100 {
		s.related = append(s.related, id)
	}
	if reason != "" {
		if s.reasons == nil {
			s.reasons = map[string]int{}
		}
		s.reasons[reason]++
	}
}

// Correlate relates predictions to a comparison result.
func Correlate(preds []Prediction, d diff.Result, c Context) Result {
	e := &engine{d: d, ctx: c, cb: snapshot.NewCover(c.Before), ca: snapshot.NewCover(c.After), byPath: map[string][]int{}, byPackage: map[string][]int{}, byUnit: map[string][]int{},
		used: map[int]bool{}, bulk: map[Outcome]*summary{}}
	e.res.Counts = map[Outcome]int{}
	e.res.Limitations = []string{diff.Causation, "A match means that a prediction and a difference agree. It is not proof of the cause."}
	for i, ch := range d.Changes {
		switch ch.Evidence.Subject.Kind {
		case "path":
			e.byPath[ch.Key] = append(e.byPath[ch.Key], i)
		case "package":
			name, _, _ := strings.Cut(ch.Key, ":")
			e.byPackage[name] = append(e.byPackage[name], i)
		case "unit":
			e.byUnit[ch.Key] = append(e.byUnit[ch.Key], i)
		}
	}
	e.paths = slices.Sorted(maps.Keys(e.byPath))
	for _, p := range preds {
		e.predict(p)
	}
	e.summaries()
	e.unmatched()
	evidence.AssignIDs(e.res.Evidence)
	return e.res
}

// checkable lists the categories whose effect a snapshot could show.
func checkable(p Prediction) bool {
	switch p.Category {
	case "file.write", "file.remove", "dir.create", "perm.change", "owner.change", "shell.startup", "repo.change", "schedule.register", "service.register", "package.install", "package.metadata", "package.file":
		return true
	}
	return false
}

func (e *engine) predict(p Prediction) {
	if p.Category == "package.dependency" {
		// Dependencies are normally installed already, so only one that was
		// added is worth reporting.
		for _, i := range e.byPackage[p.Value] {
			if e.d.Changes[i].Evidence.Category == "package.added" && !e.used[i] {
				e.report(p, Consistent, []int{i}, "", "A package that the artifact declares as a dependency was added.")
			}
		}
		return
	}
	if !checkable(p) {
		if p.Category != "package.member" && p.Category != "package.script" && p.Category != "package.unsafe_entry" && p.Category != "file.executable" {
			e.res.Counts[Insufficient]++
			e.unseen.add(p.Category+" "+p.Value, p.EvidenceID, "")
		}
		return
	}
	switch {
	case p.Certainty == evidence.Unresolved || p.Kind == "relative_path":
		e.report(p, Insufficient, nil, "unresolved_target", "The target is only known at run time, so it cannot be compared.")
	case p.Redacted:
		e.report(p, Insufficient, nil, "redacted_name", "The target name was redacted, so it cannot be compared.")
	case p.Kind == "path":
		e.path(p)
	case p.Kind == "unit":
		e.unit(p)
	case p.Kind == "package":
		e.pkg(p)
	default:
		e.report(p, Insufficient, nil, "not_visible", "Snapshots do not record the state that this operation would change.")
	}
}

// verdict judges one change against a predicted effect.
type verdict int

const (
	disagrees verdict = iota
	agrees
	unclear
)

func (e *engine) path(p Prediction) {
	raw, home := p.Value, false
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		raw, home = path.Join(string(e.ctx.After.Host.Home), raw[1:]), true
	}
	raw = snapshot.Canonical(raw, e.ctx.After.Aliases)
	found := slices.Clone(e.byPath[raw])
	at := raw
	if p.Child != "" {
		if c := e.byPath[path.Join(raw, p.Child)]; len(c) > 0 {
			found, at = append(found, c...), path.Join(raw, p.Child)
		}
	}
	if p.Recursive {
		i, _ := slices.BinarySearch(e.paths, raw+"/")
		for ; i < len(e.paths) && strings.HasPrefix(e.paths[i], raw+"/"); i++ {
			found = append(found, e.byPath[e.paths[i]]...)
		}
	}
	var good, vague []int
	for _, i := range found {
		switch judgePath(p, e.d.Changes[i]) {
		case agrees:
			good = append(good, i)
		case unclear:
			vague = append(vague, i)
		}
	}
	note := ""
	if home {
		note = "The path is in a home directory. If the installer ran through sudo, it may have used a different home."
	}
	switch {
	case len(good) > 0:
		e.report(p, Consistent, good, "", "A difference of the predicted kind was observed for this path.", note)
	case len(vague) > 0:
		e.report(p, Insufficient, vague, "unclear_change", "This path differs, but the snapshots do not hold enough detail to say whether it differs in the predicted way.", note)
	case len(found) > 0:
		text := "This path changed, but not in the predicted way."
		if p.SHA256 != "" {
			text = "This path changed, but its content is not the content declared by the package."
		}
		e.report(p, Conflicting, found, "", text, note)
	default:
		for _, c := range []*snapshot.Cover{e.cb, e.ca} {
			if ok, why := c.File(at); !ok {
				e.report(p, IncompatibleScope, nil, why, "At least one snapshot could not see this path, so nothing can be concluded.", note)
				return
			}
		}
		if e.d.NotCompared[at] && (p.Effect == "create" || p.Effect == "modify") {
			e.report(p, Insufficient, nil, "content_not_compared", "The file exists in both snapshots, but its content was not compared.", note)
			return
		}
		e.report(p, NotObserved, nil, "", "No difference was observed for this path. The operation may not have run, or the state may already have been in place.", note)
	}
}

func numericMode(s string) (uint64, bool) {
	v, err := strconv.ParseUint(s, 8, 32)
	return v, err == nil && s != ""
}

func judgePath(p Prediction, c diff.Change) verdict {
	kind := strings.TrimPrefix(strings.TrimPrefix(c.Evidence.Category, "file."), "config.")
	if c.Evidence.Class == evidence.Unknown {
		if p.Effect == "create" || p.Effect == "modify" {
			return unclear
		}
		return disagrees
	}
	is := func(b bool) verdict {
		if b {
			return agrees
		}
		return disagrees
	}
	after := map[string]string{}
	if c.After != nil {
		after = c.After.Attrs
	}
	switch p.Effect {
	case "create", "modify":
		if kind != "added" && kind != "content" {
			return disagrees
		}
		if p.SHA256 != "" && after["type"] == "file" {
			if after["sha256"] == "" {
				return is(kind == "added")
			}
			return is(after["sha256"] == p.SHA256)
		}
		return agrees
	case "link":
		return is(kind == "link" || (kind == "added" || kind == "type") && after["type"] == "symlink")
	case "remove":
		return is(kind == "removed")
	case "mode":
		want, numeric := numericMode(p.Mode)
		got, _ := numericMode(after["mode"])
		switch kind {
		case "mode":
			return is(!numeric || want == got)
		case "added":
			if !numeric {
				return unclear
			}
			return is(want == got)
		}
	case "owner":
		if kind == "added" {
			return unclear
		}
		return is(kind == "owner")
	}
	return disagrees
}

func (e *engine) unit(p Prediction) {
	manager := cmp.Or(p.Manager, "system")
	key := manager + ":" + p.Value
	found := e.byUnit[key]
	var good []int
	for _, i := range found {
		c := e.d.Changes[i]
		kind := strings.TrimPrefix(c.Evidence.Category, "service.")
		before, after := map[string]string{}, map[string]string{}
		if c.Before != nil {
			before = c.Before.Attrs
		}
		if c.After != nil {
			after = c.After.Attrs
		}
		ok := false
		switch p.Effect {
		case "create", "modify", "link":
			ok = kind == "added"
		case "enable", "schedule":
			ok = kind != "removed" && strings.HasPrefix(after["enabled"], "enabled") && !strings.HasPrefix(before["enabled"], "enabled")
		case "start":
			ok = kind != "removed" && after["active"] == "active" && before["active"] != "active"
		case "disable":
			ok = kind == "removed" || before["enabled"] != after["enabled"] && !strings.HasPrefix(after["enabled"], "enabled") || before["active"] == "active" && after["active"] != "active"
		case "remove":
			ok = kind == "removed"
		}
		if ok {
			good = append(good, i)
		}
	}
	e.keyed(p, snapshot.Services, key, good, found, "service")
}

func (e *engine) pkg(p Prediction) {
	if p.Category == "package.install" && p.Manager != "apt" && p.Manager != "dpkg" {
		e.report(p, Insufficient, nil, "not_visible", "Snapshots only record Debian packages, not packages from this package manager.")
		return
	}
	name, arch, _ := strings.Cut(p.Value, ":")
	installed := func(i *snapshot.Item) bool {
		return i != nil && i.State == snapshot.Present && strings.HasSuffix(i.Attrs["status"], " installed")
	}
	var good, found []int
	for _, i := range e.byPackage[name] {
		c := e.d.Changes[i]
		if arch != "" && c.Key != name+":"+arch {
			continue
		}
		found = append(found, i)
		ok := false
		if p.Effect == "remove" {
			ok = installed(c.Before) && !installed(c.After)
		} else {
			ok = installed(c.After) && (p.Version == "" || c.After.Attrs["version"] == p.Version)
		}
		if ok {
			good = append(good, i)
		}
	}
	e.keyed(p, snapshot.Packages, name+":"+arch, good, found, "package")
}

func (e *engine) keyed(p Prediction, comp snapshot.Component, key string, good, found []int, noun string) {
	switch {
	case len(good) > 0:
		e.report(p, Consistent, good, "", "A difference of the predicted kind was observed for this "+noun+".")
	case len(found) > 0:
		e.report(p, Conflicting, found, "", "This "+noun+" changed, but not in the predicted way.")
	default:
		for _, c := range []*snapshot.Cover{e.cb, e.ca} {
			if ok, why := c.Other(comp, key); !ok {
				e.report(p, IncompatibleScope, nil, why, "At least one snapshot could not see this "+noun+", so nothing can be concluded.")
				return
			}
		}
		e.report(p, NotObserved, nil, "", "No difference was observed for this "+noun+". The operation may not have run, or the state may already have been in place.")
	}
}

func shown(p Prediction) string {
	if p.Kind == "path" && p.Certainty != evidence.Unresolved && !p.Redacted {
		s, _ := sanitize.Path(p.Value)
		return s
	}
	return p.Value
}

func (e *engine) report(p Prediction, o Outcome, changes []int, reason, explanation string, limits ...string) {
	e.res.Counts[o]++
	for _, i := range changes {
		e.used[i] = true // already reported here, so not listed again as unmatched
	}
	if p.Bulk {
		if o != Conflicting || e.conflicts >= maxConflicts {
			s := e.bulk[o]
			if s == nil {
				s = &summary{conf: evidence.High}
				e.bulk[o] = s
			}
			s.conf = evidence.MinConfidence(s.conf, p.Confidence)
			s.add(shown(p), "", reason)
			return
		}
		e.conflicts++
	}
	conf := p.Confidence
	var related []string
	if p.EvidenceID != "" {
		related = append(related, p.EvidenceID)
	}
	for _, i := range changes[:min(len(changes), 100)] {
		conf = evidence.MinConfidence(conf, e.d.Changes[i].Evidence.Confidence)
		related = append(related, e.d.Changes[i].Evidence.ID)
	}
	if o == NotObserved && p.Conditional {
		conf = evidence.MinConfidence(conf, evidence.Medium)
		limits = append(limits, "The script runs this operation only under certain conditions.")
	}
	if e.d.Incomplete {
		conf = evidence.MinConfidence(conf, evidence.Medium)
	}
	limits = slices.DeleteFunc(limits, func(s string) bool { return s == "" })
	class, cert := evidence.Correlated, evidence.Inferred
	if o == Insufficient || o == IncompatibleScope {
		class, cert = evidence.Unknown, evidence.Unresolved
	}
	at := map[string]string{"outcome": string(o), "operation": p.Category, "basis": string(p.Class)}
	for k, v := range map[string]string{"effect": p.Effect, "reason": reason} {
		if v != "" {
			at[k] = v
		}
	}
	if len(changes) > 1 {
		at["matching_changes"] = strconv.Itoa(len(changes))
	}
	e.res.Evidence = append(e.res.Evidence, evidence.Evidence{Class: class, Category: "correlation." + string(o), Source: e.source(), Subject: evidence.Subject{Kind: p.Kind, Value: shown(p)},
		Certainty: cert, Confidence: conf, Availability: evidence.Available, Explanation: explanation, Limitations: limits, Related: related, Attributes: at})
}

func (e *engine) source() evidence.Source {
	return evidence.Source{Module: "correlation", Snapshots: []string{e.ctx.Before.ID, e.ctx.After.ID}}
}

var bulkText = map[Outcome]string{
	Consistent:        "%d files declared by the package were added or changed as declared.",
	NotObserved:       "%d files declared by the package showed no difference. They may not have been installed, or may already have been in place.",
	Insufficient:      "%d files declared by the package could not be judged with the recorded detail.",
	IncompatibleScope: "%d files declared by the package were outside what the snapshots could see. Create snapshots with --for to include them.",
	Conflicting:       "%d further files declared by the package changed in another way than declared.",
}

func (e *engine) summaries() {
	for _, o := range Outcomes {
		s := e.bulk[o]
		if s == nil {
			continue
		}
		at := map[string]string{"outcome": string(o), "operation": "package.file", "basis": string(evidence.Declared), "count": strconv.Itoa(s.n), "examples": sanitize.Clip(strings.Join(s.samples, ", "), 2048)}
		for _, r := range slices.Sorted(maps.Keys(s.reasons)) {
			at["reason_"+r] = strconv.Itoa(s.reasons[r])
		}
		class, cert := evidence.Correlated, evidence.Inferred
		if o == Insufficient || o == IncompatibleScope {
			class, cert = evidence.Unknown, evidence.Unresolved
		}
		e.res.Evidence = append(e.res.Evidence, evidence.Evidence{Class: class, Category: "correlation." + string(o), Source: e.source(), Subject: evidence.Subject{Kind: "file_group", Value: "package files"},
			Certainty: cert, Confidence: s.conf, Availability: evidence.Available, Explanation: fmt.Sprintf(bulkText[o], s.n), Attributes: at})
	}
	if e.unseen.n > 0 {
		e.res.Evidence = append(e.res.Evidence, evidence.Evidence{Class: evidence.Unknown, Category: "correlation." + string(Insufficient), Source: e.source(),
			Subject: evidence.Subject{Kind: "operation_group", Value: "operations that leave no snapshot trace"}, Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Unsupported,
			Explanation: fmt.Sprintf("%d predicted operations, such as downloads and privilege requests, cannot be checked with snapshots.", e.unseen.n), Related: e.unseen.related,
			Attributes: map[string]string{"outcome": string(Insufficient), "reason": "not_visible", "count": strconv.Itoa(e.unseen.n), "examples": sanitize.Clip(strings.Join(e.unseen.samples, ", "), 2048)}})
	}
}

func (e *engine) unmatched() {
	extra := 0
	for i, c := range e.d.Changes {
		if e.used[i] || c.Evidence.Class != evidence.Observed {
			continue
		}
		e.res.Counts[Unmatched]++
		if e.res.Counts[Unmatched] > maxUnmatched {
			extra++
			continue
		}
		at := map[string]string{"outcome": string(Unmatched), "operation": c.Evidence.Category, "basis": string(evidence.Observed)}
		for _, k := range []string{"implies", "executable", "unusual_location", "special", "scope", "ephemeral"} {
			if v := c.Evidence.Attr(k); v != "" {
				at[k] = v
			}
		}
		e.res.Evidence = append(e.res.Evidence, evidence.Evidence{Class: evidence.Correlated, Category: "correlation." + string(Unmatched), Source: e.source(), Subject: c.Evidence.Subject,
			Certainty: evidence.Inferred, Confidence: evidence.MinConfidence(c.Evidence.Confidence, evidence.Medium), Availability: evidence.Available,
			Explanation: "This difference does not match anything the artifact declares or was predicted to do.",
			Limitations: []string{"It may be unrelated to the artifact, or the prediction may be incomplete."}, Related: []string{c.Evidence.ID}, Attributes: at})
	}
	if extra > 0 {
		e.res.Limitations = append(e.res.Limitations, fmt.Sprintf("%d further unmatched differences are counted but not listed individually.", extra))
	}
}
