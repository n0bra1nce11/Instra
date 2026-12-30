// Package correlation relates what an artifact declares or could do to what
// two snapshots show. A match means the two agree. It is never proof that the
// artifact made the change.
package correlation

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/n0bra1nce11/instra/internal/diff"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/pathinfo"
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
	Size        string // declared size, if known
	Invisible   bool   // changes state that snapshots do not record
	Redacted    bool   // the name was altered, so it cannot be matched
	Bulk        bool   // summarised instead of reported one by one
}

// Context supplies the scopes of both snapshots.
type Context struct{ Before, After snapshot.Meta }

// Result is the outcome of a correlation.
type Result struct {
	Evidence    []evidence.Evidence `json:"evidence"`
	Counts      map[Outcome]int     `json:"counts"`
	Limitations []string            `json:"limitations"`
	Incomplete  string              `json:"incomplete,omitempty"` // why some predictions were not checked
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
			Recursive: e.Attr("recursive") == "true", Child: e.Attr("child"), Mode: e.Attr("mode"), Manager: e.Attr("manager"), Version: e.Attr("version"),
			Invisible: e.Attr("capabilities")+e.Attr("acl")+e.Attr("file_attributes") != ""}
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
	unhashed  []string // sorted keys of diff.Result.NotCompared
	byPackage map[string][]int
	byUnit    map[string][]int
	used      map[int]bool
	res       Result
	bulk      map[Outcome]*summary
	unseen    summary
	conflicts int
	work      int                 // changes judged for recursive operations
	skipped   map[string]bool     // directories that were too expensive to judge
	seen      map[Prediction]item // identical predictions are judged once
	last      item
}

// item is the result for one prediction, before its own details are added.
type item struct {
	outcome Outcome
	changes []int // the first ones, to refer to
	total   int
	conf    evidence.Confidence // the lowest of all changes
	reason  string
	text    string
	limits  []string
}

// maxWork bounds the changes that are judged for all recursive operations. A
// script can name the same large directory thousands of times.
const maxWork = 10_000_000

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
func Correlate(ctx context.Context, preds []Prediction, d diff.Result, c Context) (Result, error) {
	e := &engine{d: d, ctx: c, cb: snapshot.NewCover(c.Before), ca: snapshot.NewCover(c.After), byPath: map[string][]int{}, byPackage: map[string][]int{}, byUnit: map[string][]int{},
		used: map[int]bool{}, skipped: map[string]bool{}, seen: map[Prediction]item{}, bulk: map[Outcome]*summary{}}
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
	e.paths, e.unhashed = slices.Sorted(maps.Keys(e.byPath)), slices.Sorted(maps.Keys(d.NotCompared))
	for _, p := range preds {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		key := p
		key.EvidenceID = ""
		if r, ok := e.seen[key]; ok {
			e.emit(p, r)
			continue
		}
		e.last = item{}
		e.predict(p)
		if p.Recursive && e.last.outcome != "" {
			e.seen[key] = e.last
		}
	}
	e.summaries()
	e.unmatched()
	evidence.AssignIDs(e.res.Evidence)
	return e.res, nil
}

// checkable lists the categories whose effect a snapshot could show.
func checkable(p Prediction) bool {
	switch p.Category {
	case "file.write", "file.remove", "dir.create", "perm.change", "owner.change", "shell.startup", "repo.change", "schedule.register", "service.register", "access.rules", "system.hook", "package.install", "package.metadata", "package.file":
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
	case p.Invisible:
		e.report(p, Insufficient, nil, "not_visible", "Snapshots do not record capabilities, access control lists or file attributes.")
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
	neutral     verdict = iota // another property changed, which says nothing
	agrees                     // the predicted kind of difference
	unverified                 // agrees, but the declared content was not checked
	unclear                    // too little detail to tell
	contradicts                // the same property has another value, or the object is gone
)

// follow resolves symbolic links using only recorded items. It fails for loops
// and for targets that were redacted.
func follow(p string, links, aliases map[string]string, final bool) (string, bool) {
	for range 40 {
		next := ""
		for i := 1; i <= len(p); i++ {
			if i < len(p) && p[i] != '/' || i == len(p) && !final {
				continue
			}
			target, ok := links[p[:i]]
			if !ok {
				continue
			}
			raw, err := sanitize.DecodePath(target)
			if err != nil || target == "" || strings.Contains(target, sanitize.Marker) {
				return "", false
			}
			if next = string(raw); !strings.HasPrefix(next, "/") {
				next = path.Join(path.Dir(p[:i]), next)
			}
			next = snapshot.Canonical(path.Join(next, p[i:]), aliases)
			break
		}
		if next == "" {
			return p, true
		}
		p = next
	}
	return "", false
}

func writes(p Prediction) bool { return p.Effect == "create" || p.Effect == "modify" }

func below(sorted []string, dir string) []string {
	dir = strings.TrimSuffix(dir, "/")
	from, _ := slices.BinarySearch(sorted, dir+"/")
	to, _ := slices.BinarySearch(sorted, dir+"0") // "0" follows "/"
	return sorted[from:to]
}

func (e *engine) path(p Prediction) {
	raw := p.Value
	var notes []string
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		raw = path.Join(string(e.ctx.After.Host.Home), raw[1:])
		notes = append(notes, "The path is in a home directory. If the installer ran through sudo, it may have used a different home.")
	}
	aliases := e.ctx.After.Aliases
	raw = snapshot.Canonical(raw, aliases)
	// Removing or replacing an object acts on a link itself. Writing to it, or
	// changing its mode or owner, acts on what the link points to.
	final := p.Class != evidence.Declared && (writes(p) || p.Effect == "mode" || p.Effect == "owner")
	places, at := []string{raw}, [2]string{}
	for i, links := range e.d.Links {
		q, ok := follow(raw, links, aliases, final)
		if ok && p.Child != "" && e.d.Dirs[q] {
			q, ok = follow(path.Join(q, p.Child), links, aliases, final)
		}
		if !ok {
			e.report(p, Insufficient, nil, "symbolic_link", "The path leads through a symbolic link that could not be followed, so it cannot be compared.", notes...)
			return
		}
		if at[i] = q; !slices.Contains(places, q) {
			places = append(places, q)
		}
	}
	if p.Child != "" && !slices.Contains(places, path.Join(raw, p.Child)) {
		places = append(places, path.Join(raw, p.Child))
	}
	if linked := at[1]; linked != raw && linked != path.Join(raw, p.Child) {
		s, _ := sanitize.Path(linked)
		notes = append(notes, "The path leads through a symbolic link to "+s+".")
	}
	groups := map[verdict][]int{}
	reason := ""
	judge := func(key string, inside bool) {
		for _, i := range e.byPath[key] {
			v, why := judgePath(p, e.d.Changes[i])
			if inside && v == contradicts {
				v = neutral // one file below a directory cannot contradict an operation on the tree
			}
			if v == contradicts && reason == "" {
				reason = why
			}
			groups[v] = append(groups[v], i)
		}
	}
	for n, q := range places {
		judge(q, false)
		if p.Recursive && !slices.ContainsFunc(places[:n], func(x string) bool { return snapshot.Under(q, x) }) {
			inside := below(e.paths, q)
			if e.work += len(inside); e.work > maxWork {
				e.work -= len(inside) // smaller directories may still fit
				e.skipped[q] = true
				e.report(p, Insufficient, nil, "work_limit", "Too many operations on large directories were predicted, so this one was not compared.", notes...)
				return
			}
			for _, k := range inside {
				if !slices.Contains(places, k) {
					judge(k, true)
				}
			}
		}
	}
	switch {
	case len(groups[agrees]) > 0:
		e.report(p, Consistent, append(groups[agrees], groups[unverified]...), "", "A difference of the predicted kind was observed for this path.", notes...)
	case len(groups[unverified]) > 0:
		e.report(p, Consistent, groups[unverified], notChecked, "This declared file was added, but its content was not checked against the package.", append(notes, "Create the snapshots with --hash-targets to compare the content.")...)
	case len(groups[unclear]) > 0:
		e.report(p, Insufficient, groups[unclear], "unclear_change", "This path differs, but the snapshots do not hold enough detail to say whether it differs in the predicted way.", notes...)
	case len(groups[contradicts]) > 0:
		e.report(p, Conflicting, groups[contradicts], "", reason, notes...)
	default:
		if len(groups[neutral]) > 0 {
			notes = append(notes, "Something else about this path did change.")
		}
		for i, c := range []*snapshot.Cover{e.cb, e.ca} {
			if o, why, text := e.visible(p, c, at[i]); o != "" {
				e.report(p, o, nil, why, text, notes...)
				return
			}
		}
		e.report(p, NotObserved, nil, "", "No difference of the predicted kind was observed for this path. The operation may not have run, or the state may already have been in place.", notes...)
	}
}

const notChecked = "content_not_checked"

// visible decides whether one snapshot can show that nothing happened at q. It
// returns no outcome if it can.
func (e *engine) visible(p Prediction, c *snapshot.Cover, q string) (Outcome, string, string) {
	const unseen = "At least one snapshot could not see this path, so nothing can be concluded."
	if slices.ContainsFunc(e.d.Replaced, func(r string) bool { return snapshot.Under(q, r) }) {
		return IncompatibleScope, "filesystem_replaced", "A different filesystem was mounted here in the second snapshot, so nothing can be concluded."
	}
	if ok, why := c.File(q); !ok {
		if inConfig, _, _ := c.ConfigFile(q); !inConfig {
			return IncompatibleScope, why, unseen
		}
	}
	const uncompared = "The content was not compared for at least one file, so a change to it would not be visible."
	if writes(p) && e.d.NotCompared[q] {
		return Insufficient, "content_not_compared", uncompared
	}
	if p.Recursive && e.d.Dirs[q] {
		if !c.Subtree(q) {
			return Insufficient, "partly_visible", "The operation covers a whole directory, but at least one snapshot could not see everything in it."
		}
		if writes(p) && len(below(e.unhashed, q)) > 0 {
			return Insufficient, "content_not_compared", uncompared
		}
	}
	return "", "", ""
}

func judgePath(p Prediction, c diff.Change) (verdict, string) {
	kind := strings.TrimPrefix(strings.TrimPrefix(c.Evidence.Category, "file."), "config.")
	if c.Evidence.Class == evidence.Unknown {
		if writes(p) {
			return unclear, ""
		}
		return neutral, ""
	}
	before, after := map[string]string{}, map[string]string{}
	if c.Before != nil {
		before = c.Before.Attrs
	}
	if c.After != nil {
		after = c.After.Attrs
	}
	const other = "This path changed, but not in the predicted way."
	is := func(b bool) (verdict, string) {
		if b {
			return agrees, ""
		}
		return contradicts, other
	}
	appeared := kind == "added" || kind == "type"
	if kind == "removed" {
		if p.Effect == "remove" {
			return agrees, ""
		}
		return contradicts, "This path was predicted or declared to be created or changed, but it is gone in the second snapshot."
	}
	switch p.Effect {
	case "create", "modify":
		const content = "This path changed, but its content is not the content declared by the package."
		switch {
		case kind != "content" && !appeared:
			return neutral, ""
		case p.SHA256 == "":
			if kind == "type" {
				return is((after["type"] == "directory") == (p.Category == "dir.create"))
			}
			return agrees, ""
		case after["type"] != "file" && appeared:
			return contradicts, "This path is not a regular file, although the package declares one."
		case after["sha256"] == p.SHA256:
			return agrees, ""
		case after["sha256"] != "" || p.Size != "" && after["size"] != "" && p.Size != after["size"]:
			return contradicts, content
		}
		return unverified, ""
	case "link":
		if kind == "link" {
			return agrees, ""
		}
		if appeared {
			return is(after["type"] == "symlink")
		}
	case "mode":
		if kind != "mode" && !appeared {
			break
		}
		want, exact := pathinfo.ApplyMode(p.Mode, before["mode"])
		if !exact {
			return unclear, ""
		}
		got, ok := pathinfo.ParseMode(after["mode"])
		if !ok || got != want && !pathinfo.NumericMode(p.Mode) {
			return unclear, "" // a symbolic mode also depends on the umask and earlier steps
		}
		return is(got == want)
	case "owner":
		if kind == "owner" {
			return agrees, ""
		}
		if appeared {
			return unclear, ""
		}
	}
	return neutral, ""
}

func (e *engine) unit(p Prediction) {
	if !snapshot.CollectsUnit(p.Value) {
		e.report(p, Insufficient, nil, "not_visible", "Snapshots do not record units of this type.")
		return
	}
	key := cmp.Or(p.Manager, "system") + ":" + p.Value
	var good, bad, other []int
	for _, i := range e.byUnit[key] {
		switch judgeUnit(p.Effect, e.d.Changes[i]) {
		case agrees:
			good = append(good, i)
		case contradicts:
			bad = append(bad, i)
		default:
			other = append(other, i)
		}
	}
	if name, _, _ := strings.Cut(p.Value, "."); len(good)+len(bad) == 0 && strings.Contains(name, "@") {
		e.report(p, Insufficient, nil, "template_instance", "This unit is an instance of a template. Snapshots may only show the template, so nothing can be concluded.")
		return
	}
	e.keyed(p, snapshot.Services, key, good, bad, len(other) > 0, "service")
}

func judgeUnit(effect string, c diff.Change) verdict {
	kind := strings.TrimPrefix(c.Evidence.Category, "service.")
	before, after := map[string]string{}, map[string]string{}
	if c.Before != nil {
		before = c.Before.Attrs
	}
	if c.After != nil {
		after = c.After.Attrs
	}
	on := func(m map[string]string) bool { return strings.HasPrefix(m["enabled"], "enabled") }
	masked := func(m map[string]string) bool { return strings.HasPrefix(m["enabled"], "masked") }
	runs := func(m map[string]string) bool { return m["active"] == "active" }
	gone := kind == "removed"
	enabled, started := !gone && on(after) && !on(before), !gone && runs(after) && !runs(before)
	disabled, stopped := on(before) && !on(after), runs(before) && !runs(after)
	var yes, no bool
	switch effect {
	case "create", "modify", "link":
		yes, no = kind == "added", gone
	case "enable":
		yes, no = enabled, gone || disabled
	case "schedule":
		yes, no = enabled || started, gone || disabled
	case "start":
		yes, no = started, gone || stopped
	case "unmask":
		yes, no = !gone && masked(before) && !masked(after), !masked(before) && masked(after)
	case "stop":
		yes, no = gone || stopped, started
	case "disable":
		yes, no = gone || disabled || stopped || masked(after) && !masked(before), enabled || started
	case "remove":
		yes = gone
	}
	switch {
	case yes:
		return agrees
	case no:
		return contradicts
	}
	return neutral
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
	var good, bad []int
	for _, i := range e.byPackage[name] {
		c := e.d.Changes[i]
		if arch != "" && c.Key != name+":"+arch {
			continue
		}
		ok := false
		if p.Effect == "remove" {
			ok = installed(c.Before) && !installed(c.After)
		} else {
			ok = installed(c.After) && (p.Version == "" || c.After.Attrs["version"] == p.Version)
		}
		if ok {
			good = append(good, i)
		} else {
			bad = append(bad, i)
		}
	}
	e.keyed(p, snapshot.Packages, name+":"+arch, good, bad, false, "package")
}

func (e *engine) keyed(p Prediction, comp snapshot.Component, key string, good, bad []int, other bool, noun string) {
	switch {
	case len(good) > 0:
		e.report(p, Consistent, good, "", "A difference of the predicted kind was observed for this "+noun+".")
	case len(bad) > 0:
		e.report(p, Conflicting, bad, "", "This "+noun+" changed, but not in the predicted way.")
	default:
		for _, c := range []*snapshot.Cover{e.cb, e.ca} {
			if ok, why := c.Other(comp, key); !ok {
				e.report(p, IncompatibleScope, nil, why, "At least one snapshot could not see this "+noun+", so nothing can be concluded.")
				return
			}
		}
		note := ""
		if other {
			note = "Something else about this " + noun + " did change."
		}
		e.report(p, NotObserved, nil, "", "No difference of the predicted kind was observed for this "+noun+". The operation may not have run, or the state may already have been in place.", note)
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
	r := item{outcome: o, changes: changes[:min(len(changes), 100)], total: len(changes), conf: evidence.High, reason: reason, text: explanation, limits: limits}
	for _, i := range changes {
		e.used[i] = true // already reported here, so not listed again as unmatched
		r.conf = evidence.MinConfidence(r.conf, e.d.Changes[i].Evidence.Confidence)
	}
	if e.d.Uneven || reason == notChecked {
		r.conf = evidence.MinConfidence(r.conf, evidence.Medium)
	}
	if x, y := e.ctx.Before.Host, e.ctx.After.Host; x.HostID != y.HostID || x.UID != y.UID {
		r.conf = evidence.Low // another computer or user says little about this one
	}
	e.last = r
	e.emit(p, r)
}

func (e *engine) emit(p Prediction, r item) {
	o, changes, reason, explanation, limits := r.outcome, r.changes, r.reason, r.text, slices.Clone(r.limits)
	e.res.Counts[o]++
	conf := evidence.MinConfidence(p.Confidence, r.conf)
	if p.Bulk {
		if o != Conflicting || e.conflicts >= maxConflicts {
			s := e.bulk[o]
			if s == nil {
				s = &summary{conf: evidence.High}
				e.bulk[o] = s
			}
			s.conf = evidence.MinConfidence(s.conf, conf)
			s.add(shown(p), "", reason)
			return
		}
		e.conflicts++
	}
	var related []string
	if p.EvidenceID != "" {
		related = append(related, p.EvidenceID)
	}
	for _, i := range changes {
		related = append(related, e.d.Changes[i].Evidence.ID)
	}
	if o == NotObserved && p.Conditional {
		conf = evidence.MinConfidence(conf, evidence.Medium)
		limits = append(limits, "The script runs this operation only under certain conditions.")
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
	if r.total > 1 {
		at["matching_changes"] = strconv.Itoa(r.total)
	}
	e.res.Evidence = append(e.res.Evidence, evidence.Evidence{Class: class, Category: "correlation." + string(o), Source: e.source(), Subject: evidence.Subject{Kind: p.Kind, Value: shown(p)},
		Certainty: cert, Confidence: conf, Availability: evidence.Available, Explanation: explanation, Limitations: limits, Related: related, Attributes: at})
}

func (e *engine) source() evidence.Source {
	return evidence.Source{Module: "correlation", Snapshots: []string{e.ctx.Before.ID, e.ctx.After.ID}}
}

var bulkText = map[Outcome]string{
	Consistent:        "%d files declared by the package were added or changed at the declared places.",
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
		text := fmt.Sprintf(bulkText[o], s.n)
		if n := s.reasons[notChecked]; n > 0 {
			text += fmt.Sprintf(" The content of %d of them was not checked against the package. Create the snapshots with --hash-targets to compare it.", n)
		}
		e.res.Evidence = append(e.res.Evidence, evidence.Evidence{Class: class, Category: "correlation." + string(o), Source: e.source(), Subject: evidence.Subject{Kind: "file_group", Value: "package files"},
			Certainty: cert, Confidence: s.conf, Availability: evidence.Available, Explanation: text, Attributes: at})
	}
	if e.unseen.n > 0 {
		e.res.Evidence = append(e.res.Evidence, evidence.Evidence{Class: evidence.Unknown, Category: "correlation." + string(Insufficient), Source: e.source(),
			Subject: evidence.Subject{Kind: "operation_group", Value: "operations that leave no snapshot trace"}, Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Unsupported,
			Explanation: fmt.Sprintf("%d predicted operations, such as downloads and privilege requests, cannot be checked with snapshots.", e.unseen.n), Related: e.unseen.related,
			Attributes: map[string]string{"outcome": string(Insufficient), "reason": "not_visible", "count": strconv.Itoa(e.unseen.n), "examples": sanitize.Clip(strings.Join(e.unseen.samples, ", "), 2048)}})
	}
}

func (e *engine) belowSkipped(p string) bool {
	for {
		if e.skipped[p] {
			return true
		}
		up := path.Dir(p)
		if up == p {
			return false
		}
		p = up
	}
}

func (e *engine) unmatched() {
	extra, unknown := 0, 0
	for i, c := range e.d.Changes {
		if e.used[i] || c.Evidence.Class != evidence.Observed {
			continue
		}
		if len(e.skipped) > 0 && c.Evidence.Subject.Kind == "path" && e.belowSkipped(c.Key) {
			unknown++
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
	if len(e.skipped) > 0 {
		e.res.Incomplete = fmt.Sprintf("a limit was reached while predictions were compared: operations on %d large directories were not checked, and %d differences below them were not classified", len(e.skipped), unknown)
	}
	if extra > 0 {
		e.res.Limitations = append(e.res.Limitations, fmt.Sprintf("%d further unmatched differences are counted but not listed individually.", extra))
	}
}
