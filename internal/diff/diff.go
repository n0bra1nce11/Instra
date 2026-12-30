// Package diff compares two snapshots without overstating what they show.
package diff

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/pathinfo"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

// ErrIncompatible means the snapshots describe different contexts.
var ErrIncompatible = errors.New("snapshots are not comparable")

// Causation is attached to every comparison.
const Causation = "Snapshots show differences between two moments. They do not show what caused a difference: other software, updates or users may have made changes in between."

// Side is one snapshot. Items must be sorted by key.
type Side struct {
	Meta  snapshot.Meta
	Items func(snapshot.Component) iter.Seq2[snapshot.Item, error]
}

// Options adjusts a comparison.
type Options struct{ AllowIncompatible bool }

// Change is one difference with the raw data needed for correlation.
type Change struct {
	Evidence  evidence.Evidence
	Component snapshot.Component
	Key       string // raw key
	Before    *snapshot.Item
	After     *snapshot.Item
}

// Result is the outcome of a comparison, in stable order.
type Result struct {
	Changes          []Change
	NotCompared      map[string]bool // files whose content could not be compared
	NotComparedCount int
	Incomplete       bool     // something could not be compared
	Uneven           bool     // the two snapshots differ in what they could see
	Reasons          []string // why the comparison is incomplete
	Limitations      []string

	Replaced []string             // roots where another filesystem was mounted
	Links    [2]map[string]string // symbolic links in each snapshot, key to recorded target
	Dirs     map[string]bool      // directories in either snapshot
}

// Evidence returns the evidence of every change.
func (r Result) Evidence() []evidence.Evidence {
	out := make([]evidence.Evidence, len(r.Changes))
	for i, c := range r.Changes {
		out[i] = c.Evidence
	}
	return out
}

type comparer struct {
	ctx      context.Context
	a, b     Side
	ca, cb   *snapshot.Cover
	low      bool
	at       time.Time
	r        Result
	comp     snapshot.Component
	replaced map[string]bool
	gaps     map[string]*gap
	part     []Change
}

type gap struct {
	at, reason, side string
	objects          int
	samples          []string
}

// Compare reports what differs between two snapshots.
func Compare(ctx context.Context, a, b Side, o Options) (Result, error) {
	c := &comparer{ctx: ctx, a: a, b: b, ca: snapshot.NewCover(a.Meta), cb: snapshot.NewCover(b.Meta), at: b.Meta.CreatedAt, replaced: map[string]bool{}}
	c.r.NotCompared, c.r.Dirs = map[string]bool{}, map[string]bool{}
	c.r.Links = [2]map[string]string{{}, {}}
	c.r.Limitations = []string{Causation, "Changes that were made and undone between the snapshots are not visible."}
	if why := contexts(a.Meta, b.Meta); len(why) > 0 {
		if !o.AllowIncompatible {
			return Result{}, fmt.Errorf("%w: they come from %s", ErrIncompatible, strings.Join(why, " and "))
		}
		c.low = true
		c.uneven("the snapshots come from " + strings.Join(why, " and "))
		c.r.Limitations = append(c.r.Limitations, "The snapshots come from "+strings.Join(why, " and ")+". Differences may only reflect that.")
	}
	if b.Meta.CreatedAt.Before(a.Meta.CreatedAt) {
		c.r.Limitations = append(c.r.Limitations, "The second snapshot is older than the first, so \"added\" and \"removed\" run backwards in time.")
	}
	for _, comp := range snapshot.AllComponents {
		c.comp, c.gaps, c.part = comp, map[string]*gap{}, nil
		if err := c.component(); err != nil {
			return Result{}, err
		}
		c.flushGaps()
		slices.SortStableFunc(c.part, func(x, y Change) int {
			return cmp.Or(cmp.Compare(x.Key, y.Key), cmp.Compare(x.Evidence.Category, y.Evidence.Category))
		})
		c.r.Changes = append(c.r.Changes, c.part...)
	}
	if c.r.NotComparedCount > 0 {
		c.r.Limitations = append(c.r.Limitations, fmt.Sprintf("The content of %d files could not be compared because at least one snapshot has no checksum for them.", c.r.NotComparedCount))
	}
	ev := c.r.Evidence()
	evidence.AssignIDs(ev)
	for i := range ev {
		c.r.Changes[i].Evidence.ID = ev[i].ID
	}
	return c.r, nil
}

func contexts(a, b snapshot.Meta) []string {
	var why []string
	if a.Host.HostID != b.Host.HostID {
		why = append(why, "different computers")
	}
	if a.Host.UID != b.Host.UID || a.Host.Home != b.Host.Home {
		why = append(why, "different users")
	}
	return why
}

// uneven records that the snapshots could not see the same things.
func (c *comparer) uneven(reason string) {
	c.r.Uneven = true
	c.incomplete(reason)
}

func (c *comparer) incomplete(reason string) {
	c.r.Incomplete = true
	if !slices.Contains(c.r.Reasons, reason) {
		c.r.Reasons = append(c.r.Reasons, reason)
	}
}

// coverageDiffers reports whether two snapshots could see different things.
func coverageDiffers(a, b snapshot.Coverage) bool {
	issues := func(c snapshot.Coverage) map[string]bool {
		m := map[string]bool{}
		for _, i := range c.Issues {
			m[string(i.Path)+"\x00"+i.Reason] = true
		}
		return m
	}
	return a.IssueTotal != b.IssueTotal || !maps.Equal(issues(a), issues(b)) || !slices.Equal(a.Missing, b.Missing)
}

func (c *comparer) component() error {
	a, b := c.a.Meta.For(c.comp), c.b.Meta.For(c.comp)
	usable := func(s snapshot.Status) bool { return s == snapshot.Complete || s == snapshot.Partial }
	if !usable(a.Status) || !usable(b.Status) {
		if a.Status == snapshot.Skipped && b.Status == snapshot.Skipped {
			c.r.Limitations = append(c.r.Limitations, fmt.Sprintf("The %s component was not collected.", c.comp))
			return nil
		}
		c.uneven(fmt.Sprintf("the %s component is not available in both snapshots", c.comp))
		c.add(evidence.Evidence{Class: evidence.Unknown, Category: "component.unavailable", Subject: evidence.Subject{Kind: "component", Value: string(c.comp)},
			Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Errored,
			Explanation: "This component could not be compared because it is missing from at least one snapshot. Nothing is known about changes to it.",
			Attributes:  map[string]string{"before_status": string(a.Status), "after_status": string(b.Status), "reason": cmp.Or(b.Reason, a.Reason, "not_collected")}}, "", nil, nil)
		return nil
	}
	for _, cov := range []snapshot.Coverage{a, b} {
		if cov.Truncated || len(cov.LimitsHit) > 0 {
			c.uneven(fmt.Sprintf("a collection limit was reached in the %s component", c.comp))
		}
	}
	if coverageDiffers(a, b) {
		c.uneven(fmt.Sprintf("the two snapshots could not read the same parts of the %s component", c.comp))
	}
	c.sharedGaps(a, b)
	switch c.comp {
	case snapshot.Filesystem:
		c.checkAliases()
		c.checkFilesystems(c.a.Meta.Roots, c.b.Meta.Roots)
	case snapshot.Config:
		c.checkFilesystems(c.a.Meta.ConfigRoots, c.b.Meta.ConfigRoots)
	}
	return c.merge()
}

// sharedGaps reports what neither snapshot could see. Deliberate exclusions
// are a choice, not missing evidence.
func (c *comparer) sharedGaps(a, b snapshot.Coverage) {
	seen := map[snapshot.Path]bool{}
	for _, i := range a.Issues {
		seen[i.Path] = i.Reason != "excluded"
	}
	var samples []string
	n := 0
	for _, i := range b.Issues {
		if seen[i.Path] && i.Reason != "excluded" {
			seen[i.Path] = false
			if n++; n <= 5 {
				samples = append(samples, i.Path.String())
			}
		}
	}
	for _, m := range a.Missing {
		if slices.Contains(b.Missing, m) && !slices.ContainsFunc(b.Issues, func(i snapshot.Issue) bool { return strings.HasPrefix(string(i.Path), m) }) {
			n++
			samples = append(samples, snapshot.Path(m).String())
		}
	}
	if n == 0 {
		return
	}
	noun := "locations"
	if n == 1 {
		noun = "location"
	}
	// Equal gaps do not make the comparison incomplete (ARCHITECTURE §12), but
	// they are never silent.
	c.r.Limitations = append(c.r.Limitations, fmt.Sprintf("Neither snapshot could read all of the %s component, so changes in the unreadable parts are not visible.", c.comp))
	c.add(evidence.Evidence{Class: evidence.Unknown, Category: "coverage.limited", Subject: evidence.Subject{Kind: "component", Value: string(c.comp)},
		Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Partial,
		Explanation: fmt.Sprintf("%d %s of this component could not be read in either snapshot. Changes there are not visible.", n, noun),
		Attributes:  map[string]string{"objects": strconv.Itoa(n), "examples": sanitize.Clip(strings.Join(samples, ", "), 1024)}}, "", nil, nil)
}

// checkAliases finds top-level links, such as /bin, that exist in only one
// snapshot. The same file then has two names, so nothing below is compared.
func (c *comparer) checkAliases() {
	a, b := c.a.Meta.Aliases, c.b.Meta.Aliases
	keys := map[string]bool{}
	for _, m := range []map[string]string{a, b} {
		for k := range m {
			keys[k] = a[k] != b[k]
		}
	}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if !keys[k] {
			continue
		}
		for _, p := range []string{k, a[k], b[k]} {
			if p != "" && !c.replaced[p] {
				c.replaced[p] = true
				c.r.Replaced = append(c.r.Replaced, p)
			}
		}
		c.uneven("the directory layout differs between the snapshots")
		c.add(evidence.Evidence{Class: evidence.Unknown, Category: "filesystem.replaced", Subject: evidence.Subject{Kind: "path", Value: snapshot.Path(k).String()},
			Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Partial,
			Explanation: "This directory is a link to another directory in only one of the snapshots, so differences below either name are not reported."}, k, nil, nil)
	}
}

// checkFilesystems finds roots where a different filesystem is now mounted.
func (c *comparer) checkFilesystems(a, b []snapshot.RootInfo) {
	for _, ra := range a {
		for _, rb := range b {
			if ra.Path != rb.Path || c.inReplaced(string(ra.Path)) || !ra.Present || !rb.Present || ra.FSID == rb.FSID && ra.FSType == rb.FSType {
				continue
			}
			c.replaced[string(ra.Path)] = true
			c.r.Replaced = append(c.r.Replaced, string(ra.Path))
			c.uneven("a different filesystem is mounted at a compared location")
			c.add(evidence.Evidence{Class: evidence.Unknown, Category: "filesystem.replaced", Subject: evidence.Subject{Kind: "path", Value: ra.Path.String()},
				Before: map[string]string{"fs_type": ra.FSType, "fs_id": ra.FSID}, After: map[string]string{"fs_type": rb.FSType, "fs_id": rb.FSID},
				Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Partial,
				Explanation: "A different filesystem was present here in the second snapshot, so individual differences below it are not reported."}, string(ra.Path), nil, nil)
		}
	}
}

func (c *comparer) inReplaced(key string) bool {
	for r := range c.replaced {
		if snapshot.Under(key, r) {
			return true
		}
	}
	return false
}

// merge walks both sorted item lists at once, so memory use does not depend on
// their length.
func (c *comparer) merge() error {
	nextA, stopA := iter.Pull2(c.a.Items(c.comp))
	defer stopA()
	nextB, stopB := iter.Pull2(c.b.Items(c.comp))
	defer stopB()
	pull := func(next func() (snapshot.Item, error, bool), last *string) (*snapshot.Item, error) {
		i, err, ok := next()
		if err != nil || !ok {
			return nil, err
		}
		if i.Key <= *last && *last != "" {
			return nil, errors.New("snapshot items are not in order")
		}
		*last = i.Key
		return &i, nil
	}
	var lastA, lastB string
	a, err := pull(nextA, &lastA)
	if err != nil {
		return err
	}
	b, err := pull(nextB, &lastB)
	if err != nil {
		return err
	}
	for n := 0; a != nil || b != nil; n++ {
		if n%1024 == 0 && c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		order := 0
		switch {
		case a == nil:
			order = 1
		case b == nil:
			order = -1
		default:
			order = cmp.Compare(a.Key, b.Key)
		}
		var x, y *snapshot.Item
		if order <= 0 {
			x = a
			if a, err = pull(nextA, &lastA); err != nil {
				return err
			}
		}
		if order >= 0 {
			y = b
			if b, err = pull(nextB, &lastB); err != nil {
				return err
			}
		}
		c.pair(x, y)
	}
	return nil
}

func present(i *snapshot.Item) bool { return i != nil && i.State == snapshot.Present }

func (c *comparer) pair(x, y *snapshot.Item) {
	var key string
	if x != nil {
		key = x.Key
	} else {
		key = y.Key
	}
	isPath := c.comp == snapshot.Filesystem || c.comp == snapshot.Config
	if isPath {
		for n, i := range []*snapshot.Item{x, y} {
			if !present(i) {
				continue
			}
			switch i.Attrs["type"] {
			case "symlink":
				c.r.Links[n][key] = i.Attrs["target"]
			case "directory":
				c.r.Dirs[key] = true
			}
		}
	}
	if isPath && c.inReplaced(key) {
		return
	}
	if c.comp == snapshot.Config {
		// The filesystem component already reports paths that it covers.
		okA, _ := c.ca.File(key)
		okB, _ := c.cb.File(key)
		if okA && okB {
			if c.r.NotCompared[key] && present(x) && present(y) && x.Attrs["sha256"] != "" && y.Attrs["sha256"] != "" {
				// This component has the checksums that the other one lacks.
				delete(c.r.NotCompared, key)
				c.r.NotComparedCount--
				c.r.Changes = slices.DeleteFunc(c.r.Changes, func(o Change) bool {
					return o.Key == key && o.Evidence.Category == "file.content" && o.Evidence.Class == evidence.Unknown
				})
				c.content(key, x, y)
			}
			return
		}
	}
	switch {
	case present(x) && present(y):
		if isPath {
			c.files(key, x, y)
		} else {
			c.objects(key, x, y)
		}
	case present(x):
		if y != nil || c.covered(c.cb, "after", c.a.Meta, key) {
			c.existence(key, "removed", x, nil)
		}
	case present(y):
		if x != nil || c.covered(c.ca, "before", c.b.Meta, key) {
			c.existence(key, "added", nil, y)
		}
	}
}

// covered reports whether cover proves that key was absent. If not, the object
// is counted as a coverage gap instead of a change.
func (c *comparer) covered(cover *snapshot.Cover, side string, other snapshot.Meta, key string) bool {
	var ok bool
	var why, at string
	switch c.comp {
	case snapshot.Filesystem:
		ok, why, at = cover.FileAt(key)
		if at == "" {
			if r, found := other.RootOf(key); found {
				at = string(r.Path)
			} else {
				at = path.Dir(key)
			}
		}
	case snapshot.Config:
		if ok, why, at = cover.ConfigFile(key); at == "" {
			at = path.Dir(key)
		}
	default:
		ok, why = cover.Other(c.comp, key)
		at = string(c.comp)
		if prefix, _, found := strings.Cut(key, ":"); found && c.comp == snapshot.Services {
			at = prefix + ":"
		}
	}
	if ok {
		return true
	}
	id := side + "\x00" + why + "\x00" + at
	g := c.gaps[id]
	if g == nil {
		g = &gap{at: at, reason: why, side: side}
		c.gaps[id] = g
	}
	if g.objects++; len(g.samples) < 5 {
		g.samples = append(g.samples, snapshot.Path(key).String())
	}
	return false
}

func (c *comparer) flushGaps() {
	for _, id := range slices.Sorted(maps.Keys(c.gaps)) {
		g := c.gaps[id]
		c.uneven(fmt.Sprintf("the two snapshots could not read the same parts of the %s component", c.comp))
		c.add(evidence.Evidence{Class: evidence.Unknown, Category: "coverage.changed", Subject: evidence.Subject{Kind: "coverage", Value: snapshot.Path(g.at).String()},
			Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Partial,
			Explanation: fmt.Sprintf("%d recorded objects appear in only one snapshot, but the other one could not see this location (%s). They are not reported as added or removed.", g.objects, strings.ReplaceAll(g.reason, "_", " ")),
			Attributes:  map[string]string{"reason": g.reason, "side": g.side, "objects": strconv.Itoa(g.objects), "examples": sanitize.Clip(strings.Join(g.samples, ", "), 1024)}}, g.at, nil, nil)
	}
}

func (c *comparer) add(e evidence.Evidence, key string, x, y *snapshot.Item) {
	e.Source = evidence.Source{Module: "diff", File: string(c.comp), Snapshots: []string{c.a.Meta.ID, c.b.Meta.ID}}
	at := c.at
	e.ObservedAt = &at
	if c.low {
		e.Confidence = evidence.Low
	}
	c.part = append(c.part, Change{e, c.comp, key, x, y})
}

var kinds = map[snapshot.Component]string{snapshot.Filesystem: "path", snapshot.Config: "path", snapshot.Packages: "package", snapshot.Services: "unit", snapshot.Sockets: "socket"}

func (c *comparer) observed(category, key, explanation string, x, y *snapshot.Item, fields ...string) *evidence.Evidence {
	if c.comp == snapshot.Config {
		category = "config." + strings.TrimPrefix(category, "file.")
	}
	value, redacted := sanitize.Path(key)
	e := evidence.Evidence{Class: evidence.Observed, Category: category, Subject: evidence.Subject{Kind: kinds[c.comp], Value: value},
		Certainty: evidence.Explicit, Confidence: evidence.High, Availability: evidence.Available, Explanation: explanation, Attributes: map[string]string{}}
	if redacted {
		e.Attributes["redacted"] = "true"
	}
	pick := func(i *snapshot.Item) map[string]string {
		if i == nil {
			return nil
		}
		if len(fields) == 0 {
			return i.Attrs
		}
		m := map[string]string{}
		for _, k := range fields {
			if v := i.Attrs[k]; v != "" {
				m[k] = v
			}
		}
		return m
	}
	e.Before, e.After = pick(x), pick(y)
	if c.comp == snapshot.Filesystem || c.comp == snapshot.Config {
		c.describePath(&e, key, cmp.Or(y, x), y != nil)
	}
	c.add(e, key, x, y)
	return &c.part[len(c.part)-1].Evidence
}

func (c *comparer) describePath(e *evidence.Evidence, key string, i *snapshot.Item, exists bool) {
	canonical := snapshot.Canonical(key, c.b.Meta.Aliases)
	if implied := pathinfo.Categories(canonical); len(implied) > 0 {
		e.Attributes["implies"] = strings.Join(implied, ",")
	}
	e.Attributes["type"] = i.Attrs["type"]
	mode, err := strconv.ParseUint(i.Attrs["mode"], 8, 32)
	if err != nil || i.Attrs["type"] != "file" {
		return
	}
	if mode&0o111 != 0 {
		e.Attributes["executable"] = "true"
		if !pathinfo.UsualExecutable(canonical) {
			e.Attributes["unusual_location"] = "true"
		}
	}
	if special := pathinfo.SpecialMode(i.Attrs["mode"]); exists && len(special) > 0 { // nothing current to say about a removed file
		e.Attributes["special"] = strings.Join(special, ", ")
	}
}

func (c *comparer) existence(key, what string, x, y *snapshot.Item) {
	prefix := map[snapshot.Component]string{snapshot.Filesystem: "file.", snapshot.Config: "file.", snapshot.Packages: "package.", snapshot.Services: "service.", snapshot.Sockets: "socket."}[c.comp]
	e := c.observed(prefix+what, key, map[string]string{"added": "Present in the second snapshot but not in the first.", "removed": "Present in the first snapshot but not in the second."}[what], x, y)
	if c.comp == snapshot.Sockets {
		i := cmp.Or(y, x)
		e.Attributes["scope"], e.Attributes["ephemeral"] = i.Attrs["scope"], i.Attrs["ephemeral"]
		if e.Attributes["ephemeral"] == "" {
			delete(e.Attributes, "ephemeral")
		} else {
			e.Confidence = evidence.MinConfidence(e.Confidence, evidence.Medium)
			e.Limitations = append(e.Limitations, "This is a short-lived port number that programs pick at random.")
		}
		if i.Attrs["scope"] != "loopback" {
			e.Limitations = append(e.Limitations, "The socket is not limited to this computer. Whether other computers can reach it was not tested.")
		}
	}
}

func (c *comparer) files(key string, x, y *snapshot.Item) {
	a, b := x.Attrs, y.Attrs
	if a["type"] != b["type"] {
		c.observed("file.type", key, "The type of this object changed.", x, y)
		return
	}
	if a["mode"] != b["mode"] && a["type"] != "symlink" {
		c.observed("file.mode", key, "The permissions of this object changed.", x, y, "mode")
	}
	if a["uid"] != b["uid"] || a["gid"] != b["gid"] {
		c.observed("file.owner", key, "The owner or group of this object changed.", x, y, "uid", "gid")
	}
	switch a["type"] {
	case "symlink":
		if status := cmp.Or(b["target_status"], a["target_status"]); status != "" {
			e := c.observed("file.link", key, "The target of this symbolic link could not be read, so it could not be compared.", x, y, "target", "target_status")
			e.Class, e.Certainty, e.Confidence, e.Availability = evidence.Unknown, evidence.Unresolved, evidence.Medium, evidence.Partial
			e.Attributes["reason"] = status
		} else if a["target"] != b["target"] || a["target_sha256"] != b["target_sha256"] {
			c.observed("file.link", key, "The symbolic link points somewhere else.", x, y, "target", "target_sha256")
		}
	case "file":
		c.content(key, x, y)
	}
}

func (c *comparer) content(key string, x, y *snapshot.Item) {
	a, b := x.Attrs, y.Attrs
	if a["sha256"] != "" && b["sha256"] != "" {
		if a["sha256"] != b["sha256"] {
			c.observed("file.content", key, "The content of this file changed.", x, y, "sha256", "size", "mtime")
		}
		return
	}
	c.r.NotCompared[key] = true
	c.r.NotComparedCount++
	unstable := a["hash"] == "unstable" || b["hash"] == "unstable"
	if a["size"] == b["size"] && a["mtime"] == b["mtime"] && !unstable {
		return // counted above; never described as unchanged
	}
	reason := cmp.Or(b["hash"], a["hash"])
	e := c.observed("file.content", key, "The file's size or modification time differs, but its content could not be compared.", x, y, "size", "mtime", "sha256", "hash")
	if unstable {
		reason = "unstable"
		e.Explanation = "The file was changing while it was read, so its content could not be compared."
	}
	e.Class, e.Certainty, e.Confidence, e.Availability = evidence.Unknown, evidence.Unresolved, evidence.Medium, evidence.Partial
	e.Attributes["reason"] = reason
}

func (c *comparer) objects(key string, x, y *snapshot.Item) {
	a, b := x.Attrs, y.Attrs
	differs := func(fields ...string) bool {
		return slices.ContainsFunc(fields, func(f string) bool { return a[f] != b[f] })
	}
	switch c.comp {
	case snapshot.Packages:
		if a["version"] != b["version"] {
			c.observed("package.version", key, "The version of this package changed.", x, y, "version", "status")
		} else if a["status"] != b["status"] {
			c.observed("package.status", key, "The installation status of this package changed.", x, y, "version", "status")
		}
	case snapshot.Services:
		if differs("active", "enabled", "load") {
			e := c.observed("service.state", key, "The state of this unit changed.", x, y, "active", "sub", "enabled", "load")
			if !differs("enabled", "load") {
				e.Confidence = evidence.MinConfidence(e.Confidence, evidence.Medium)
				e.Limitations = append(e.Limitations, "Only the running state differs. Units start and stop during normal operation.")
			}
		}
	case snapshot.Sockets:
		if differs("uid") {
			c.observed("socket.owner", key, "A different user owns this socket.", x, y, "uid", "process")
		}
	}
}
