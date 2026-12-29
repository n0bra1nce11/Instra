package snapshot

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/n0bra1nce11/instra/internal/platform"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

// Engine collects snapshots from a host.
type Engine struct {
	Host    platform.Host
	Version string
	// KeepPartial makes Create return what it has when it is cancelled.
	KeepPartial bool
}

// Create collects a snapshot in memory. A failing component is recorded as
// unavailable and does not stop the others. Only cancellation and an invalid
// scope are errors.
func (e *Engine) Create(ctx context.Context, name string, s Scope, progress func(Progress)) (Snapshot, error) {
	id, err := e.Host.Identity()
	if err != nil {
		return Snapshot{}, err
	}
	aliases := e.Host.RootAliases()
	if s, err = s.Normalize(id.Home, aliases); err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{Items: map[Component][]Item{}, Meta: Meta{Name: name, CreatedAt: time.Now().UTC(), AppVersion: e.Version, Host: hostInfo(id), Scope: s, Aliases: aliases, Status: Complete}}
	if progress == nil {
		progress = func(Progress) {}
	}
	for _, c := range AllComponents {
		if !slices.Contains(s.Components, c) {
			snap.Meta.Coverage = append(snap.Meta.Coverage, Coverage{Component: c, Status: Skipped, Reason: "not_requested"})
			continue
		}
		progress(Progress{c, 0})
		count := func(n int) { progress(Progress{c, n}) }
		var items []Item
		cov := Coverage{Component: c, Status: Complete}
		err := ctx.Err()
		switch {
		case err != nil:
		case c == Filesystem:
			items, snap.Meta.Roots, cov, err = collectFiles(ctx, c, s, s.Roots, s.Targets, count, e.KeepPartial)
		case c == Config:
			items, snap.Meta.ConfigRoots, cov, err = collectFiles(ctx, c, s, configRoots(id.Home), nil, count, e.KeepPartial)
		case c == Packages:
			items, err = e.packages(ctx, &cov)
		case c == Services:
			items, err = e.services(ctx, &cov)
		case c == Sockets:
			items, err = e.sockets(ctx, &cov)
		}
		if ctx.Err() != nil && !e.KeepPartial {
			return Snapshot{}, ctx.Err()
		}
		if err != nil {
			reason := platform.Reason(err)
			if ctx.Err() != nil {
				reason = "cancelled"
			}
			items, cov = nil, Coverage{Component: c, Status: Unavailable, Reason: reason}
		}
		slices.SortStableFunc(items, func(a, b Item) int { return cmp.Compare(a.Key, b.Key) })
		items = slices.CompactFunc(items, func(a, b Item) bool { return a.Key == b.Key })
		cov.Count = len(items)
		if cov.Status != Complete {
			snap.Meta.Status = Partial
		}
		snap.Items[c] = items
		snap.Meta.Coverage = append(snap.Meta.Coverage, cov)
		count(len(items))
	}
	snap.Meta.FinishedAt = time.Now().UTC()
	return snap, nil
}

func (e *Engine) packages(ctx context.Context, cov *Coverage) ([]Item, error) {
	pkgs, bad, err := e.Host.Packages(ctx)
	if err != nil {
		return nil, err
	}
	if bad > 0 {
		cov.Status, cov.Truncated, cov.IssueTotal = Partial, true, bad
		cov.Reason = fmt.Sprintf("%d package entries could not be read", bad)
	}
	out := make([]Item, len(pkgs))
	for i, p := range pkgs {
		out[i] = Item{Key: p.Name + ":" + p.Architecture, State: Present, Attrs: map[string]string{"name": sanitize.Terminal(p.Name),
			"version": sanitize.Terminal(p.Version), "architecture": sanitize.Terminal(p.Architecture), "status": sanitize.Terminal(p.Status)}}
	}
	return out, nil
}

func (e *Engine) services(ctx context.Context, cov *Coverage) ([]Item, error) {
	var out []Item
	var errs []error
	for _, user := range []bool{false, true} {
		prefix := "system:"
		if user {
			prefix = "user:"
		}
		units, err := e.Host.Units(ctx, user)
		if err != nil {
			errs = append(errs, err)
			cov.Status, cov.Missing = Partial, append(cov.Missing, prefix)
			cov.IssueTotal++
			cov.Issues = append(cov.Issues, Issue{Path(prefix + "manager"), platform.Reason(err)})
			continue
		}
		for _, u := range units {
			a := map[string]string{"load": u.Load, "active": u.Active, "sub": u.Sub, "enabled": u.Enabled}
			for k, v := range a {
				if a[k] = sanitize.Terminal(v); v == "" {
					delete(a, k)
				}
			}
			out = append(out, Item{Key: prefix + u.Name, State: Present, Attrs: a})
		}
	}
	if len(errs) == 2 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

func (e *Engine) sockets(ctx context.Context, cov *Coverage) ([]Item, error) {
	list, bad, err := e.Host.Sockets(ctx)
	if err != nil {
		return nil, err
	}
	if bad > 0 {
		cov.Status, cov.Truncated, cov.IssueTotal = Partial, true, bad
	}
	low, high := e.Host.EphemeralPorts()
	out := make([]Item, len(list))
	for i, s := range list {
		scope := "specific_address"
		switch {
		case s.Address.Unmap().IsLoopback():
			scope = "loopback"
		case s.Address.IsUnspecified():
			scope = "all_addresses"
		}
		a := map[string]string{"protocol": s.Protocol, "address": s.Address.String(), "port": strconv.Itoa(s.Port), "scope": scope, "uid": strconv.Itoa(s.UID)}
		if s.Process != "" {
			a["process"] = sanitize.Terminal(s.Process)
		}
		if s.Protocol == "udp" && s.Port >= low && s.Port <= high {
			a["ephemeral"] = "true"
		}
		out[i] = Item{Key: s.Protocol + " " + net.JoinHostPort(s.Address.String(), strconv.Itoa(s.Port)), State: Present, Attrs: a}
	}
	return out, nil
}

// Cover answers whether a snapshot can prove that an object is absent.
type Cover struct {
	meta    Meta
	files   fileCover
	config  fileCover
	targets map[string]Target
}

type fileCover struct {
	roots  []RootInfo
	cov    Coverage
	issues map[string]string
}

func newFileCover(roots []RootInfo, cov Coverage) fileCover {
	c := fileCover{roots, cov, map[string]string{}}
	for _, i := range cov.Issues {
		c.issues[string(i.Path)] = i.Reason
	}
	return c
}

// NewCover indexes a snapshot's coverage.
func NewCover(m Meta) *Cover {
	c := &Cover{meta: m, files: newFileCover(m.Roots, m.For(Filesystem)), config: newFileCover(m.ConfigRoots, m.For(Config)), targets: map[string]Target{}}
	for _, t := range m.Scope.Targets {
		c.targets[string(t.Path)] = t
	}
	return c
}

// File reports whether the absence of p from the filesystem component is
// evidence that p did not exist, and otherwise why not.
func (c *Cover) File(p string) (bool, string) {
	ok, why, _ := c.FileAt(p)
	return ok, why
}

// FileAt is File, and also returns the path that blocks the conclusion when
// there is a single one.
func (c *Cover) FileAt(p string) (ok bool, why, at string) {
	p = Canonical(p, c.meta.Aliases)
	t, isTarget := c.targets[p]
	ok, why, at = c.files.covers(p, c.meta.Scope.Exclude)
	if ok || !isTarget {
		return ok, why, at
	}
	ok, why = c.target(t, why)
	return ok, why, p
}

func (c *Cover) target(t Target, why string) (bool, string) {
	p := string(t.Path)
	switch t.Status {
	case TargetAccepted:
		if c.files.cov.Status == Unavailable || c.files.cov.Status == Skipped {
			return false, "unavailable"
		}
		if r := c.files.issues[p]; r != "" {
			return false, r
		}
		if c.files.cov.Truncated {
			return false, "truncated"
		}
		return true, ""
	case TargetUnapproved:
		return false, "not_authorized"
	case TargetProtected:
		return false, "excluded"
	}
	return false, why
}

// ConfigFile is File for the configuration component.
func (c *Cover) ConfigFile(p string) (ok bool, why, at string) {
	return c.config.covers(Canonical(p, c.meta.Aliases), c.meta.Scope.Exclude)
}

// Subtree reports whether everything below the directory p was visible, so that
// a missing difference below it means something.
func (c *Cover) Subtree(p string) bool {
	p = Canonical(p, c.meta.Aliases)
	return c.files.subtree(p) || c.config.subtree(p)
}

func (c fileCover) subtree(p string) bool {
	if c.cov.Status == Unavailable || c.cov.Status == Skipped || c.cov.Truncated || !slices.ContainsFunc(c.roots, func(r RootInfo) bool { return Under(p, string(r.Path)) }) {
		return false
	}
	for q := range c.issues {
		if Under(q, p) || Under(p, q) {
			return false
		}
	}
	return true
}

func (c fileCover) covers(p string, exclude []Path) (ok bool, why, at string) {
	switch {
	case c.cov.Status == Unavailable:
		return false, "unavailable", ""
	case c.cov.Status == Skipped:
		return false, "not_collected", ""
	case Protect(p) == Excluded || slices.ContainsFunc(exclude, func(x Path) bool { return Under(p, string(x)) }):
		return false, "excluded", ""
	}
	root := slices.IndexFunc(c.roots, func(r RootInfo) bool { return Under(p, string(r.Path)) })
	if root < 0 {
		return false, "outside_scope", ""
	}
	for q := p; ; q = q[:strings.LastIndexByte(q, '/')] {
		if r := c.issues[q]; r != "" {
			return false, r, q
		}
		if len(q) <= len(c.roots[root].Path) || !strings.Contains(q[1:], "/") {
			break
		}
	}
	if c.cov.Truncated {
		return false, "truncated", ""
	}
	return true, "", ""
}

// Other reports whether a non-file component can prove the absence of key.
func (c *Cover) Other(comp Component, key string) (bool, string) {
	cov := c.meta.For(comp)
	switch {
	case cov.Status == Unavailable:
		return false, "unavailable"
	case cov.Status == Skipped:
		return false, "not_collected"
	case cov.Truncated:
		return false, "truncated"
	case slices.ContainsFunc(cov.Missing, func(m string) bool { return strings.HasPrefix(key, m) }):
		return false, "unavailable"
	}
	return true, ""
}

// RootOf returns the collected root holding p.
func (m Meta) RootOf(p string) (RootInfo, bool) {
	p = Canonical(p, m.Aliases)
	for _, r := range m.Roots {
		if Under(p, string(r.Path)) {
			return r, true
		}
	}
	return RootInfo{}, false
}
