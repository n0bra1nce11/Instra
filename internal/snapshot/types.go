// Package snapshot records selected system state without changing it.
package snapshot

import (
	"fmt"
	"slices"
	"time"

	"github.com/n0bra1nce11/instra/internal/platform"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

// Path holds raw path bytes. Its JSON form is the reversible escaped text, which
// is not redacted: only a snapshot's own stored document may contain it. Use
// Public before metadata goes anywhere else.
type Path string

// MarshalText implements encoding.TextMarshaler.
func (p Path) MarshalText() ([]byte, error) { return []byte(sanitize.EncodePath([]byte(p))), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (p *Path) UnmarshalText(b []byte) error {
	raw, err := sanitize.DecodePath(string(b))
	*p = Path(raw)
	return err
}

// String returns the redacted, display-safe form.
func (p Path) String() string { s, _ := sanitize.Path(string(p)); return s }

// Public returns the path with recognisable secrets replaced.
func (p Path) Public() Path {
	text, redacted := sanitize.Path(string(p))
	if !redacted {
		return p
	}
	if raw, err := sanitize.DecodePath(text); err == nil {
		return Path(raw)
	}
	return Path(text)
}

func public(in []Path) []Path {
	out := slices.Clone(in)
	for i := range out {
		out[i] = out[i].Public()
	}
	return out
}

// Public returns a copy without recognisable secrets, for output and for
// storage outside the snapshot itself.
func (s Scope) Public() Scope {
	s.Roots, s.Exclude, s.Targets = public(s.Roots), public(s.Exclude), slices.Clone(s.Targets)
	for i := range s.Targets {
		s.Targets[i].Path = s.Targets[i].Path.Public()
	}
	return s
}

// Public returns a copy without recognisable secrets, like Scope.Public.
func (m Meta) Public() Meta {
	m.Scope, m.Host.Home = m.Scope.Public(), m.Host.Home.Public()
	m.Roots, m.ConfigRoots, m.Coverage = slices.Clone(m.Roots), slices.Clone(m.ConfigRoots), slices.Clone(m.Coverage)
	for _, l := range [][]RootInfo{m.Roots, m.ConfigRoots} {
		for i := range l {
			l[i].Path = l[i].Path.Public()
		}
	}
	for i := range m.Coverage {
		c := &m.Coverage[i]
		c.Issues, c.Missing = slices.Clone(c.Issues), slices.Clone(c.Missing)
		for k := range c.Issues {
			c.Issues[k].Path = c.Issues[k].Path.Public()
		}
		for k := range c.Missing {
			c.Missing[k] = string(Path(c.Missing[k]).Public())
		}
	}
	return m
}

// Component is one independently collected part of a snapshot.
type Component string

// Components, in output order.
const (
	Filesystem Component = "filesystem"
	Packages   Component = "packages"
	Services   Component = "services"
	Sockets    Component = "sockets"
	Config     Component = "config"
)

// AllComponents lists every component in output order.
var AllComponents = []Component{Filesystem, Packages, Services, Sockets, Config}

// Status says how much of a component was collected.
type Status string

// Collection outcomes.
const (
	Complete    Status = "complete"
	Partial     Status = "partial"
	Unavailable Status = "unavailable"
	Skipped     Status = "skipped"
)

// Item states.
const (
	Present = "present"
	Absent  = "absent" // a target that was looked for and does not exist
)

// Item is one recorded object. Key holds raw bytes for paths.
type Item struct {
	Key   string            `json:"key"`
	State string            `json:"state"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

// Issue records something that was not collected, and why.
type Issue struct {
	Path   Path   `json:"path"`
	Reason string `json:"reason"`
}

// Coverage describes what a component's data can and cannot show.
type Coverage struct {
	Component  Component `json:"component"`
	Status     Status    `json:"status"`
	Reason     string    `json:"reason,omitempty"`
	Count      int       `json:"count"`
	Issues     []Issue   `json:"issues,omitempty"`
	IssueTotal int       `json:"issue_total"`
	Truncated  bool      `json:"truncated"` // absence cannot be concluded anywhere
	LimitsHit  []string  `json:"limits_hit,omitempty"`
	Missing    []string  `json:"missing,omitempty"` // key prefixes with no data
}

// RootInfo identifies the filesystem found at a root.
type RootInfo struct {
	Path    Path   `json:"path"`
	Present bool   `json:"present"`
	FSType  string `json:"fs_type,omitempty"`
	FSID    string `json:"fs_id,omitempty"`
}

// HostInfo is the context a snapshot belongs to.
type HostInfo struct {
	HostID   string `json:"host_id"`
	Hostname string `json:"hostname,omitempty"`
	OS       string `json:"os"`
	Kernel   string `json:"kernel"`
	UID      int    `json:"uid"`
	User     string `json:"user,omitempty"`
	Home     Path   `json:"home"`
}

// Limits bounds collection. Zero values mean defaults.
type Limits struct {
	Entries        int           `json:"entries"`
	Depth          int           `json:"depth"`
	FileHashBytes  int64         `json:"file_hash_bytes"`
	TotalHashBytes int64         `json:"total_hash_bytes"`
	Duration       time.Duration `json:"duration_ns"`
	Workers        int           `json:"workers"`
}

// Scope is what a snapshot is allowed to look at.
type Scope struct {
	Components     []Component `json:"components"`
	Roots          []Path      `json:"roots"`
	Targets        []Target    `json:"targets,omitempty"`
	TargetsFor     string      `json:"targets_for,omitempty"`
	TargetsOmitted int         `json:"targets_omitted,omitempty"`
	HashTargets    bool        `json:"hash_targets,omitempty"`
	Exclude        []Path      `json:"exclude,omitempty"`
	Limits         Limits      `json:"limits"`
}

// Meta describes a snapshot without its items.
type Meta struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	CreatedAt   time.Time         `json:"created_at"`
	FinishedAt  time.Time         `json:"finished_at"`
	AppVersion  string            `json:"app_version"`
	Status      Status            `json:"status"`
	Host        HostInfo          `json:"host"`
	Scope       Scope             `json:"scope"`
	Roots       []RootInfo        `json:"roots"`
	ConfigRoots []RootInfo        `json:"config_roots"`
	Aliases     map[string]string `json:"root_aliases"`
	Coverage    []Coverage        `json:"coverage"`
}

// For returns the coverage of one component.
func (m Meta) For(c Component) Coverage {
	for _, v := range m.Coverage {
		if v.Component == c {
			return v
		}
	}
	return Coverage{Component: c, Status: Skipped, Reason: "not_requested"}
}

// Snapshot is a complete collected snapshot.
type Snapshot struct {
	Meta  Meta
	Items map[Component][]Item // sorted by key
}

// Coverage returns the coverage of one component.
func (s Snapshot) Coverage(c Component) Coverage { return s.Meta.For(c) }

// Progress reports collection activity.
type Progress struct {
	Component Component `json:"component"`
	Done      int       `json:"done"`
}

func hostInfo(id platform.Identity) HostInfo {
	return HostInfo{id.HostID, sanitize.Terminal(id.Hostname), sanitize.Terminal(id.OS), sanitize.Terminal(id.Kernel), id.UID, sanitize.Terminal(id.User), Path(id.Home)}
}

// ParseComponents validates component names.
func ParseComponents(names []string) ([]Component, error) {
	var out []Component
	for _, n := range names {
		if !slices.Contains(AllComponents, Component(n)) {
			return nil, fmt.Errorf("unknown component %q; choose from %v", n, AllComponents)
		}
		out = append(out, Component(n))
	}
	return out, nil
}
