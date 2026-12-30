package diff

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"math/rand"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

type attrs = map[string]string

func side(id string, items map[snapshot.Component][]snapshot.Item, change func(*snapshot.Meta)) Side {
	m := snapshot.Meta{ID: id, Name: id, Status: snapshot.Complete, CreatedAt: time.Unix(1700000000, 0), Host: snapshot.HostInfo{HostID: "h", UID: 1000, Home: "/home/me"},
		Roots:       []snapshot.RootInfo{{Path: "/etc", Present: true, FSType: "ext", FSID: "1"}, {Path: "/opt", Present: true, FSType: "ext", FSID: "1"}},
		ConfigRoots: []snapshot.RootInfo{{Path: "/etc/apt", Present: true}, {Path: "/home/me/.bashrc", Present: true}}}
	for _, c := range snapshot.AllComponents {
		m.Coverage = append(m.Coverage, snapshot.Coverage{Component: c, Status: snapshot.Complete})
	}
	if change != nil {
		change(&m)
	}
	return Side{Meta: m, Items: func(c snapshot.Component) iter.Seq2[snapshot.Item, error] {
		return func(yield func(snapshot.Item, error) bool) {
			for _, i := range items[c] {
				if !yield(i, nil) {
					return
				}
			}
		}
	}}
}

func f(key string, kv ...string) snapshot.Item {
	a := attrs{"type": "file", "mode": "0644", "uid": "0", "gid": "0", "size": "1", "mtime": "t1", "sha256": "aa"}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "" {
			delete(a, kv[i])
		} else {
			a[kv[i]] = kv[i+1]
		}
	}
	return snapshot.Item{Key: key, State: snapshot.Present, Attrs: a}
}

type fsItems = map[snapshot.Component][]snapshot.Item

func files(i ...snapshot.Item) fsItems { return fsItems{snapshot.Filesystem: i} }

func compare(t testing.TB, a, b Side) Result {
	t.Helper()
	r, err := Compare(context.Background(), a, b, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Changes {
		if err := c.Evidence.Validate(); err != nil || c.Evidence.ID == "" {
			t.Fatalf("%v %+v", err, c.Evidence)
		}
		if c.Evidence.Class != evidence.Observed && c.Evidence.Class != evidence.Unknown {
			t.Fatalf("comparison produced %s", c.Evidence.Class)
		}
	}
	return r
}

func list(r Result) string {
	var out []string
	for _, c := range r.Changes {
		out = append(out, fmt.Sprintf("%s %s %s", c.Evidence.Class, c.Evidence.Category, c.Evidence.Subject.Value))
	}
	return strings.Join(out, "\n")
}

func expect(t *testing.T, r Result, want ...string) {
	t.Helper()
	got := strings.Split(list(r), "\n")
	if len(want) == 0 {
		want = []string{""}
	}
	if !slices.Equal(got, want) {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestFileChanges(t *testing.T) {
	a := side("a", files(f("/etc/chg"), f("/etc/gone"), f("/etc/link", "type", "symlink", "target", "x", "sha256", ""), f("/etc/mode"), f("/etc/own"), f("/etc/same"), f("/etc/type")), nil)
	b := side("b", files(f("/etc/chg", "sha256", "bb", "size", "2"), f("/etc/link", "type", "symlink", "target", "y", "sha256", ""), f("/etc/mode", "mode", "4755"), f("/etc/new", "mode", "0755"), f("/etc/own", "uid", "7"), f("/etc/same"), f("/etc/type", "type", "directory")), nil)
	r := compare(t, a, b)
	expect(t, r, "OBSERVED file.content /etc/chg", "OBSERVED file.removed /etc/gone", "OBSERVED file.link /etc/link", "OBSERVED file.mode /etc/mode",
		"OBSERVED file.added /etc/new", "OBSERVED file.owner /etc/own", "OBSERVED file.type /etc/type")
	e := r.Changes[0].Evidence
	if e.Before["sha256"] != "aa" || e.After["sha256"] != "bb" || !slices.Equal(e.Source.Snapshots, []string{"a", "b"}) || e.ObservedAt == nil {
		t.Errorf("%+v", e)
	}
	if r.Changes[3].Evidence.Attributes["special"] != "setuid" || r.Changes[4].Evidence.Attributes["executable"] != "true" {
		t.Errorf("%v %v", r.Changes[3].Evidence.Attributes, r.Changes[4].Evidence.Attributes)
	}
}

func TestSelfCompareAndMtimeOnly(t *testing.T) {
	a := side("a", files(f("/etc/x"), f("/etc/y")), nil)
	expect(t, compare(t, a, a))
	expect(t, compare(t, a, side("b", files(f("/etc/x", "mtime", "t2"), f("/etc/y")), nil)))
}

func TestMissingHashIsUnknown(t *testing.T) {
	a := side("a", files(f("/etc/a", "sha256", "", "hash", "denied"), f("/etc/b", "sha256", "", "hash", "too_large"), f("/etc/c")), nil)
	b := side("b", files(f("/etc/a", "sha256", "", "hash", "denied"), f("/etc/b", "sha256", "", "hash", "too_large", "mtime", "t2"), f("/etc/c", "sha256", "", "hash", "budget", "size", "9")), nil)
	r := compare(t, a, b)
	expect(t, r, "UNKNOWN file.content /etc/b", "UNKNOWN file.content /etc/c")
	if !r.NotCompared["/etc/a"] || r.NotComparedCount != 3 {
		t.Errorf("unverified content must be counted: %v %d", r.NotCompared, r.NotComparedCount)
	}
}

func TestUnstableIsUnknown(t *testing.T) {
	expect(t, compare(t, side("a", files(f("/etc/a")), nil), side("b", files(f("/etc/a", "sha256", "", "hash", "unstable")), nil)), "UNKNOWN file.content /etc/a")
}

func TestMetadataOnlyChange(t *testing.T) {
	r := compare(t, side("a", files(f("/etc/shadow", "sha256", "", "hash", "protected")), nil),
		side("b", files(f("/etc/shadow", "sha256", "", "hash", "protected", "mtime", "t2"), f("/etc/sudoers.d/x", "sha256", "", "hash", "protected")), nil))
	expect(t, r, "UNKNOWN file.content /etc/shadow", "OBSERVED file.added /etc/sudoers.d/x")
}

func TestAbsentTargetThenPresentIsAdded(t *testing.T) {
	tg := func(m *snapshot.Meta) {
		m.Scope.Targets = []snapshot.Target{{Path: "/usr/share/x", Status: snapshot.TargetAccepted}}
	}
	gone := snapshot.Item{Key: "/usr/share/x", State: snapshot.Absent}
	a, b := side("a", files(gone), tg), side("b", files(f("/usr/share/x")), tg)
	expect(t, compare(t, a, b), "OBSERVED file.added /usr/share/x")
	expect(t, compare(t, b, a), "OBSERVED file.removed /usr/share/x")
	expect(t, compare(t, a, a))
}

func TestUnavailableIsNotRemoved(t *testing.T) {
	items := fsItems{snapshot.Filesystem: {f("/etc/x")}, snapshot.Packages: {{Key: "p:all", State: snapshot.Present, Attrs: attrs{"version": "1"}}}, snapshot.Sockets: {{Key: "tcp 0.0.0.0:1", State: snapshot.Present}}}
	down := func(m *snapshot.Meta) {
		for i := range m.Coverage {
			m.Coverage[i].Status, m.Coverage[i].Reason = snapshot.Unavailable, "denied"
		}
	}
	r := compare(t, side("a", items, nil), side("b", nil, down))
	for _, c := range r.Changes {
		if c.Evidence.Class != evidence.Unknown || c.Evidence.Category != "component.unavailable" {
			t.Errorf("%s %s", c.Evidence.Class, c.Evidence.Category)
		}
	}
	if len(r.Changes) != 5 || !r.Incomplete {
		t.Errorf("%d changes, incomplete=%v", len(r.Changes), r.Incomplete)
	}
}

func TestDeniedDirectoryIsUnknown(t *testing.T) {
	denied := func(m *snapshot.Meta) {
		m.Coverage[0].Issues = []snapshot.Issue{{Path: "/etc/priv", Reason: "denied"}}
	}
	a := side("a", files(f("/etc/priv/a"), f("/etc/priv/b"), f("/etc/z")), nil)
	r := compare(t, a, side("b", nil, denied))
	expect(t, r, "UNKNOWN coverage.changed /etc/priv", "OBSERVED file.removed /etc/z")
	if r.Changes[0].Evidence.Attributes["objects"] != "2" || r.Changes[0].Evidence.Attributes["reason"] != "denied" || !r.Incomplete {
		t.Errorf("%+v incomplete=%v", r.Changes[0].Evidence, r.Incomplete)
	}
	expect(t, compare(t, side("a", nil, denied), a), "UNKNOWN coverage.changed /etc/priv", "OBSERVED file.added /etc/z")
	same := compare(t, side("a", nil, denied), side("b", nil, denied))
	if expect(t, same, "UNKNOWN coverage.limited filesystem"); same.Incomplete {
		t.Error("equal denials are reported in coverage, not as incomplete comparison")
	}
}

func TestScopeChange(t *testing.T) {
	noOpt := func(m *snapshot.Meta) { m.Roots = m.Roots[:1] }
	r := compare(t, side("a", files(f("/opt/a"), f("/opt/b")), nil), side("b", nil, noOpt))
	expect(t, r, "UNKNOWN coverage.changed /opt")
	if r.Changes[0].Evidence.Attributes["reason"] != "outside_scope" {
		t.Errorf("%+v", r.Changes[0].Evidence)
	}
}

func TestTruncatedCoverageBlocksAbsence(t *testing.T) {
	cut := func(m *snapshot.Meta) {
		for i := range m.Coverage {
			m.Coverage[i].Truncated, m.Coverage[i].LimitsHit = true, []string{"entries"}
		}
	}
	items := fsItems{snapshot.Filesystem: {f("/etc/x")}, snapshot.Packages: {{Key: "p:all", State: snapshot.Present, Attrs: attrs{"version": "1"}}}}
	for _, r := range []Result{compare(t, side("a", items, nil), side("b", nil, cut)), compare(t, side("a", nil, cut), side("b", items, nil))} {
		for _, c := range r.Changes {
			if c.Evidence.Class != evidence.Unknown {
				t.Errorf("claimed %s %s", c.Evidence.Category, c.Evidence.Subject.Value)
			}
		}
		if !r.Incomplete {
			t.Error("truncation must mark the comparison incomplete")
		}
	}
}

func TestFilesystemReplaced(t *testing.T) {
	other := func(m *snapshot.Meta) { m.Roots[1].FSID = "2" }
	r := compare(t, side("a", files(f("/etc/a"), f("/opt/a"), f("/opt/b")), nil), side("b", files(f("/etc/a"), f("/opt/c")), other))
	expect(t, r, "UNKNOWN filesystem.replaced /opt")
}

func TestDifferentUserAndHost(t *testing.T) {
	a := side("a", files(f("/etc/x")), nil)
	for _, ch := range []func(*snapshot.Meta){func(m *snapshot.Meta) { m.Host.HostID = "z" }, func(m *snapshot.Meta) { m.Host.UID = 5 }, func(m *snapshot.Meta) { m.Host.Home = "/x" }} {
		b := side("b", files(f("/etc/x", "sha256", "bb")), ch)
		if _, err := Compare(context.Background(), a, b, Options{}); !errors.Is(err, ErrIncompatible) {
			t.Errorf("got %v", err)
		}
		r, err := Compare(context.Background(), a, b, Options{AllowIncompatible: true})
		if err != nil || r.Changes[0].Evidence.Confidence != evidence.Low || !strings.Contains(strings.Join(r.Limitations, " "), "different") {
			t.Errorf("%v %+v", err, r)
		}
	}
}

func TestPackageServiceSocketChanges(t *testing.T) {
	it := func(k string, a attrs) snapshot.Item {
		return snapshot.Item{Key: k, State: snapshot.Present, Attrs: a}
	}
	ok := "install ok installed"
	a := side("a", fsItems{snapshot.Packages: {it("gone:all", attrs{"version": "1", "status": ok}), it("rc:all", attrs{"version": "1", "status": ok}), it("up:amd64", attrs{"version": "1", "status": ok})},
		snapshot.Services: {it("system:s.service", attrs{"active": "active", "sub": "running", "enabled": "enabled"}), it("user:u.service", nil)},
		snapshot.Sockets:  {it("tcp 127.0.0.1:1", attrs{"scope": "loopback"})}}, nil)
	b := side("b", fsItems{snapshot.Packages: {it("new:all", attrs{"version": "3", "status": ok}), it("rc:all", attrs{"version": "1", "status": "deinstall ok config-files"}), it("up:amd64", attrs{"version": "2", "status": ok})},
		snapshot.Services: {it("system:n.service", attrs{"enabled": "enabled"}), it("system:s.service", attrs{"active": "inactive", "sub": "dead", "enabled": "disabled"})},
		snapshot.Sockets:  {it("tcp 0.0.0.0:2", attrs{"scope": "all_addresses"})}}, func(m *snapshot.Meta) { m.Coverage[2].Missing = []string{"user:"} })
	r := compare(t, a, b)
	expect(t, r, "OBSERVED package.removed gone:all", "OBSERVED package.added new:all", "OBSERVED package.status rc:all", "OBSERVED package.version up:amd64",
		"OBSERVED service.added system:n.service", "OBSERVED service.state system:s.service", "UNKNOWN coverage.changed user:",
		"OBSERVED socket.added tcp 0.0.0.0:2", "OBSERVED socket.removed tcp 127.0.0.1:1")
	for _, c := range r.Changes {
		if c.Evidence.Category == "socket.added" && !strings.Contains(strings.Join(c.Evidence.Limitations, " "), "reach") {
			t.Error("must not suggest confirmed reachability")
		}
	}
}

func TestConfigChangesNotDuplicated(t *testing.T) {
	mk := func(sha string) fsItems {
		return fsItems{snapshot.Filesystem: {f("/etc/apt/x", "sha256", sha)}, snapshot.Config: {f("/etc/apt/x", "sha256", sha), f("/home/me/.bashrc", "sha256", sha)}}
	}
	expect(t, compare(t, side("a", mk("aa"), nil), side("b", mk("bb"), nil)), "OBSERVED file.content /etc/apt/x", "OBSERVED config.content /home/me/.bashrc")
}

func TestDeterministic(t *testing.T) {
	var a, b []snapshot.Item
	for i := range 200 {
		a = append(a, f(fmt.Sprintf("/etc/%03d", i)))
		b = append(b, f(fmt.Sprintf("/etc/%03d", i+50), "mode", "0600"))
	}
	want, _ := json.Marshal(compare(t, side("a", files(a...), nil), side("b", files(b...), nil)).Changes)
	for range 5 {
		rand.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] })
		sorted := slices.Clone(a)
		slices.SortFunc(sorted, func(x, y snapshot.Item) int { return strings.Compare(x.Key, y.Key) })
		got, _ := json.Marshal(compare(t, side("a", files(sorted...), nil), side("b", files(b...), nil)).Changes)
		if string(got) != string(want) {
			t.Fatal("output differs between runs")
		}
	}
	if _, err := Compare(context.Background(), side("a", files(f("/etc/b"), f("/etc/a")), nil), side("b", nil, nil), Options{}); err == nil {
		t.Error("unsorted input must be rejected, not silently misread")
	}
}

func TestLargeCompareMemory(t *testing.T) {
	n := 200_000
	if testing.Short() {
		n = 20_000
	}
	big := func(id string) Side {
		s := side(id, nil, nil)
		s.Items = func(c snapshot.Component) iter.Seq2[snapshot.Item, error] {
			return func(yield func(snapshot.Item, error) bool) {
				for i := range n {
					if c != snapshot.Filesystem || !yield(f(fmt.Sprintf("/etc/%07d", i)), nil) {
						return
					}
				}
			}
		}
		return s
	}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	r := compare(t, big("a"), big("b"))
	runtime.GC()
	runtime.ReadMemStats(&m1)
	if len(r.Changes) != 0 || m1.HeapAlloc > m0.HeapAlloc+8<<20 {
		t.Fatalf("%d changes, heap grew %d KiB", len(r.Changes), (int64(m1.HeapAlloc)-int64(m0.HeapAlloc))>>10)
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Compare(ctx, side("a", files(f("/etc/x")), nil), side("b", nil, nil), Options{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestUnreadableLinkTargetIsUnknown(t *testing.T) {
	l := func(kv ...string) snapshot.Item {
		return f("/etc/l", append([]string{"type", "symlink", "sha256", ""}, kv...)...)
	}
	expect(t, compare(t, side("a", files(l("target", "/x")), nil), side("b", files(l("target_status", "denied")), nil)), "UNKNOWN file.link /etc/l")
	expect(t, compare(t, side("a", files(l("target_status", "denied")), nil), side("b", files(l("target_status", "denied")), nil)), "UNKNOWN file.link /etc/l")
}

func TestUnstableFileSaysSo(t *testing.T) {
	r := compare(t, side("a", files(f("/etc/a")), nil), side("b", files(f("/etc/a", "sha256", "", "hash", "unstable")), nil))
	if e := r.Changes[0].Evidence; e.Attributes["reason"] != "unstable" || !strings.Contains(e.Explanation, "changing while it was read") {
		t.Errorf("%+v", e)
	}
}
