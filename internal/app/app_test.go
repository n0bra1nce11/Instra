package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/config"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/packages/debtest"
	"github.com/n0bra1nce11/instra/internal/platform"
	"github.com/n0bra1nce11/instra/internal/rules"
	"github.com/n0bra1nce11/instra/internal/snapshot"
	"github.com/n0bra1nce11/instra/internal/storage"
)

var ctx = context.Background()

type host struct {
	home string
	pkgs []platform.DpkgPackage
}

func (h *host) Identity() (platform.Identity, error) {
	return platform.Identity{HostID: "fixture", Hostname: "secret-host", OS: "Fixture Linux", Kernel: "1.0", UID: os.Geteuid(), User: "secretuser", Home: h.home}, nil
}
func (h *host) RootAliases() map[string]string { return map[string]string{"/bin": "/usr/bin"} }
func (h *host) Packages(context.Context) ([]platform.DpkgPackage, int, error) {
	return h.pkgs, 0, nil
}
func (h *host) Units(context.Context, bool) ([]platform.Unit, error) {
	return []platform.Unit{{Name: "a.service", Active: "active", Enabled: "enabled"}}, nil
}
func (h *host) Sockets(context.Context) ([]platform.Socket, int, error) {
	return []platform.Socket{{Protocol: "tcp", Address: netip.MustParseAddr("127.0.0.1"), Port: 1}}, 0, nil
}
func (h *host) EphemeralPorts() (int, int) { return 32768, 60999 }

func setup(t *testing.T) (*App, *host, string) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(ctx, filepath.Join(dir, "state"), storage.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	h := &host{home: filepath.Join(dir, "home")}
	cfg := config.Default()
	cfg.Snapshot.Roots = []string{root}
	cfg.Snapshot.Components = []string{"filesystem", "packages", "services", "sockets"} // "config" would read the real /etc
	a, err := New(cfg, store, h, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return a, h, root
}

func artifact(t *testing.T, name string, data []byte) *os.File {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenArtifact(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func inspect(t *testing.T, a *App, name string, data []byte) assessment.Assessment {
	t.Helper()
	r, err := a.Inspect(ctx, name, artifact(t, "x", data), InspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func write(t *testing.T, p, body string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInspectScript(t *testing.T) {
	a, _, _ := setup(t)
	r := inspect(t, a, "/x/../inst\x1b[31mall.sh", []byte("#!/bin/sh\nsudo cp a /etc/a\nexport TOKEN=supersecretvalue123\n"))
	if r.ID != "assessment-001" || r.Kind != assessment.Script || r.Script == nil || r.Artifact.SHA256 == "" || len(r.Findings) == 0 || r.EvidenceTotal == 0 || r.System.OS != "Fixture Linux" {
		t.Errorf("%+v", r)
	}
	if strings.ContainsAny(r.Title, "\x1b/") {
		t.Errorf("title %q", r.Title)
	}
	stored, err := a.Store.Assessment(ctx, r.ID)
	if err != nil || len(stored.Evidence) != len(r.Evidence) {
		t.Error(err)
	}
}

func TestInspectPackageByContent(t *testing.T) {
	a, _, _ := setup(t)
	r := inspect(t, a, "looks-like.sh", debtest.Build(debtest.Demo()))
	if r.Kind != assessment.Package || r.Package.Name != "demo" || len(r.Package.Files) == 0 || r.Artifact.SHA256 != r.Package.SHA256 {
		t.Errorf("%+v", r.Artifact)
	}
}

func TestIncompleteInspection(t *testing.T) {
	a, _, _ := setup(t)
	for name, src := range map[string]string{"syntax": "rm /etc/x\nif then (\n", "unsupported": "#!/usr/bin/python3\nprint(1)\n"} {
		if r := inspect(t, a, name, []byte(src)); !r.Incomplete || len(r.Reasons) == 0 {
			t.Errorf("%s must be reported as incomplete", name)
		}
	}
	if r := inspect(t, a, "ok", []byte("true\n")); r.Incomplete || !strings.Contains(r.Summary, "does not show") {
		t.Errorf("%+v", r)
	}
	for _, data := range [][]byte{{}, {0x7f, 'E', 'L', 'F', 0, 1, 2}, []byte("!<arch>\nbroken")} {
		if _, err := a.Inspect(ctx, "x", artifact(t, "x", data), InspectOptions{}); err == nil {
			t.Errorf("%q accepted", data)
		}
	}
}

func TestOpenArtifactRefusesSpecialFiles(t *testing.T) {
	if _, err := OpenArtifact(t.TempDir()); err == nil {
		t.Error("directory accepted")
	}
	if _, err := OpenArtifact("/dev/null"); err == nil {
		t.Error("device accepted")
	}
}

// TestWorkflow is the documented workflow: inspect, snapshot, change, snapshot,
// compare. The "installation" is done by the test itself.
func TestWorkflow(t *testing.T) {
	a, h, root := setup(t)
	write(t, root+"/kept", "1")
	write(t, root+"/surprise", "1")
	src := "#!/bin/sh\necho hi > " + root + "/created\nrm " + root + "/kept\necho x > " + root + "/never\necho x > /srv/private/x\ncurl https://example.test/a -o " + root + "/dl\n"
	art := inspect(t, a, "install.sh", []byte(src))
	before, err := a.CreateSnapshot(ctx, SnapshotOptions{Name: "before", For: art.ID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[snapshot.TargetStatus]int{}
	for _, x := range before.Scope.Targets {
		statuses[x.Status]++
	}
	if statuses[snapshot.TargetUnapproved] != 1 || statuses[snapshot.TargetAccepted] < 4 || before.Scope.TargetsFor != art.ID {
		t.Errorf("%v", before.Scope.Targets)
	}
	write(t, root+"/created", "hi")
	os.Remove(root + "/kept")
	write(t, root+"/surprise", "2 changed")
	h.pkgs = []platform.DpkgPackage{{Name: "p", Version: "1", Architecture: "all", Status: "install ok installed"}}
	if _, err := a.CreateSnapshot(ctx, SnapshotOptions{Name: "after", For: art.ID}, nil); err != nil {
		t.Fatal(err)
	}
	r, err := a.Compare(ctx, "before", "after", CompareOptions{Against: art.ID})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range r.Evidence {
		if o := e.Attr("outcome"); o != "" {
			out[o+" "+strings.TrimPrefix(e.Subject.Value, root)] = e.ID
		}
	}
	for _, want := range []string{"consistent /created", "consistent /kept", "not_observed /never", "unmatched /surprise", "unmatched p:all", "incompatible_scope /srv/private/x"} {
		if out[want] == "" {
			t.Errorf("missing %q in %v", want, out)
		}
	}
	ids := map[string]bool{}
	for _, e := range r.Evidence {
		ids[e.ID] = true
	}
	for _, e := range r.Evidence {
		if e.Class == evidence.Correlated {
			for _, id := range e.Related {
				if !ids[id] {
					t.Errorf("%s refers to evidence that is not in the assessment", e.ID)
				}
			}
		}
	}
	if r.Kind != assessment.Comparison || r.Comparison.Against != art.ID || r.Artifact.SHA256 != art.Artifact.SHA256 || r.Comparison.Outcomes["consistent"] != 2 || r.Incomplete {
		t.Errorf("%+v %v", r.Comparison, r.Reasons)
	}
	if _, err := a.Store.Assessment(ctx, r.ID); err != nil {
		t.Error(err)
	}
	if _, err := a.Compare(ctx, "before", "after", CompareOptions{Against: r.ID}); err == nil {
		t.Error("a comparison is not an artifact")
	}
}

func TestPackageCorrelationUsesInventory(t *testing.T) {
	a, _, root := setup(t)
	spec := debtest.Demo()
	spec.Files = nil
	for _, n := range []string{"one", "two"} {
		spec.Files = append(spec.Files, debtest.Entry{Name: "." + root + "/" + n, Body: n, Mode: 0o644})
	}
	art := inspect(t, a, "x.deb", debtest.Build(spec))
	for _, name := range []string{"a", "b"} {
		if _, err := a.CreateSnapshot(ctx, SnapshotOptions{Name: name, For: art.ID}, nil); err != nil {
			t.Fatal(err)
		}
		write(t, root+"/one", "one")
		write(t, root+"/two", "tampered")
	}
	r, err := a.Compare(ctx, "a", "b", CompareOptions{Against: art.ID, NoSave: true})
	if err != nil || r.ID != "" {
		t.Fatal(err)
	}
	if r.Comparison.Outcomes["consistent"] != 1 || r.Comparison.Outcomes["conflicting"] != 1 {
		t.Errorf("%v", r.Comparison.Outcomes)
	}
	if !slices.ContainsFunc(r.Findings, func(f rules.Finding) bool { return f.RuleID == "INS-MATCH-002" }) {
		t.Error("a file that differs from the package must be a finding")
	}
}

func TestPreviewDoesNotTouchFiles(t *testing.T) {
	a, _, root := setup(t)
	art := inspect(t, a, "s", []byte("echo > "+root+"/x\necho > /etc/shadow\necho > ~/.ssh/authorized_keys\necho > ~/notes\n"))
	s, err := a.Scope(ctx, SnapshotOptions{For: art.ID})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]snapshot.TargetStatus{}
	for _, x := range s.Targets {
		got[filepath.Base(string(x.Path))] = x.Status
		if x.Hash && x.Path == "/etc/shadow" {
			t.Error("shadow would be opened")
		}
	}
	if got["x"] != snapshot.TargetAccepted || got["notes"] != snapshot.TargetUnapproved || got["authorized_keys"] != snapshot.TargetUnapproved {
		t.Errorf("%v", got)
	}
	s, _ = a.Scope(ctx, SnapshotOptions{For: art.ID, Approve: []string{"~/notes"}})
	for _, x := range s.Targets {
		if filepath.Base(string(x.Path)) == "notes" && x.Status != snapshot.TargetAccepted {
			t.Error("approval ignored")
		}
	}
}

func TestSnapshotCancellation(t *testing.T) {
	a, _, root := setup(t)
	for i := range 600 {
		write(t, filepath.Join(root, "f"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("y", i/26)), "x")
	}
	c, cancel := context.WithCancel(ctx)
	stop := func(p snapshot.Progress) {
		if p.Done > 0 {
			cancel()
		}
	}
	if _, err := a.CreateSnapshot(c, SnapshotOptions{Name: "x"}, stop); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if l, _, _ := a.Store.ListSnapshots(ctx, 0, 0); len(l) != 0 {
		t.Fatal("a cancelled snapshot was stored")
	}
	c, cancel = context.WithCancel(ctx)
	defer cancel()
	m, err := a.CreateSnapshot(c, SnapshotOptions{Name: "x", KeepPartial: true}, stop)
	if err != nil || m.Status != snapshot.Partial || !m.For(snapshot.Filesystem).Truncated || m.For(snapshot.Packages).Status != snapshot.Unavailable {
		t.Fatalf("%v %+v", err, m.Coverage)
	}
}

func TestDuplicateNameRefusedBeforeCollection(t *testing.T) {
	a, _, _ := setup(t)
	if _, err := a.CreateSnapshot(ctx, SnapshotOptions{Name: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	called := false
	_, err := a.CreateSnapshot(ctx, SnapshotOptions{Name: "x"}, func(snapshot.Progress) { called = true })
	if !errors.Is(err, storage.ErrExists) || called {
		t.Errorf("%v %v", err, called)
	}
}

func TestEvidenceTrimKeepsReferencedItems(t *testing.T) {
	var ev []evidence.Evidence
	for range 50 {
		ev = append(ev, evidence.Evidence{Category: "c"})
	}
	evidence.AssignIDs(ev)
	kept, dropped := trim(ev, []rules.Finding{{EvidenceIDs: []string{ev[49].ID}}}, 10)
	if len(kept) != 11 || dropped != 39 || kept[10].ID != ev[49].ID {
		t.Errorf("%d %d", len(kept), dropped)
	}
}

func TestCustomRules(t *testing.T) {
	a, h, _ := setup(t)
	p := filepath.Join(t.TempDir(), "r.yaml")
	write(t, p, "schema: 1\nrules:\n  - {id: MY-1, version: 1, title: t, category: c, level: info, confidence: high, explanation: e, recommendation: r, false_positives: f, match: {field: category, equals: file.write}}\n")
	a.Config.Rules.Files = []string{p}
	b, err := New(a.Config, a.Store, h, a.Log)
	if err != nil {
		t.Fatal(err)
	}
	if r := inspect(t, b, "x", []byte("echo > /etc/x\n")); !slices.ContainsFunc(r.Findings, func(f rules.Finding) bool { return f.RuleID == "MY-1" }) {
		t.Error("custom rule not used")
	}
	write(t, p, "schema: 9")
	if _, err := New(a.Config, a.Store, h, a.Log); err == nil {
		t.Error("an invalid rule file must not be ignored")
	}
}

func TestDoctor(t *testing.T) {
	a, _, _ := setup(t)
	r := a.Doctor(ctx)
	if !r.OK || len(r.Checks) < 6 {
		t.Errorf("%+v", r)
	}
	var b bytes.Buffer
	for _, c := range r.Checks {
		b.WriteString(c.Name + c.Detail)
	}
	if strings.Contains(b.String(), "is safe") {
		t.Error("wording")
	}
}

func TestActiveStateDirectoryIsNotRecorded(t *testing.T) {
	a, _, _ := setup(t)
	parent := filepath.Dir(a.Store.Dir())
	o := SnapshotOptions{Roots: []string{parent}, Components: []string{"filesystem"}}
	for _, n := range []string{"one", "two"} {
		o.Name = n
		if _, err := a.CreateSnapshot(ctx, o, nil); err != nil {
			t.Fatal(err)
		}
	}
	r, err := a.Compare(ctx, "one", "two", CompareOptions{})
	if err != nil || len(r.Comparison.Changes) != 0 {
		t.Errorf("%v %v", r.Comparison.Changes, err)
	}
}
