package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/n0bra1nce11/instra/internal/platform"
)

type fakeHost struct {
	home    string
	pkgs    []platform.DpkgPackage
	pkgErr  error
	units   []platform.Unit
	userErr error
	socks   []platform.Socket
	aliases map[string]string
}

func (h fakeHost) Identity() (platform.Identity, error) {
	return platform.Identity{HostID: "h1", OS: "Test Linux", UID: 1000, User: "tester", Home: h.home}, nil
}
func (h fakeHost) RootAliases() map[string]string { return h.aliases }
func (h fakeHost) Packages(context.Context) ([]platform.DpkgPackage, int, error) {
	return h.pkgs, 0, h.pkgErr
}
func (h fakeHost) Units(_ context.Context, user bool) ([]platform.Unit, error) {
	if user {
		return nil, h.userErr
	}
	return h.units, nil
}
func (h fakeHost) Sockets(context.Context) ([]platform.Socket, int, error) { return h.socks, 0, nil }
func (h fakeHost) EphemeralPorts() (int, int)                              { return 32768, 60999 }

func write(t testing.TB, p, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func files(t testing.TB, s Scope) Snapshot {
	t.Helper()
	s.Components = []Component{Filesystem}
	return take(t, fakeHost{home: "/nonexistent"}, s)
}

func take(t testing.TB, h platform.Host, s Scope) Snapshot {
	t.Helper()
	snap, err := (&Engine{Host: h}).Create(context.Background(), "test", s, nil)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func item(s Snapshot, c Component, key string) *Item {
	for i := range s.Items[c] {
		if s.Items[c][i].Key == key {
			return &s.Items[c][i]
		}
	}
	return nil
}

func issue(s Snapshot, c Component, key string) string {
	for _, i := range s.Coverage(c).Issues {
		if string(i.Path) == key {
			return i.Reason
		}
	}
	return ""
}

func TestMetadataAndHash(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/b/file", "abc")
	syscall.Chmod(d+"/b/file", 0o4750)
	os.Symlink("/etc/passwd", d+"/link")
	s := files(t, Scope{Roots: []Path{Path(d)}})
	f := item(s, Filesystem, d+"/b/file")
	if f == nil || f.Attrs["sha256"] != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || f.Attrs["mode"] != "4750" || f.Attrs["size"] != "3" || f.Attrs["type"] != "file" || f.Attrs["uid"] != fmt.Sprint(os.Getuid()) {
		t.Fatalf("%+v", f)
	}
	if l := item(s, Filesystem, d+"/link"); l == nil || l.Attrs["target"] != "/etc/passwd" || l.Attrs["type"] != "symlink" {
		t.Errorf("%+v", l)
	}
	if c := s.Coverage(Filesystem); c.Status != Complete || s.Meta.Status != Complete {
		t.Errorf("%+v", c)
	}
	keys := make([]string, 0)
	for _, i := range s.Items[Filesystem] {
		keys = append(keys, i.Key)
	}
	if !slices.IsSorted(keys) || len(keys) != 4 {
		t.Errorf("keys: %q", keys)
	}
}

func TestSymlinkedDirectoryNotFollowed(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/outside/secret", "x")
	os.MkdirAll(d+"/root", 0o755)
	os.Symlink(d+"/outside", d+"/root/in")
	s := files(t, Scope{Roots: []Path{Path(d + "/root")}})
	if item(s, Filesystem, d+"/root/in/secret") != nil || item(s, Filesystem, d+"/root/in") == nil {
		t.Fatal("followed a link")
	}
	s = files(t, Scope{Roots: []Path{Path(d + "/root/in")}})
	if len(s.Items[Filesystem]) > 1 || issue(s, Filesystem, d+"/root/in") != "symlink" || s.Coverage(Filesystem).Status != Partial {
		t.Fatalf("%+v", s.Coverage(Filesystem))
	}
}

// Threat T8: a directory swapped for a link between listing and opening.
func TestDirectorySwappedForSymlink(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/outside/secret", "x")
	write(t, d+"/root/sub/ok", "x")
	defer setHook(&hookAfterList, func(p string) {
		if p == d+"/root" {
			os.Rename(d+"/root/sub", d+"/root-old")
			os.Symlink(d+"/outside", d+"/root/sub")
		}
	})()
	s := files(t, Scope{Roots: []Path{Path(d + "/root")}})
	for _, i := range s.Items[Filesystem] {
		if strings.Contains(i.Key, "secret") {
			t.Fatal("escaped through a swapped directory")
		}
	}
	if s.Coverage(Filesystem).Status != Partial {
		t.Fatal("the race must be visible in coverage")
	}
}

func setHook(h *func(string), f func(string)) func() {
	old := *h
	*h = f
	return func() { *h = old }
}

func TestUnstableFile(t *testing.T) {
	d := t.TempDir()
	p := write(t, d+"/log", strings.Repeat("a", 1000))
	n := 0
	defer setHook(&hookDuringHash, func(string) {
		n++
		os.WriteFile(p, []byte(strings.Repeat("b", 1000+n)), 0o644)
	})()
	f := item(files(t, Scope{Roots: []Path{Path(d)}}), Filesystem, p)
	if f.Attrs["sha256"] != "" || f.Attrs["hash"] != "unstable" || n != 2 {
		t.Fatalf("%+v after %d reads", f, n)
	}
}

func TestUnstableDirectory(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/sub/a", "x")
	defer setHook(&hookAfterList, func(p string) {
		if p == d+"/sub" {
			write(t, d+"/sub/late", "x")
		}
	})()
	s := files(t, Scope{Roots: []Path{Path(d)}})
	if issue(s, Filesystem, d+"/sub") != "unstable" {
		t.Fatalf("%+v", s.Coverage(Filesystem))
	}
	if ok, _ := NewCover(s.Meta).File(d + "/sub/late"); ok {
		t.Fatal("absence claimed in an unstable directory")
	}
}

func TestSensitivePathsProtected(t *testing.T) {
	d := t.TempDir()
	for p, want := range map[string]Protection{
		"/etc/shadow": MetadataOnly, "/etc/shadow-": MetadataOnly, "/etc/sudoers": MetadataOnly, "/etc/sudoers.d/x": MetadataOnly, "/etc/ssh/ssh_host_rsa_key": MetadataOnly,
		"/home/a/.ssh/authorized_keys": MetadataOnly, "/etc/ssl/private/x": MetadataOnly, "/opt/a/tls.key": MetadataOnly, "/opt/a/x.PEM": MetadataOnly, "/etc/wireguard/wg0.conf": MetadataOnly,
		"/home/a/.gnupg/x": Excluded, "/home/a/.mozilla": Excluded, "/home/a/.config/google-chrome/Default/Cookies": Excluded, "/home/a/.aws/credentials": Excluded,
		"/home/a/.bash_history": Excluded, "/home/a/.local/share/keyrings/x": Excluded, "/root/.password-store/a": Excluded, "/x/db.kdbx": Excluded,
		"/usr/share/keyrings/a.gpg": Open, "/etc/apt/trusted.gpg.d/a.gpg": Open, "/etc/ssl/certs/ca.pem": Open, "/etc/passwd": Open, "/usr/bin/x": Open,
	} {
		if got := Protect(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	key := write(t, d+"/app/server.key", "secret")
	write(t, d+"/.aws/credentials", "secret")
	opened := []string{}
	defer setHook(&hookDuringHash, func(p string) { opened = append(opened, p) })()
	for _, scope := range []Scope{{Roots: []Path{Path(d)}}, {Roots: []Path{Path(d + "/app")}},
		{Roots: []Path{Path(d + "/app")}, HashTargets: true, Targets: []Target{{Path: Path(key), Status: TargetAccepted, Hash: true}, {Path: Path(d + "/.aws/credentials"), Status: TargetAccepted, Hash: true}}}} {
		s := files(t, scope)
		if f := item(s, Filesystem, key); f == nil || f.Attrs["sha256"] != "" || f.Attrs["hash"] != "protected" || f.Attrs["mode"] == "" {
			t.Errorf("%+v", f)
		}
		for _, i := range s.Items[Filesystem] {
			if strings.Contains(i.Key, ".aws") {
				t.Errorf("listed %s", i.Key)
			}
		}
	}
	if s := files(t, Scope{Roots: []Path{Path(d + "/.aws")}}); len(s.Items[Filesystem]) != 0 || issue(s, Filesystem, d+"/.aws") != "excluded" {
		t.Errorf("an excluded root was collected: %+v", s.Items)
	}
	if len(opened) != 0 {
		t.Errorf("opened protected files: %v", opened)
	}
}

func TestUserExclusions(t *testing.T) {
	d := t.TempDir()
	write(t, d+"/a/x", "1")
	write(t, d+"/ab", "1")
	s := files(t, Scope{Roots: []Path{Path(d)}, Exclude: []Path{Path(d + "/a")}})
	if item(s, Filesystem, d+"/a/x") != nil || item(s, Filesystem, d+"/ab") == nil || issue(s, Filesystem, d+"/a") != "excluded" {
		t.Fatalf("%+v", s.Items)
	}
}

func TestDeniedDirectoryIsPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs an unprivileged user")
	}
	d := t.TempDir()
	write(t, d+"/no/x", "1")
	write(t, d+"/unreadable", "1")
	os.Chmod(d+"/no", 0)
	os.Chmod(d+"/unreadable", 0)
	defer os.Chmod(d+"/no", 0o755)
	s := files(t, Scope{Roots: []Path{Path(d)}})
	if issue(s, Filesystem, d+"/no") != "denied" || s.Coverage(Filesystem).Status != Partial {
		t.Fatalf("%+v", s.Coverage(Filesystem))
	}
	if f := item(s, Filesystem, d+"/unreadable"); f == nil || f.Attrs["hash"] != "denied" {
		t.Errorf("%+v", f)
	}
	c := NewCover(s.Meta)
	if ok, why := c.File(d + "/no/x"); ok || why != "denied" {
		t.Error("absence claimed below a denied directory")
	}
	if ok, _ := c.File(d + "/other"); !ok {
		t.Error("absence should be known in a readable directory")
	}
}

func TestFIFODoesNotBlockAndOddNamesSurvive(t *testing.T) {
	d := t.TempDir()
	syscall.Mkfifo(d+"/pipe", 0o600)
	odd := []string{"new\nline", "esc\x1b[2J", "bad\xff\xfe", "\u202Etxt", `back\slash`, " "}
	for _, n := range odd {
		write(t, d+"/"+n, n)
	}
	s := files(t, Scope{Roots: []Path{Path(d)}})
	if p := item(s, Filesystem, d+"/pipe"); p == nil || p.Attrs["type"] != "fifo" {
		t.Errorf("%+v", p)
	}
	for _, n := range odd {
		if item(s, Filesystem, d+"/"+n) == nil {
			t.Errorf("lost %q", n)
		}
	}
	raw, err := json.Marshal(Issue{Path: Path("a\xff\n")})
	var back Issue
	if err != nil || json.Unmarshal(raw, &back) != nil || back.Path != "a\xff\n" {
		t.Errorf("%s %q", raw, back.Path)
	}
}

func TestLimitsRecorded(t *testing.T) {
	d := t.TempDir()
	for i := range 20 {
		write(t, fmt.Sprintf("%s/f%02d", d, i), strings.Repeat("x", 100))
	}
	write(t, d+"/z/z/z/deep", "x")
	s := files(t, Scope{Roots: []Path{Path(d)}, Limits: Limits{Entries: 5}})
	c := s.Coverage(Filesystem)
	if len(s.Items[Filesystem]) != 5 || !c.Truncated || !slices.Contains(c.LimitsHit, "entries") || c.Status != Partial {
		t.Errorf("%+v", c)
	}
	if ok, _ := NewCover(s.Meta).File(d + "/f19"); ok {
		t.Error("absence claimed after the entry limit")
	}
	s = files(t, Scope{Roots: []Path{Path(d)}, Limits: Limits{Depth: 2}})
	if issue(s, Filesystem, d+"/z/z") != "depth" {
		t.Errorf("%+v", s.Coverage(Filesystem))
	}
	s = files(t, Scope{Roots: []Path{Path(d)}, Limits: Limits{FileHashBytes: 50}})
	if f := item(s, Filesystem, d+"/f00"); f.Attrs["hash"] != "too_large" {
		t.Errorf("%+v", f)
	}
}

func TestHashBudgetIsDeterministic(t *testing.T) {
	d := t.TempDir()
	for i := range 30 {
		write(t, fmt.Sprintf("%s/f%02d", d, i), strings.Repeat("x", 100))
	}
	for range 5 {
		s := files(t, Scope{Roots: []Path{Path(d)}, Limits: Limits{TotalHashBytes: 1000}})
		for i := range 30 {
			f := item(s, Filesystem, fmt.Sprintf("%s/f%02d", d, i))
			if (f.Attrs["sha256"] != "") != (i < 10) {
				t.Fatalf("file %d: %v", i, f.Attrs)
			}
		}
		if c := s.Coverage(Filesystem); !slices.Contains(c.LimitsHit, "hash_bytes") || c.Truncated {
			t.Fatalf("%+v", c)
		}
	}
}

func TestIssueTruncationIsRecorded(t *testing.T) {
	d := t.TempDir()
	for i := range 30 {
		write(t, fmt.Sprintf("%s/f%02d/x", d, i), "")
	}
	old := maxIssues
	maxIssues = 10
	defer func() { maxIssues = old }()
	s := files(t, Scope{Roots: []Path{Path(d)}, Limits: Limits{Depth: 1}})
	c := s.Coverage(Filesystem)
	if len(c.Issues) != 10 || c.IssueTotal != 30 || !c.Truncated {
		t.Fatalf("%d of %d, truncated=%v", len(c.Issues), c.IssueTotal, c.Truncated)
	}
	if ok, _ := NewCover(s.Meta).File(d + "/f29/x"); ok {
		t.Fatal("absence claimed with a truncated issue list")
	}
}

func TestCancellation(t *testing.T) {
	d := t.TempDir()
	for i := range 200 {
		write(t, fmt.Sprintf("%s/%d", d, i), "x")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer setHook(&hookDuringHash, func(string) { cancel() })()
	start := time.Now()
	_, err := (&Engine{Host: fakeHost{}}).Create(ctx, "x", Scope{Roots: []Path{Path(d)}, Components: []Component{Filesystem}}, nil)
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestTimeLimitGivesPartialSnapshot(t *testing.T) {
	d := t.TempDir()
	for i := range 50 {
		write(t, fmt.Sprintf("%s/%02d", d, i), "x")
	}
	defer setHook(&hookDuringHash, func(string) { time.Sleep(20 * time.Millisecond) })()
	s := files(t, Scope{Roots: []Path{Path(d)}, Limits: Limits{Duration: 30 * time.Millisecond, Workers: 1}})
	if c := s.Coverage(Filesystem); c.Status != Partial || !slices.Contains(c.LimitsHit, "duration") || !c.Truncated {
		t.Fatalf("%+v", c)
	}
}

func TestMissingRootIsKnownAbsent(t *testing.T) {
	d := t.TempDir()
	s := files(t, Scope{Roots: []Path{Path(d + "/none")}})
	if len(s.Meta.Roots) != 1 || s.Meta.Roots[0].Present || s.Coverage(Filesystem).Status != Complete {
		t.Fatalf("%+v %+v", s.Meta.Roots, s.Coverage(Filesystem))
	}
	if ok, _ := NewCover(s.Meta).File(d + "/none/x"); !ok {
		t.Error("a missing root is reliable evidence of absence")
	}
	if ok, why := NewCover(s.Meta).File("/elsewhere"); ok || why != "outside_scope" {
		t.Error("claimed coverage outside the scope")
	}
}

func TestFilesystemIdentityRecorded(t *testing.T) {
	d := t.TempDir()
	r := files(t, Scope{Roots: []Path{Path(d)}}).Meta.Roots[0]
	if r.FSType == "" || len(r.FSID) != 16 || !r.Present {
		t.Fatalf("%+v", r)
	}
}

func TestScopeNormalize(t *testing.T) {
	al := map[string]string{"/bin": "/usr/bin"}
	for _, bad := range []Scope{{Roots: []Path{"relative"}}, {Roots: []Path{"/"}}, {Roots: []Path{"/proc/1"}}, {Roots: []Path{"/dev"}}, {Roots: []Path{"/sys"}}, {Roots: []Path{"/run/user"}},
		{Roots: []Path{"/a\x00b"}}, {Components: []Component{"nonsense"}}, {Exclude: []Path{"x"}}, {Limits: Limits{Entries: -1}}, {Limits: Limits{Entries: 1 << 30}}} {
		if _, err := bad.Normalize("/h", al); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	s, err := Scope{Roots: []Path{"/usr/bin/", "/bin", "/opt/a/../b", "/opt/b/c", "~/x"}}.Normalize("/h", al)
	if err != nil || !slices.Equal(s.Roots, []Path{"/h/x", "/opt/b", "/usr/bin"}) || len(s.Components) != 5 {
		t.Fatalf("%v %v", s.Roots, err)
	}
	if s, err := (Scope{}).Normalize("/h", al); err != nil || len(s.Roots) < 5 || slices.Contains(s.Roots, "/h") {
		t.Fatalf("%v %v", s.Roots, err)
	}
}

func TestAuthorizeTargets(t *testing.T) {
	al := map[string]string{"/bin": "/usr/bin"}
	raw := []string{"/bin/x", "/usr/share/x/y", "/opt/z", "/etc/a", "/srv/data", "~/notes.txt", "/home/other/x", "/etc/shadow", "~/.aws/credentials", "/etc/../root/.ssh/id",
		"relative", "/a\x00b", "/" + strings.Repeat("a", 5000), "/proc/self/environ", "/srv/ok/file", "~/.bashrc", "/bin/x"}
	got := AuthorizeTargets(raw, TargetPolicy{Home: "/home/me", Aliases: al, Roots: []Path{"/etc", "/home/me/.bashrc"}, Approved: []Path{"/srv/ok"}})
	want := map[string]TargetStatus{"/usr/bin/x": TargetAccepted, "/usr/share/x/y": TargetAccepted, "/opt/z": TargetAccepted, "/etc/a": TargetAccepted,
		"/srv/data": TargetUnapproved, "/home/me/notes.txt": TargetUnapproved, "/home/other/x": TargetUnapproved, "/etc/shadow": TargetAccepted,
		"/home/me/.aws/credentials": TargetProtected, "/etc/../root/.ssh/id": TargetRejected, "relative": TargetRejected, "/a\x00b": TargetRejected,
		"/proc/self/environ": TargetRejected, "/srv/ok/file": TargetAccepted, "/home/me/.bashrc": TargetAccepted}
	n := 0
	for _, g := range got {
		if w, ok := want[string(g.Path)]; ok {
			n++
			if g.Status != w {
				t.Errorf("%s: %s, want %s", g.Path, g.Status, w)
			}
		} else if g.Status != TargetRejected {
			t.Errorf("unexpected %s %s", g.Path, g.Status)
		}
		if g.Hash != (g.Path == "/etc/a" || g.Path == "/home/me/.bashrc") {
			t.Errorf("%s: hash=%v; only targets in approved roots may be hashed", g.Path, g.Hash)
		}
	}
	if n != len(want) || len(got) != len(want)+1 {
		t.Errorf("got %d results, %d matched", len(got), n)
	}
	for _, g := range AuthorizeTargets([]string{"/usr/share/a", "/etc/shadow"}, TargetPolicy{HashTargets: true}) {
		if g.Hash != (g.Path == "/usr/share/a") {
			t.Errorf("%+v", g)
		}
	}
}

func TestTargets(t *testing.T) {
	d := t.TempDir()
	present, dir := write(t, d+"/a/present", "abc"), d+"/a/dir"
	write(t, dir+"/child", "x")
	write(t, d+"/real/x", "x")
	os.Symlink(d+"/real", d+"/link")
	tg := func(p string, st TargetStatus) Target { return Target{Path: Path(p), Status: st} }
	s := files(t, Scope{Roots: []Path{Path(d + "/none")}, Targets: []Target{tg(present, TargetAccepted), tg(dir, TargetAccepted), tg(d+"/a/missing", TargetAccepted),
		tg(d+"/missing/deep/x", TargetAccepted), tg(d+"/link/x", TargetAccepted), tg(d+"/real/x", TargetUnapproved)}})
	if f := item(s, Filesystem, present); f == nil || f.State != Present || f.Attrs["sha256"] != "" || f.Attrs["hash"] != "not_requested" || f.Attrs["size"] != "3" {
		t.Errorf("%+v", f)
	}
	if item(s, Filesystem, dir) == nil || item(s, Filesystem, dir+"/child") != nil {
		t.Error("a target directory must not be listed")
	}
	for _, p := range []string{d + "/a/missing", d + "/missing/deep/x"} {
		if f := item(s, Filesystem, p); f == nil || f.State != Absent {
			t.Errorf("%s: %+v", p, f)
		}
	}
	if item(s, Filesystem, d+"/link/x") != nil || issue(s, Filesystem, d+"/link/x") != "symlink" {
		t.Error("followed a symbolic link to a target")
	}
	if item(s, Filesystem, d+"/real/x") != nil {
		t.Error("collected an unapproved target")
	}
	c := NewCover(s.Meta)
	if ok, why := c.File(d + "/real/x"); ok || why != "not_authorized" {
		t.Errorf("%v %s", ok, why)
	}
	if ok, _ := c.File(d + "/a/missing"); !ok {
		t.Error("a checked target is covered")
	}
}

func TestOtherComponents(t *testing.T) {
	h := fakeHost{home: t.TempDir(), userErr: fmt.Errorf("user manager: %w", fs.ErrNotExist),
		pkgs:  []platform.DpkgPackage{{Name: "b", Version: "1", Architecture: "amd64", Status: "install ok installed"}, {Name: "a", Version: "2", Architecture: "all", Status: "install ok installed"}},
		units: []platform.Unit{{Name: "x.service", Load: "loaded", Active: "active", Sub: "running", Enabled: "enabled"}},
		socks: []platform.Socket{{Protocol: "tcp", Address: netip.MustParseAddr("0.0.0.0"), Port: 80, UID: 0}, {Protocol: "tcp", Address: netip.MustParseAddr("127.0.0.1"), Port: 81, Process: "p"},
			{Protocol: "udp", Address: netip.MustParseAddr("::"), Port: 40000}, {Protocol: "tcp", Address: netip.MustParseAddr("0.0.0.0"), Port: 80, UID: 0}},
		aliases: map[string]string{"/bin": "/usr/bin"}}
	write(t, h.home+"/.bashrc", "x")
	s := take(t, h, Scope{Roots: []Path{Path(h.home + "/none")}})
	if p := s.Items[Packages]; len(p) != 2 || p[0].Key != "a:all" || p[1].Attrs["version"] != "1" {
		t.Errorf("%+v", p)
	}
	if u := item(s, Services, "system:x.service"); u == nil || u.Attrs["enabled"] != "enabled" {
		t.Errorf("%+v", s.Items[Services])
	}
	if c := s.Coverage(Services); c.Status != Partial || !slices.Contains(c.Missing, "user:") {
		t.Errorf("%+v", c)
	}
	k := s.Items[Sockets]
	if len(k) != 3 || k[0].Key != "tcp 0.0.0.0:80" || k[0].Attrs["scope"] != "all_addresses" || k[1].Attrs["scope"] != "loopback" || k[2].Attrs["ephemeral"] != "true" || k[2].Key != "udp [::]:40000" {
		t.Errorf("%+v", k)
	}
	if item(s, Config, h.home+"/.bashrc") == nil {
		t.Errorf("startup file not collected: %+v", s.Items[Config])
	}
	if s.Meta.Host.HostID != "h1" || s.Meta.Aliases["/bin"] != "/usr/bin" || s.Meta.Name != "test" || s.Meta.CreatedAt.IsZero() {
		t.Errorf("%+v", s.Meta)
	}
}

func TestOneCollectorFailsOthersSurvive(t *testing.T) {
	h := fakeHost{home: "/none", pkgErr: fs.ErrPermission, units: []platform.Unit{{Name: "x.service"}}}
	s := take(t, h, Scope{Components: []Component{Packages, Services}})
	if c := s.Coverage(Packages); c.Status != Unavailable || c.Reason != "denied" || len(s.Items[Services]) != 1 || s.Meta.Status != Partial {
		t.Fatalf("%+v", s.Meta)
	}
	if c := s.Coverage(Sockets); c.Status != Skipped {
		t.Fatalf("%+v", c)
	}
}
