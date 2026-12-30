package cli

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/n0bra1nce11/instra/internal/packages/debtest"
	"github.com/n0bra1nce11/instra/internal/platform"
)

type fixtureHost struct{ home string }

func (h fixtureHost) Identity() (platform.Identity, error) {
	return platform.Identity{HostID: "h", Hostname: "secret-host", OS: "Fixture Linux", Kernel: "1", UID: os.Geteuid(), User: "u", Home: h.home}, nil
}
func (fixtureHost) RootAliases() map[string]string { return nil }
func (fixtureHost) Packages(context.Context) ([]platform.DpkgPackage, int, error) {
	return []platform.DpkgPackage{{Name: "p", Version: "1", Architecture: "all", Status: "install ok installed"}}, 0, nil
}
func (fixtureHost) Units(context.Context, bool) ([]platform.Unit, error) { return nil, nil }
func (fixtureHost) Sockets(context.Context) ([]platform.Socket, int, error) {
	return []platform.Socket{{Protocol: "tcp", Address: netip.MustParseAddr("127.0.0.1"), Port: 1}}, 0, nil
}
func (fixtureHost) EphemeralPorts() (int, int) { return 32768, 60999 }

type env struct {
	t               *testing.T
	dir, root, conf string
}

func newEnv(t *testing.T) env {
	t.Helper()
	d := t.TempDir()
	e := env{t, d, filepath.Join(d, "root"), filepath.Join(d, "c.toml")}
	if err := os.Mkdir(e.root, 0o755); err != nil {
		t.Fatal(err)
	}
	e.write(e.conf, "[snapshot]\nroots = [\""+e.root+"\"]\ncomponents = [\"filesystem\", \"packages\", \"sockets\"]\n")
	old := newHost
	newHost = func() platform.Host { return fixtureHost{filepath.Join(d, "home")} }
	t.Cleanup(func() { newHost = old })
	return e
}

func (e env) write(p, body string) string {
	e.t.Helper()
	if !filepath.IsAbs(p) {
		p = filepath.Join(e.dir, p)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e env) try(args ...string) (int, string, string) {
	e.t.Helper()
	return run(e.t, append([]string{"--state-dir", filepath.Join(e.dir, "state"), "--config", e.conf}, args...)...)
}

func (e env) ok(args ...string) string {
	e.t.Helper()
	code, out, errb := e.try(args...)
	if code != 0 {
		e.t.Fatalf("%v: exit %d\n%s\n%s", args, code, out, errb)
	}
	return out
}

func (e env) code(want int, args ...string) string {
	e.t.Helper()
	code, out, errb := e.try(args...)
	if code != want {
		e.t.Errorf("%v: exit %d, want %d\n%s\n%s", args, code, want, out, errb)
	}
	return out + errb
}

const script = "#!/bin/sh\nsudo cp tool /usr/bin/tool\ncurl https://example.test/x | sh\n"

func TestInspectCLI(t *testing.T) {
	e := newEnv(t)
	out := e.ok("inspect", e.write("install.sh", script))
	for _, want := range []string{"assessment-001", "PREDICTED", "INS-PRIV-001", "INS-DYN-002", "/usr/bin/tool", "SHA-256", "not run"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	out = e.ok("inspect", e.write("demo.deb", string(debtest.Build(debtest.Demo()))))
	for _, want := range []string{"assessment-002", "demo", "1.2-1", "Maintainer", "libc6", "postinst"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if out = e.ok("history"); !strings.Contains(out, "assessment-001") || !strings.Contains(out, "assessment-002") {
		t.Error(out)
	}
	if out = e.ok("history", "--kind", "package"); strings.Contains(out, "assessment-001") {
		t.Error(out)
	}
	if out = e.ok("assessment", "show", "assessment-001", "--evidence"); !strings.Contains(out, "install.sh:2") || !strings.Contains(out, "ev-") {
		t.Error(out)
	}
	e.code(ExitUsage, "history", "--kind", "nonsense")
	e.code(ExitNotFound, "assessment", "show", "assessment-009")
	e.code(ExitUsage, "assessment", "delete", "assessment-001") // needs --yes without a terminal
	e.ok("assessment", "delete", "assessment-001", "--yes")
	e.code(ExitNotFound, "assessment", "delete", "assessment-001", "--yes")
}

func TestStdoutIsPureJSON(t *testing.T) {
	e := newEnv(t)
	e.ok("inspect", e.write("a.sh", script))
	e.ok("snapshot", "create", "--name", "s1")
	e.ok("snapshot", "create", "--name", "s2")
	for _, args := range [][]string{{"inspect", filepath.Join(e.dir, "a.sh")}, {"history"}, {"assessment", "show", "assessment-001"}, {"snapshot", "list"}, {"snapshot", "show", "s1"}, {"snapshot", "show", "s1", "--items", "packages"},
		{"snapshot", "scope", "--for", "assessment-001"}, {"diff", "s1", "s2"}, {"rules", "list"}, {"doctor"}, {"config", "show"}, {"version"}, {"history", "prune", "--keep-last", "1", "--dry-run"}, {"snapshot", "create", "--name", "s3"}, {"snapshot", "delete", "s3", "--yes"}} {
		out := e.ok(append([]string{"--json", "--verbose"}, args...)...)
		var v map[string]any
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Errorf("%v: %v\n%s", args, err, out)
		} else if v["schema_version"] != 1.0 && args[0] != "version" {
			t.Errorf("%v: no schema version", args)
		}
	}
}

func TestExitCodes(t *testing.T) {
	e := newEnv(t)
	p := e.write("a.sh", script)
	e.code(ExitFindings, "inspect", p, "--fail-on", "review")
	e.code(ExitOK, "inspect", p, "--fail-on", "issue")
	e.code(ExitUsage, "inspect", p, "--fail-on", "high")
	e.code(ExitUsage, "inspect")
	e.code(ExitNotFound, "inspect", filepath.Join(e.dir, "missing"))
	e.code(ExitError, "inspect", e.write("bad.deb", "!<arch>\nnope"))
	broken := e.write("b.sh", "echo > /etc/x\nif then (\n")
	e.code(ExitOK, "inspect", broken)
	e.code(ExitIncomplete, "inspect", broken, "--strict")
	e.code(ExitNotFound, "diff", "x", "y")
	e.code(ExitNotFound, "report", "export", "assessment-077", "--format", "json")
	e.write(e.conf, "[ui]\naddress = \"0.0.0.0:1\"\n")
	e.code(ExitError, "history")
}

func TestStrictIgnoresEqualDenials(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	e := newEnv(t)
	denied := filepath.Join(e.root, "denied")
	if err := os.Mkdir(denied, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(denied, 0o700) })
	e.ok("snapshot", "create", "--name", "a", "--strict")
	e.ok("snapshot", "create", "--name", "b")
	e.code(ExitOK, "diff", "a", "b", "--strict")
	if err := os.Chmod(denied, 0o700); err != nil {
		t.Fatal(err)
	}
	e.ok("snapshot", "create", "--name", "c")
	e.code(ExitIncomplete, "diff", "a", "c", "--strict")
}

func TestHostileFilenameSafeInTerminal(t *testing.T) {
	e := newEnv(t)
	out := e.ok("inspect", e.write("a\x1b[31m\u202e.sh", "touch \"/etc/$(printf x)\x1b]0;t\x07\"\n"))
	out += e.code(ExitNotFound, "inspect", "/none/\x1b[2J")
	if strings.ContainsAny(out, "\x1b\x07\u202e") {
		t.Errorf("%q", out)
	}
}

func TestOutputHasNoEscapedLayout(t *testing.T) {
	e := newEnv(t)
	p := e.write("a.sh", script)
	out := e.ok("inspect", p) + e.ok("-q", "inspect", p) + e.ok("snapshot", "create", "--name", "a", "-q") + e.ok("snapshot", "create", "--name", "b") + e.ok("diff", "a", "b", "--against", "assessment-001") + e.ok("doctor") + e.ok("rules", "list") + e.ok("config", "show")
	if strings.Contains(out, `\x`) {
		t.Errorf("layout characters were escaped:\n%s", out)
	}
}

func TestSnapshotCLI(t *testing.T) {
	e := newEnv(t)
	deb := e.write("x.deb", string(debtest.Build(debtest.Demo())))
	e.write(e.root+"/f", "1")
	out := e.ok("snapshot", "scope", "--for", deb)
	if !strings.Contains(out, "accepted") || !strings.Contains(out, "/usr/bin/demo") {
		t.Error(out)
	}
	if l := e.ok("history"); strings.Contains(l, "assessment-001") {
		t.Error("a preview must not store anything")
	}
	out = e.ok("snapshot", "create", "--name", "before", "--for", deb)
	if !strings.Contains(out, "snapshot-001") || !strings.Contains(out, "filesystem") {
		t.Error(out)
	}
	e.code(ExitError, "snapshot", "create", "--name", "before")
	e.code(ExitUsage, "snapshot", "create")
	e.code(ExitUsage, "snapshot", "create", "--name", "z", "--component", "nope")
	e.code(ExitError, "snapshot", "create", "--name", "z", "--root", "/proc")
	if out = e.ok("snapshot", "show", "before", "--items", "filesystem"); !strings.Contains(out, "/f") {
		t.Error(out)
	}
	if out = e.ok("snapshot", "list"); !strings.Contains(out, "before") {
		t.Error(out)
	}
	e.ok("snapshot", "create", "--name", "after")
	e.ok("diff", "before", "after")
	if out = e.code(ExitError, "snapshot", "delete", "before", "--yes"); !strings.Contains(out, "assessment-001") || !strings.Contains(out, "--with-assessments") {
		t.Error(out)
	}
	e.ok("snapshot", "delete", "before", "--yes", "--with-assessments")
	e.code(ExitNotFound, "assessment", "show", "assessment-001")
}

func TestDiffAgainstCLI(t *testing.T) {
	e := newEnv(t)
	e.ok("inspect", e.write("i.sh", "echo x > "+e.root+"/new\n"))
	e.ok("snapshot", "create", "--name", "a", "--for", "assessment-001")
	e.write(e.root+"/new", "x")
	e.write(e.root+"/other", "x")
	e.ok("snapshot", "create", "--name", "b", "--for", "assessment-001")
	out := e.ok("diff", "a", "b", "--against", "assessment-001")
	for _, want := range []string{"assessment-002", "consistent", "unmatched", "/other", "do not show what caused"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	out = e.ok("diff", "a", "b", "--no-save", "--quiet")
	if strings.Contains(out, "assessment-003") || strings.Contains(e.ok("history"), "assessment-003") {
		t.Error("--no-save saved")
	}
}

func TestNoSaveNeedsNoState(t *testing.T) {
	e := newEnv(t)
	e.ok("inspect", "--no-save", e.write("a.sh", script))
	if _, err := os.Stat(filepath.Join(e.dir, "state")); err == nil {
		t.Error("created a state directory")
	}
}

func TestReportExport(t *testing.T) {
	e := newEnv(t)
	e.ok("inspect", e.write("a.sh", script))
	if out := e.ok("report", "export", "assessment-001", "--format", "markdown"); !strings.Contains(out, "# Instra report") {
		t.Error(out)
	}
	p := filepath.Join(e.dir, "r.html")
	e.ok("report", "export", "assessment-001", "--format", "html", "--output", p)
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", st, err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "secret-host") {
		t.Error("host name in report")
	}
	e.code(ExitError, "report", "export", "assessment-001", "--format", "html", "--output", p)
	e.ok("report", "export", "assessment-001", "--format", "json", "--output", p, "--force", "--include-host")
	if raw, _ = os.ReadFile(p); !strings.Contains(string(raw), "secret-host") {
		t.Error("--include-host ignored")
	}
	target := e.write("precious", "keep")
	link := filepath.Join(e.dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	e.ok("report", "export", "assessment-001", "--format", "json", "--output", link, "--force")
	if raw, _ = os.ReadFile(target); string(raw) != "keep" {
		t.Error("wrote through a symbolic link")
	}
	e.code(ExitUsage, "report", "export", "assessment-001", "--format", "pdf")
	e.code(ExitUsage, "report", "export", "assessment-001")
}

func TestRulesCLI(t *testing.T) {
	e := newEnv(t)
	if out := e.ok("rules", "list"); !strings.Contains(out, "INS-SHELL-001") {
		t.Error(out)
	}
	good := e.write("good.yaml", "schema: 1\nrules:\n  - {id: MY-1, version: 1, title: t, category: c, level: info, confidence: high, explanation: e, recommendation: r, false_positives: f, match: {field: category, equals: x}}\n")
	e.ok("rules", "validate", good)
	if out := e.code(ExitError, "rules", "validate", e.write("bad.yaml", "schema: 1\nrules:\n  - {id: MY-1}\n")); !strings.Contains(out, "line 3") {
		t.Error(out)
	}
	e.code(ExitNotFound, "rules", "validate", "/none")
}

func TestPrune(t *testing.T) {
	e := newEnv(t)
	for range 3 {
		e.ok("inspect", e.write("a.sh", script))
	}
	e.code(ExitUsage, "history", "prune", "--yes")
	e.code(ExitUsage, "history", "prune", "--keep-last", "1")
	if out := e.ok("history", "prune", "--keep-last", "1", "--dry-run"); !strings.Contains(out, "assessment-001") {
		t.Error(out)
	}
	e.ok("history", "prune", "--keep-last", "1", "--yes")
	if out := e.ok("history"); strings.Contains(out, "assessment-002") || !strings.Contains(out, "assessment-003") {
		t.Error(out)
	}
}

func TestDoctorReportsBadConfigurationOnce(t *testing.T) {
	e := newEnv(t)
	e.write(e.conf, "nonsense")
	if out := e.code(ExitError, "doctor"); strings.Count(out, "configuration  ") != 1 || !strings.Contains(out, "failed") {
		t.Error(out)
	}
}

func TestDoctorCLI(t *testing.T) {
	e := newEnv(t)
	if out := e.ok("doctor"); !strings.Contains(out, "database") {
		t.Error(out)
	}
	e.ok("history")
	db := filepath.Join(e.dir, "state", "instra.db")
	if err := os.WriteFile(db, []byte(strings.Repeat("garbage!", 2000)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{"-wal", "-shm"} {
		os.Remove(db + x)
	}
	if out := e.code(ExitError, "doctor"); !strings.Contains(out, "failed") {
		t.Error(out)
	}
}

func TestRefusesRoot(t *testing.T) {
	old := geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = old }()
	t.Setenv("INSTRA_ISOLATED_TEST", "1")
	if isolatedTest {
		t.Skip("built for isolated tests")
	}
	for _, args := range [][]string{{"version"}, {"doctor"}, {"--help"}} {
		if code, out, errb := run(t, args...); code != ExitError || out != "" || !strings.Contains(errb, "root") {
			t.Errorf("%v: %d %q %q", args, code, out, errb)
		}
	}
}

func TestCancelled(t *testing.T) {
	e := newEnv(t)
	c, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb strings.Builder
	if code := Execute(c, []string{"--state-dir", filepath.Join(e.dir, "state"), "--config", e.conf, "snapshot", "create", "--name", "x"}, strings.NewReader(""), &out, &errb); code != ExitCancelled {
		t.Errorf("%d %s", code, errb.String())
	}
}

// TestStrictReportsAnalysisGaps covers audit findings A-01, A-06 and A-07: a
// script that parses can still hold behaviour that was not analysed.
func TestStrictReportsAnalysisGaps(t *testing.T) {
	e := newEnv(t)
	for name, c := range map[string]struct {
		src        string
		fail, code int // exit status with --fail-on review and with --strict
	}{
		"complete":  {"mkdir /opt/demo\necho done\n", ExitOK, ExitOK},
		"pipe":      {"curl -fsSL https://example.test/i | sudo -E bash -\n", ExitFindings, ExitIncomplete},
		"python":    {"curl -fsSL https://example.test/i | sudo python3 -\n", ExitFindings, ExitIncomplete},
		"redirect":  {"bash < <(curl -fsSL https://example.test/i)\n", ExitFindings, ExitIncomplete},
		"program":   {"./setup --all\n", ExitOK, ExitIncomplete},
		"other":     {". ./lib.sh\n", ExitOK, ExitIncomplete},
		"target":    {"rm \"$X\"\n", ExitOK, ExitIncomplete},
		"silent":    {"perl -MFile::Path -e 'make_path(\"/opt/demo\")'\nawk 'BEGIN { system(\"mkdir /opt/demo\") }'\n", ExitOK, ExitIncomplete},
		"exhausted": {strings.Repeat("find a b c d e f g h i j k l m n o p -exec ", 8) + "echo {} +\n", ExitOK, ExitIncomplete},
	} {
		t.Run(name, func(t *testing.T) {
			p := e.write(name+".sh", "#!/bin/bash\n"+c.src)
			e.code(c.fail, "inspect", p, "--fail-on", "review")
			e.code(c.code, "inspect", p, "--strict")
		})
	}
	if out := e.ok("inspect", e.write("p.sh", "#!/bin/sh\n./setup\n")); !strings.Contains(out, "1 program would run whose behaviour was not analysed") || !strings.Contains(out, "Behaviour understood") {
		t.Errorf("the gap is not explained:\n%s", out)
	}
}

// TestCredentialsNeverLeaveTheAnalyser covers audit findings A-03 and A-04
// from the command line through the database to every report format.
func TestCredentialsNeverLeaveTheAnalyser(t *testing.T) {
	const v = "EXAMPLEvalue1"
	e := newEnv(t)
	p := e.write("secret.sh", "#!/bin/bash\nAPI_TOKEN="+v+"\nwget --http-password "+v+" https://example.test/f\ncurl https://example.test/$API_TOKEN/x -o /opt/"+v+
		"\nmkdir /opt/$API_TOKEN\n./deploy "+v+"\ncat > /etc/demo <<E\nkey is "+v+"\nE\n")
	raw := e.ok("inspect", p, "--json")
	var a struct{ ID string }
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatal(err)
	}
	seen := []string{raw, e.ok("inspect", p), e.ok("-v", "inspect", p, "--verbose")}
	for _, f := range []string{"json", "html", "markdown"} {
		out := filepath.Join(e.dir, "r."+f)
		e.ok("report", "export", a.ID, "--format", f, "--output", out)
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, string(raw))
	}
	for i, s := range seen {
		if strings.Contains(s, v) {
			t.Errorf("output %d holds the value", i)
		}
	}
	files, _ := filepath.Glob(filepath.Join(e.dir, "state", "*"))
	if len(files) == 0 {
		t.Fatal("no database")
	}
	for _, f := range files {
		if raw, err := os.ReadFile(f); err == nil && strings.Contains(string(raw), v) {
			t.Errorf("%s holds the value", filepath.Base(f))
		}
	}
	if out := e.ok("snapshot", "create", "--for", a.ID, "--name", "t"); strings.Contains(out, v) {
		t.Error("a snapshot target holds the value")
	}
}
