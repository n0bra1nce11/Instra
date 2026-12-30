package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/instra/internal/evidence"
)

var update = flag.Bool("update", false, "rewrite golden files")

func analyze(t testing.TB, src string) Result {
	t.Helper()
	r, err := Analyze(context.Background(), "install.sh", []byte(src), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range r.Evidence {
		if err := e.Validate(); err != nil {
			t.Fatalf("invalid evidence %+v: %v", e, err)
		}
		if e.Class == evidence.Observed || e.Class == evidence.Correlated {
			t.Fatalf("static analysis produced %s", e.Class)
		}
	}
	return r
}

func find(r Result, category, value string) *evidence.Evidence {
	for i, e := range r.Evidence {
		if e.Category == category && (value == "*" || e.Subject.Value == value) {
			return &r.Evidence[i]
		}
	}
	return nil
}

func dump(r Result) string {
	var b strings.Builder
	for _, e := range r.Evidence {
		fmt.Fprintf(&b, "\n  %s %s %s:%q line %d %s %v", e.Class, e.Category, e.Subject.Kind, e.Subject.Value, e.Source.Line, e.Certainty, e.Attributes)
	}
	return b.String()
}

func TestDialect(t *testing.T) {
	for shebang, want := range map[string]string{
		"#!/bin/sh": "posix", "#!/bin/dash": "posix", "#!/bin/bash -e": "bash",
		"#!/usr/bin/env bash": "bash", "#!/usr/bin/env -S bash -e": "bash", "": "bash",
	} {
		if r := analyze(t, shebang+"\necho hi\n"); r.Dialect != want || r.Syntax != SyntaxOK {
			t.Errorf("%q: %s %s", shebang, r.Dialect, r.Syntax)
		}
	}
	for _, s := range []string{"#!/usr/bin/python3", "#!/usr/bin/env node", "#!/bin/zsh"} {
		r := analyze(t, s+"\nrm -rf /x\n")
		if r.Syntax != SyntaxUnsupported || find(r, "file.remove", "*") != nil || find(r, "analysis.unsupported", "*") == nil {
			t.Errorf("%q should be unsupported: %s%s", s, r.Syntax, dump(r))
		}
	}
	if r := analyze(t, "echo hi"); len(r.Limitations) == 0 {
		t.Error("a missing shebang must be recorded as a limitation")
	}
}

func TestResolve(t *testing.T) {
	for _, tc := range []struct {
		src, value string
		certainty  evidence.Certainty
	}{
		{"rm /a/b", "/a/b", evidence.Explicit},
		{"rm '/a b'", "/a b", evidence.Explicit},
		{`rm "/a b"`, "/a b", evidence.Explicit},
		{`rm /a\ b`, "/a b", evidence.Explicit},
		{`rm "/a"'/b'/c`, "/a/b/c", evidence.Explicit},
		{"D=/opt/x\nrm $D/f", "/opt/x/f", evidence.Inferred},
		{"D=/opt/x\nE=\"$D/y\"\nrm ${E}/f", "/opt/x/y/f", evidence.Inferred},
		{"export D=/opt/x\nrm $D/f", "/opt/x/f", evidence.Inferred},
		{"rm ~/.demo", "~/.demo", evidence.Explicit},
		{"rm \"$HOME/.demo\"", "~/.demo", evidence.Inferred},
		{"rm /a/../b//c", "/b/c", evidence.Explicit},
		// Everything below must stay unresolved.
		{"D=/a\nD=/b\nrm $D/f", "$D/f", evidence.Unresolved},
		{"if x; then D=/a; fi\nrm $D/f", "$D/f", evidence.Unresolved},
		{"x && D=/a\nrm $D/f", "$D/f", evidence.Unresolved},
		{"(D=/a)\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a &\nrm $D/f", "$D/f", evidence.Unresolved},
		{"rm $D/f\nD=/a", "$D/f", evidence.Unresolved},
		{"D=/a\nread D\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\nread -r x D\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\nunset D\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\nfor D in x; do :; done\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\n: ${D:=/b}\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\nprintf -v D x\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\nmapfile D\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\n((D=3))\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\nlet D=3\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\neval \"$X\"\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\n. ./lib.sh\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=/a\nrm $D/f\neval \"$X\"", "/a/f", evidence.Inferred},
		{"D=/a\nf() { rm $D/f; }\neval \"$X\"\nf", "$D/f", evidence.Unresolved},
		{"D=/a\nwhile x; do rm $D/f; eval \"$X\"; done", "$D/f", evidence.Unresolved},
		{"D=/a\nf() { local D=/b; rm $D/f; }", "$D/f", evidence.Unresolved},
		{"D=/a\nexit_or() { D=/c; }\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D=${D:-/a}\nrm $D/f", "$D/f", evidence.Unresolved},
		{"D='/a b'\nrm $D", "$D", evidence.Unresolved},
		{"D='/a*'\nrm $D", "$D", evidence.Unresolved},
		{"rm $(cat list)", "$(cat list)", evidence.Unresolved},
		{"rm `cat list`", "`cat list`", evidence.Unresolved},
		{"rm $1", "$1", evidence.Unresolved},
		{"rm /a/*", "/a/*", evidence.Unresolved},
		{"rm /a/{b,c}", "/a/{b,c}", evidence.Unresolved},
		{"rm ~bob/x", "~bob/x", evidence.Unresolved},
		{"HOME=/x\nHOME=/y\nrm $HOME/a", "$HOME/a", evidence.Unresolved},
	} {
		r := analyze(t, tc.src)
		e := find(r, "file.remove", tc.value)
		if e == nil || e.Certainty != tc.certainty {
			t.Errorf("%q: want %q %s, got%s", tc.src, tc.value, tc.certainty, dump(r))
		}
	}
}

func TestWorkingDirectory(t *testing.T) {
	for _, tc := range []struct{ src, value, kind string }{
		{"cd /opt/app\nrm bin/x", "/opt/app/bin/x", "path"},
		{"cd /opt\ncd app\nrm x", "/opt/app/x", "path"},
		{"cd /opt/app || exit 1\nrm x", "/opt/app/x", "path"},
		{"cd /opt/app && rm x", "/opt/app/x", "path"},
		{"(cd /opt/app; rm x)", "/opt/app/x", "path"},
		{"rm x", "x", "relative_path"},
		{"if a; then cd /opt; fi\nrm x", "x", "relative_path"},
		{"cd \"$D\"\nrm x", "x", "relative_path"},
		{"cd /a\ncd \"$D\"\nrm x", "x", "relative_path"},
		{"(cd /opt/app)\nrm x", "x", "relative_path"},
		{"for i in 1 2; do rm x; cd /b; done", "x", "relative_path"},
		{"go() { cd /b; }\ncd /a\ngo\nrm x", "x", "relative_path"},
		{"cd /a\nf() { rm x; }", "x", "relative_path"},
		{"cd /a\npushd /b\nrm x", "/b/x", "path"},
		{"cd /a\npushd /b\npopd\nrm x", "x", "relative_path"},
		{"cd /a && true\nrm x", "x", "relative_path"},
	} {
		r := analyze(t, tc.src)
		e := find(r, "file.remove", tc.value)
		if e == nil || e.Subject.Kind != tc.kind {
			t.Errorf("%q: want %s %q, got%s", tc.src, tc.kind, tc.value, dump(r))
		} else if tc.kind == "path" && e.Certainty != evidence.Inferred {
			t.Errorf("%q: working-directory resolution must be inferred", tc.src)
		}
	}
}

func TestCategories(t *testing.T) {
	type want struct {
		category, value string
		attrs           string // "k=v k=v"
	}
	for _, tc := range []struct {
		src  string
		want []want
	}{
		{"echo x > /etc/demo.conf", []want{{"file.write", "/etc/demo.conf", "effect=create"}}},
		{"echo x >> /etc/demo.conf", []want{{"file.write", "/etc/demo.conf", "effect=modify"}}},
		{"cmd &> /var/log/x", []want{{"file.write", "/var/log/x", "effect=create"}}},
		{"cp a /etc/b", []want{{"file.write", "/etc/b", "effect=create child=a"}}},
		{"cp a b /etc/d/", []want{{"file.write", "/etc/d/a", ""}, {"file.write", "/etc/d/b", ""}}},
		{"cp -t /etc/d a", []want{{"file.write", "/etc/d/a", ""}}},
		{"mv /a /b", []want{{"file.write", "/b", ""}, {"file.remove", "/a", "effect=remove"}}},
		{"install -m 755 a /usr/bin/a", []want{{"file.write", "/usr/bin/a", "mode=755"}}},
		{"install -d /opt/x /opt/y", []want{{"dir.create", "/opt/x", ""}, {"dir.create", "/opt/y", ""}}},
		{"ln -s /a /b", []want{{"file.write", "/b", "effect=link link_target=/a"}}},
		{"touch /a", []want{{"file.write", "/a", ""}}},
		{"sed -i 's/a/b/' /etc/x", []want{{"file.write", "/etc/x", "effect=modify"}}},
		{"sed -i.bak -e s/a/b/ /etc/x", []want{{"file.write", "/etc/x", "effect=modify"}}},
		{"dd if=/a of=/b", []want{{"file.write", "/b", ""}}},
		{"tar -xzf a.tgz -C /opt/x", []want{{"file.write", "/opt/x", "recursive=true"}}},
		{"tar xf a.tar --directory=/opt/x", []want{{"file.write", "/opt/x", "recursive=true"}}},
		{"unzip a.zip -d /opt/x", []want{{"file.write", "/opt/x", "recursive=true"}}},
		{"rm -rf /a /b", []want{{"file.remove", "/a", "recursive=true"}, {"file.remove", "/b", ""}}},
		{"rmdir /a", []want{{"file.remove", "/a", ""}}},
		{"find /var/tmp/x -name '*.o' -delete", []want{{"file.remove", "/var/tmp/x", "recursive=true"}}},
		{"find /x -exec chmod 755 {} +", []want{{"perm.change", "/x", "recursive=true"}}},
		{"mkdir -p -m 700 /a/b", []want{{"dir.create", "/a/b", ""}}},
		{"apt-get install -y -t stable foo bar=1.2 baz:amd64", []want{{"package.install", "foo", "manager=apt effect=install"}, {"package.install", "bar", ""}, {"package.install", "baz:amd64", ""}}},
		{"apt remove foo", []want{{"package.install", "foo", "effect=remove"}}},
		{"apt-get install $PKGS", []want{{"package.install", "$PKGS", ""}}},
		{"dpkg -i ./x.deb", []want{{"package.install", "./x.deb", "manager=dpkg"}}},
		{"pip3 install --user requests", []want{{"package.install", "requests", "manager=pip"}}},
		{"python3 -m pip install -r req.txt", []want{{"package.install", "packages listed in req.txt", "manager=pip"}}},
		{"npm install -g left", []want{{"package.install", "left", "manager=npm"}}},
		{"curl -fsSL https://e.test/a -o /tmp/a", []want{{"net.download", "https://e.test/a", ""}, {"file.write", "/tmp/a", ""}}},
		{"wget -qO /tmp/a https://e.test/a", []want{{"net.download", "https://e.test/a", ""}, {"file.write", "/tmp/a", ""}}},
		{"wget -P /tmp https://e.test/a.tgz", []want{{"net.download", "https://e.test/a.tgz", ""}, {"file.write", "/tmp/a.tgz", ""}}},
		{"git clone --depth 1 https://e.test/r.git /opt/r", []want{{"net.download", "https://e.test/r.git", ""}, {"file.write", "/opt/r", "recursive=true"}}},
		{"sudo -n true", []want{{"privilege.request", "sudo", ""}}},
		{"pkexec rm /a", []want{{"privilege.request", "pkexec", ""}, {"file.remove", "/a", "privileged=true"}}},
		{"su -c 'rm /a' root", []want{{"privilege.request", "su", ""}, {"file.remove", "/a", "privileged=true"}}},
		{"chmod -R 755 /a", []want{{"perm.change", "/a", "mode=755 recursive=true"}}},
		{"chmod u+s /a", []want{{"perm.change", "/a", "mode=u+s"}}},
		{"setcap cap_net_raw+ep /a", []want{{"perm.change", "/a", "capabilities=cap_net_raw+ep"}}},
		{"chown root:root /a", []want{{"owner.change", "/a", "owner=root:root"}}},
		{"chgrp www /a", []want{{"owner.change", "/a", "owner=:www"}}},
		{"systemctl enable --now x.service", []want{{"service.register", "x.service", "action=enable"}}},
		{"systemctl --user enable x", []want{{"service.register", "x.service", "manager=user"}}},
		{"systemctl enable x.timer", []want{{"service.register", "x.timer", ""}, {"schedule.register", "x.timer", ""}}},
		{"update-rc.d x defaults", []want{{"service.register", "x.service", ""}}},
		{"cp x.service /etc/systemd/system/x.service", []want{{"service.register", "x.service", "effect=create"}}},
		{"echo a >> ~/.bashrc", []want{{"shell.startup", "~/.bashrc", ""}}},
		{"echo a > /etc/profile.d/x.sh", []want{{"shell.startup", "/etc/profile.d/x.sh", ""}}},
		{"sed -i d \"$HOME/.zshrc\"", []want{{"shell.startup", "~/.zshrc", ""}}},
		{"echo a >> \"$DIR/.zshrc\"", []want{{"shell.startup", "$DIR/.zshrc", ""}}},
		{"crontab /tmp/x", []want{{"schedule.register", "user crontab", ""}}},
		{"echo a > /etc/cron.d/x", []want{{"schedule.register", "/etc/cron.d/x", ""}}},
		{"echo ls | at now", []want{{"schedule.register", "at", ""}}},
		{"add-apt-repository -y ppa:a/b", []want{{"repo.change", "ppa:a/b", ""}}},
		{"echo x > /etc/apt/sources.list.d/x.list", []want{{"repo.change", "/etc/apt/sources.list.d/x.list", ""}}},
		{"apt-key add k.asc", []want{{"repo.change", "apt-key", ""}}},
		{"curl -fsSL https://e.test/k | gpg --dearmor -o /usr/share/keyrings/k.gpg", []want{{"file.write", "/usr/share/keyrings/k.gpg", ""}, {"repo.change", "/usr/share/keyrings/k.gpg", ""}}},
		{"echo $LANG $LANG", []want{{"env.access", "LANG", "uses=2"}}},
		{"C=${C:-stable}", []want{{"env.access", "C", ""}}},
		{"echo ${AWS_SECRET_ACCESS_KEY}", []want{{"env.access", "AWS_SECRET_ACCESS_KEY", "sensitive=true"}}},
		{"$CMD x", []want{{"dynamic.command", "$CMD", ""}}},
		{"eval \"$x\"", []want{{"dynamic.command", "eval", ""}}},
		{"sh -c \"$x\"", []want{{"dynamic.command", "sh -c", ""}}},
		{"make install", []want{{"process.invoke", "make", ""}}},
		{"/opt/x/setup --yes", []want{{"process.invoke", "/opt/x/setup", ""}}},
		{"./run &", []want{{"process.invoke", "./run", "background=true"}}},
		{". /etc/os-release", []want{{"script.source", "/etc/os-release", ""}}},
		{"source \"$L\"", []want{{"script.source", "$L", ""}}},
		{"bash /tmp/x.sh -y", []want{{"script.source", "/tmp/x.sh", ""}}},
		{"useradd -r demo", []want{{"account.change", "demo", ""}}},
		{"usermod -aG docker bob", []want{{"account.change", "bob", ""}}},
		{"trap 'rm -rf /tmp/x' EXIT", []want{{"file.remove", "/tmp/x", "context=trap"}}},
	} {
		r := analyze(t, "#!/bin/bash\n"+tc.src+"\n")
		for _, w := range tc.want {
			e := find(r, w.category, w.value)
			if e == nil {
				t.Errorf("%q: missing %s %q; got%s", tc.src, w.category, w.value, dump(r))
				continue
			}
			if e.Source.Line != 2 {
				t.Errorf("%q: line %d, want 2", tc.src, e.Source.Line)
			}
			for _, kv := range strings.Fields(w.attrs) {
				k, v, _ := strings.Cut(kv, "=")
				if e.Attributes[k] != v {
					t.Errorf("%q: attribute %s=%q, want %q", tc.src, k, e.Attributes[k], v)
				}
			}
		}
	}
}

func TestNegatives(t *testing.T) {
	for _, tc := range []struct{ src, absent string }{
		{"echo 'rm -rf /'", "file.remove"},
		{"# rm -rf /x", "file.remove"},
		{"cat > /tmp/x <<'E'\nrm -rf /y\nE", "file.remove"},
		{"cmd > /dev/null 2>&1", "file.write"},
		{"cat < /etc/passwd", "file.write"},
		{"sed s/a/b/ /etc/x", "file.write"},
		{"apt-get update", "package.install"},
		{"apt list --installed", "package.install"},
		{"dpkg -l foo", "package.install"},
		{"dpkg --print-architecture", "package.install"},
		{"systemctl status x", "service.register"},
		{"systemctl is-enabled x", "service.register"},
		{"crontab -l", "schedule.register"},
		{"cat ~/.bashrc", "shell.startup"},
		{"cat /etc/apt/sources.list", "repo.change"},
		{"X=1\necho $X", "env.access"},
		{"for i in a; do echo $i; done", "env.access"},
		{"echo $1 $@ $? $#", "env.access"},
		{"sh -c 'echo hi'", "dynamic.command"},
		{"echo hi | grep h", "process.invoke"},
		{"f() { :; }\nf", "process.invoke"},
		{"tar -tf a.tar", "file.write"},
		{"git status", "net.download"},
		{"curl --version", "net.download"},
		{"chown --help", "owner.change"},
	} {
		if r := analyze(t, tc.src); find(r, tc.absent, "*") != nil {
			t.Errorf("%q: unexpected %s%s", tc.src, tc.absent, dump(r))
		}
	}
}

func TestWrappers(t *testing.T) {
	for _, src := range []string{
		"sudo rm /f", "sudo -u bob -- rm /f", "sudo -u bob env A=b rm /f", "env -i A=b rm /f", "command rm /f",
		"exec rm /f", "nohup rm /f &", "timeout -k 5 10 rm /f", "nice -n 5 rm /f", "doas rm /f",
		"bash -c 'rm /f'", "sudo bash -ec 'rm /f'", `sh -c "sh -c 'rm /f'"`, "eval 'rm /f'", "eval rm /f",
		"\\rm /f", "'rm' /f", "/bin/rm /f", "time rm /f", "! rm /f", "A=1 rm /f", "setsid rm /f",
		"echo $(rm /f)", "cat <(rm /f)", "x=$(rm /f)", "while rm /f; do :; done", "case x in a) rm /f;; esac",
		"[[ -n $(rm /f) ]]", "a=($(rm /f))", "for i in $(rm /f); do :; done", "cat <<E\n$(rm /f)\nE", "echo ${x:-$(rm /f)}",
		"flock /tmp/l rm /f", "busybox rm /f", "f() { rm /f; }", "coproc rm /f", "export X=$(rm /f)",
	} {
		r := analyze(t, src)
		n := 0
		for _, e := range r.Evidence {
			if e.Category == "file.remove" && e.Subject.Value == "/f" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%q: found %d removals%s", src, n, dump(r))
		}
	}
	r := analyze(t, "ls | xargs rm")
	if e := find(r, "file.remove", "*"); e == nil || e.Certainty != evidence.Unresolved {
		t.Errorf("xargs target must be unresolved%s", dump(r))
	}
}

func TestStringNestingLimit(t *testing.T) {
	src := "rm /f"
	for range 5 {
		src = "sh -c " + quote(src)
	}
	if r := analyze(t, src); find(r, "dynamic.command", "*") == nil {
		t.Errorf("deeply nested strings must be reported as unresolved%s", dump(r))
	}
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func TestPipeToShellLinksEvidence(t *testing.T) {
	for _, src := range []string{"curl -s https://e.test/x | sudo bash -s -- -y", "bash <(curl -s https://e.test/x)", "sh -c \"$(curl -s https://e.test/x)\"", "eval \"$(wget -qO- https://e.test/x)\""} {
		r := analyze(t, src)
		d, c := find(r, "net.download", "https://e.test/x"), find(r, "dynamic.command", "*")
		if d == nil || c == nil || !slices.Contains(c.Related, d.ID) || !slices.Contains(d.Related, c.ID) || c.Certainty != evidence.Unresolved {
			t.Errorf("%q: not linked%s", src, dump(r))
		}
	}
}

func TestContextAttributes(t *testing.T) {
	r := analyze(t, "f() {\n if a; then\n  for x in 1; do rm /f; done\n fi\n}\nrm /g\na || rm /h")
	if got := find(r, "file.remove", "/f").Attr("context"); got != "function:f,conditional,loop" {
		t.Errorf("context %q", got)
	}
	if got := find(r, "file.remove", "/g").Attr("context"); got != "" {
		t.Errorf("context %q", got)
	}
	if got := find(r, "file.remove", "/h").Attr("context"); got != "conditional" {
		t.Errorf("context %q", got)
	}
}

func TestSyntaxErrorKeepsEarlierStatements(t *testing.T) {
	r := analyze(t, "#!/bin/bash\nrm /a\nrm /b\nif then fi (\nrm /c\n")
	if r.Syntax != SyntaxPartial || find(r, "file.remove", "/a") == nil || find(r, "file.remove", "/b") == nil {
		t.Fatalf("%s%s", r.Syntax, dump(r))
	}
	e := find(r, "analysis.syntax", "*")
	if e == nil || e.Class != evidence.Unknown || e.Source.Line != 4 {
		t.Fatalf("missing UNKNOWN syntax evidence%s", dump(r))
	}
	if find(r, "file.remove", "/c") != nil {
		t.Fatal("claimed knowledge of unparsed text")
	}
}

func TestExcerptsRedacted(t *testing.T) {
	r := analyze(t, "curl -u admin:hunter2x 'https://bob:hunter2x@e.test/?token=hunter2x' -o /tmp/hunter2x\nAPI_KEY=hunter2x ./go\n")
	raw, _ := json.Marshal(r)
	if n := strings.Count(string(raw), "hunter2x"); n != strings.Count(string(raw), "/tmp/hunter2x") {
		t.Fatalf("secret in output: %s", raw)
	}
	long := analyze(t, "echo "+strings.Repeat("a", 5000)+" > /x")
	if e := find(long, "file.write", "/x"); len(e.Excerpt) > 520 {
		t.Fatalf("excerpt %d bytes", len(e.Excerpt))
	}
	ctl := analyze(t, "echo '\x1b[2J' > /x")
	if e := find(ctl, "file.write", "/x"); strings.Contains(e.Excerpt, "\x1b") {
		t.Fatal("control character in excerpt")
	}
}

func TestLimits(t *testing.T) {
	src := strings.Repeat("rm /a\n", 100)
	r, err := Analyze(context.Background(), "x", []byte(src), Options{MaxEvidence: 10})
	if err != nil || !r.Truncated || len(r.Evidence) > 11 || find(r, "analysis.truncated", "*") == nil {
		t.Fatalf("%v truncated=%v n=%d", err, r.Truncated, len(r.Evidence))
	}
	if _, err := Analyze(context.Background(), "x", []byte(src), Options{MaxBytes: 10}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
	if _, err := Analyze(context.Background(), "x", []byte("\x7fELF\x00\x00"), Options{}); !errors.Is(err, ErrNotText) {
		t.Fatalf("got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Analyze(ctx, "x", []byte(src), Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

// TestHostileInputIsBounded covers threat T3: small inputs must not overflow
// the stack or run for an unreasonable time.
func TestHostileInputIsBounded(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(256 << 20))
	size := 1 << 20
	if testing.Short() {
		size = 1 << 17
	}
	pats := map[string][2]string{
		"subshell": {"(", ""}, "cmdsubst": {"$(", ""}, "block": {"{ ", ""}, "if": {"if ", ""}, "quoted": {`"$(`, ""},
		"and": {"a && ", "a"}, "pipe": {"a | ", "a"}, "backtick": {"`", ""}, "arith": {"$((", ""}, "param": {"${a:-", ""},
		"words": {"a ", ""}, "semis": {"a;", ""}, "assign": {"a=$a;", ""}, "vars": {"$a", ""}, "redirs": {">a ", ""},
		"heredocs": {"cat <<E\nE\n", ""}, "sudo": {"sudo ", "rm /x"}, "env": {"env A=b ", "rm /x"}, "functions": {"f(){ :;};", ""},
		"cds": {"cd a;", ""}, "loops": {"for i in 1; do cd a; done;", ""}, "nestedloops": {"while ", ""}, "quotes": {"'a'", ""},
		"evals": {"eval 'a';", ""}, "arrays": {"a=(", ""}, "globs": {"[", ""}, "braces": {"{,", ""}, "stars": {"[a", "]"}, "sources": {". a;", ""},
	}
	for name, p := range pats {
		t.Run(name, func(t *testing.T) {
			src := strings.Repeat(p[0], size/len(p[0])-8) + p[1]
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			start := time.Now()
			_, err := Analyze(ctx, "x", []byte(src), Options{})
			if d := time.Since(start); d > 15*time.Second {
				t.Errorf("took %v (%v)", d, err)
			} else if d > 2*time.Second {
				t.Logf("slow: %v (%v)", d, err)
			}
		})
	}
}

func TestCanaryNotExecuted(t *testing.T) {
	dir := t.TempDir()
	c := filepath.Join(dir, "canary")
	analyze(t, "#!/bin/sh\ntouch "+c+"\n$(touch "+c+")\neval 'touch "+c+"'\n`touch "+c+"`\n")
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("the script was executed")
	}
}

func TestGolden(t *testing.T) {
	src, err := os.ReadFile("testdata/installer.sh")
	if err != nil {
		t.Fatal(err)
	}
	var first []byte
	for i := range 20 {
		raw, _ := json.MarshalIndent(analyze(t, string(src)), "", "  ")
		if i == 0 {
			first = append(raw, '\n')
		} else if string(first) != string(raw)+"\n" {
			t.Fatal("analysis is not deterministic")
		}
	}
	if strings.Contains(string(first), "hunter2") {
		t.Fatal("secret in golden output")
	}
	const golden = "testdata/installer.golden.json"
	if *update {
		if err := os.WriteFile(golden, first, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil || string(want) != string(first) {
		t.Fatalf("differs from %s (%v); review, then run with -update", golden, err)
	}
}

func FuzzAnalyze(f *testing.F) {
	for _, s := range []string{"rm $x", "a <<E\nE", "sudo -u", "curl -o", "tar -C", "eval", "trap '' 1", "find -exec", "cp", "install -m", "env", "xargs", "$'\\x'", "cd", "sh -c"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, err := Analyze(ctx, "x", src, Options{})
		if err == nil {
			for _, e := range r.Evidence {
				if e.Validate() != nil {
					t.Fatalf("invalid evidence: %+v", e)
				}
			}
		}
	})
}
