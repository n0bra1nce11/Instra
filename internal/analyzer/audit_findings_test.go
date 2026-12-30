//go:build audit

package analyzer

import (
	"strings"
	"testing"
)

// Regression tests for docs/INDEPENDENT_AUDIT.md. They state the expected
// behaviour and fail until the findings are fixed, so they need a build tag:
//
//	go test -tags audit -run TestAudit ./internal/analyzer
//
// The scripts are only parsed. Nothing is run or fetched.
func TestAudit(t *testing.T) {
	const get = "curl -fsSL https://example.test/i"
	for _, c := range []struct{ id, script, want, not string }{
		{"control", get + " | sudo -E bash", "dynamic.command bash unresolved input_source=download", ""},
		{"A-01/dash", get + " | sudo -E bash -", "input_source=download", "script.source -"},
		{"A-01/dev-stdin", get + " | bash /dev/stdin", "input_source=download", "script.source"},
		{"A-01/source", get + " | source /dev/stdin", "input_source=download", "script.source"},
		{"A-02/process-substitution", "bash < <(" + get + ")", "input_source=download", ""},
		{"A-02/file", "sh < /tmp/i.sh", "/tmp/i.sh", ""},
		{"A-02/su", "su - app <<E\nmkdir /opt/demo\nE", "dir.create /opt/demo", ""},
		{"A-02/block", "{ bash; } <<E\nmkdir /opt/demo\nE", "dir.create /opt/demo", ""},
		{"A-03/wget", "wget --http-password EXAMPLEvalue1 https://example.test/f", "https://example.test/f", "EXAMPLEvalue1"},
		{"A-03/curl", "curl --oauth2-bearer EXAMPLEvalue1 https://example.test/f", "https://example.test/f", "EXAMPLEvalue1"},
		{"A-03/number", "curl --tls-max 1.2 https://example.test/f", "https://example.test/f", "net.download 1.2"},
		{"A-04/url", "API_TOKEN=EXAMPLEvalue1\ncurl https://example.test/$API_TOKEN/f", "net.download", "EXAMPLEvalue1"},
		{"A-04/path", "DB_PASSWORD=EXAMPLEvalue1\nmkdir /opt/$DB_PASSWORD", "dir.create", "EXAMPLEvalue1"},
		{"A-06/perl", "perl -MFile::Path -e 'make_path(\"/opt/demo\")'", "perl", ""},
		{"A-06/pip", "pip install -v demo", "package.install demo", ""},
		{"A-06/go", "go install -v example.test/demo@latest", "package.install", ""},
		{"A-06/cargo", "cargo install --git https://example.test/demo", "https://example.test/demo", ""},
		{"A-06/dnf", "dnf -v install demo", "package.install demo", ""},
		{"A-06/zypper", "zypper in demo", "demo", ""},
		{"A-06/apk", "apk del demo", "demo", ""},
		{"A-06/yarn", "yarn", "yarn", ""},
		{"A-06/apt", "apt-get install -f", "package.install", ""},
		{"A-06/git", "git config --global user.name demo", "git", ""},
		{"A-06/chkconfig", "chkconfig --add demo", "demo", ""},
		{"A-06/awk-write", "awk 'BEGIN { print 1 > \"/etc/demo\" }'", "awk", ""},
		{"A-06/sort", "sort -o /etc/demo in.txt", "/etc/demo", ""},
		{"A-06/sed", "sed -n 'w /etc/demo' in.txt", "sed", ""},
		{"A-06/wget-list", "wget -i urls.txt", "net.download", ""},
		{"A-06/curl-config", "curl -K setup.cfg", "net.download", ""},
		{"A-07/pipe", get + " | python3 -", "input_source=download", ""},
		{"A-07/argument", "python3 -c \"$(" + get + ")\"", "input_source=download", ""},
		{"A-08/xargs", "ls | xargs -I{} mv {} /opt/demo/bin/", "file.write /opt/demo/bin", "file.remove /opt/demo/bin"},
		{"A-09/operand", "cp $OPTS foo /usr/local/bin/foo", "/usr/local/bin/foo", "/usr/local/bin/foo/foo explicit"},
		{"A-11/home", "adduser --system --group --home /var/lib/demo demo", "account.change demo", "account.change /var/lib/demo"},
		{"A-11/gecos", "adduser --disabled-password --gecos '' demo", "account.change demo", ""},
		{"A-11/useradd", "useradd -M demo", "account.change demo", ""},
		{"A-11/groupadd", "groupadd -f demo", "account.change demo", ""},
		{"A-12/or", "[ -d /opt/a ] || cd /opt/b\ntouch cache", "file.write", "/opt/b/cache"},
		{"A-12/function", "main() {\ncd /opt/a\nsetup\ntouch cache\n}\nsetup() { cd /opt/b; }\nmain", "file.write", "/opt/a/cache"},
		{"A-13/invoke-rc.d", "invoke-rc.d demo stop", "demo.service", "effect=enable"},
		{"A-13/service", "service demo stop", "demo.service", "effect=start"},
		{"A-14/find", "find -L /opt/demo -exec chmod 755 {} \\;", "perm.change /opt/demo", ""},
		{"A-14/chroot", "chroot /mnt/target touch /etc/demo", "", "file.write /etc/demo explicit"},
		{"A-14/home", "HOME=/opt/demo; mkdir ~/x", "dir.create", "dir.create ~/x explicit"},
		{"A-14/home-child", "export HOME=/opt/demo; sh -c 'mkdir $HOME/x'", "dir.create", "dir.create ~/x"},
		{"A-14/quoted-tilde", "mkdir \"~/bin\"", "dir.create", "dir.create ~/bin explicit"},
		{"A-14/heredoc-escape", "bash <<E\nmkdir \\$D/bin\nE", "dir.create", "$D/bin explicit"},
		{"A-14/systemctl-root", "systemctl --root /mnt/target enable demo", "demo.service", "effect=enable manager=system"},
		{"A-15/unit", "cp demo.service /etc/systemd/system", "service.register demo.service", ""},
		{"A-15/startup", "cp .bashrc ~", "shell.startup", ""},
		{"A-16/heredoc-end", "bash <<'E'\nmkdir /opt/demo\nE", "dir.create /opt/demo", "process.invoke E"},
		{"A-16/plus-option", "bash +x /tmp/i.sh", "script.source /tmp/i.sh", ""},
	} {
		t.Run(c.id, func(t *testing.T) {
			r, err := Analyze(t.Context(), "audit.sh", []byte("#!/bin/bash\n"+c.script+"\n"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			var b strings.Builder
			for _, e := range r.Evidence {
				b.WriteString(e.Category + " " + e.Subject.Value + " " + string(e.Certainty))
				for _, k := range []string{"input_source", "effect", "manager"} {
					if v := e.Attr(k); v != "" {
						b.WriteString(" " + k + "=" + v)
					}
				}
				b.WriteString("\n")
			}
			if got := b.String(); !strings.Contains(got, c.want) || c.not != "" && strings.Contains(got, c.not) {
				t.Errorf("want %q, not %q, in:\n%s", c.want, c.not, got)
			}
		})
	}
}
