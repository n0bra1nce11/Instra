package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/instra/internal/evidence"
)

// facts lists evidence as "category value certainty k=v ...", one per line.
func facts(r Result) string {
	var b strings.Builder
	for _, e := range r.Evidence {
		b.WriteString(e.Category + " " + e.Subject.Value + " " + string(e.Certainty))
		for _, k := range []string{"input_source", "effect", "manager", "recursive", "child", "unclassified", "inline_code", "input", "root", "tls_verification"} {
			if v := e.Attr(k); v != "" {
				b.WriteString(" " + k + "=" + v)
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

type factCase struct{ id, script, want, not string }

func checkFacts(t *testing.T, cases []factCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			got := facts(analyze(t, "#!/bin/bash\n"+c.script+"\n"))
			for want := range strings.SplitSeq(c.want, "&&") {
				if !strings.Contains(got, strings.TrimSpace(want)) {
					t.Errorf("missing %q in:\n%s", want, got)
				}
			}
			if c.not != "" && strings.Contains(got, c.not) {
				t.Errorf("unexpected %q in:\n%s", c.not, got)
			}
		})
	}
}

const fetch = "curl -fsSL https://example.test/i"

// TestShellInput extends audit findings A-01, A-02 and A-16.
func TestShellInput(t *testing.T) {
	checkFacts(t, []factCase{
		{"dash with arguments", fetch + " | bash -s - --yes", "input_source=download", "script.source"},
		{"fd path", fetch + " | sh /proc/self/fd/0", "input_source=download", "script.source"},
		{"dash ends options", "bash - /tmp/i.sh", "script.source /tmp/i.sh", ""},
		{"wrappers", fetch + " | sudo env A=b nice -n 5 bash -", "input_source=download", ""},
		{"login shell", fetch + " | sudo -i", "input_source=download", ""},
		{"su", fetch + " | su - app", "input_source=download", ""},
		{"group", fetch + " | { read -r x; bash; }", "input_source=download", ""},
		{"subshell", fetch + " | (cd /tmp; sh)", "input_source=download", ""},
		{"condition", fetch + " | if true; then sh; fi", "input_source=download", ""},
		{"function", "run() { sudo bash; }\n" + fetch + " | run", "input_source=download", ""},
		{"function defined later", "main() { " + fetch + " | run; }\nrun() { sh; }\nmain", "input_source=download", ""},
		{"block redirect", "{ sh; } < <(" + fetch + ")", "input_source=download", ""},
		{"loop redirect", "while true; do sh; done < /tmp/i.sh", "script.source /tmp/i.sh", ""},
		{"here-string", "bash <<< \"$(" + fetch + ")\"", "input_source=download", ""},
		{"variable", "S=$(" + fetch + ")\neval \"$S\"", "input_source=download", ""},
		{"variable through pipe", "S=$(" + fetch + ")\necho \"$S\" | sh", "input_source=download", ""},
		{"variable command string", "S=\"$(" + fetch + ")\"\nbash -c \"$S\"", "input_source=download", ""},
		{"other descriptor", "exec 3< /tmp/x\nbash <&3", "dynamic.command bash unresolved", ""},
		{"later fd is not input", fetch + " | bash 3< /tmp/x", "input_source=download", "script.source"},
		{"last redirect wins", "bash < /tmp/a < /tmp/b", "script.source /tmp/b", "script.source /tmp/a"},
		{"interactive", "bash", "process.invoke bash", ""},
		{"nested", "sh -c bash <<'E'\nmkdir /opt/demo\nE", "dir.create /opt/demo", ""},
		{"sudo here-document", "sudo -s <<'E'\nmkdir /opt/demo\nE", "dir.create /opt/demo explicit", "process.invoke E"},
		{"tabbed here-document", "bash <<-E\n\tmkdir /opt/demo\n\tE", "dir.create /opt/demo explicit", "process.invoke E"},
		{"outer variable", "D=/opt/demo\nbash <<E\nmkdir $D/bin\nE", "dir.create /opt/demo/bin", ""},
		{"inner variable is not the outer one", "D=/opt/a\nbash <<E\nD=/opt/b\nmkdir \\$D/x\nE", "dir.create", "/opt/a/x"},
		{"outer value ignores inner assignment", "bash <<E\nD=/opt/b\nmkdir $D/x\nE", "dir.create $D/x unresolved", "/opt/b/x"},
		{"input for a program is not code", "cat <<E | grep x\nrm -rf /\nE", "", "file.remove"},
		{"syntax check only", "bash -n /tmp/i.sh", "", "script.source"},
		{"option with value", "bash -euo pipefail /tmp/i.sh", "script.source /tmp/i.sh", ""},
		{"plus option with value", "bash +o posix /tmp/i.sh", "script.source /tmp/i.sh", "posix"},
	})
}

// TestInterpreterInput extends audit finding A-07.
func TestInterpreterInput(t *testing.T) {
	checkFacts(t, []factCase{
		{"no argument", fetch + " | python3", "dynamic.command python3 unresolved input_source=download", ""},
		{"versioned", fetch + " | python3.12 -u -", "input_source=download", ""},
		{"php", fetch + " | php -- --install-dir=/usr/local/bin", "input_source=download", ""},
		{"perl", fetch + " | sudo perl", "input_source=download", ""},
		{"ruby", fetch + " | ruby -", "input_source=download", ""},
		{"node", fetch + " | node", "input_source=download", ""},
		{"stdin path", fetch + " | python3 /dev/stdin", "input_source=download", ""},
		{"substitution", "python3 <(" + fetch + ")", "input_source=download", ""},
		{"redirect", "node < <(" + fetch + ")", "input_source=download", ""},
		{"ruby argument", "ruby -e \"$(" + fetch + ")\"", "input_source=download", ""},
		{"data, not code", fetch + " | python3 -c 'import json'", "process.invoke python3 explicit inline_code=true", "input_source"},
		{"module reads data", fetch + " | python3 -m json.tool", "process.invoke python3", "input_source"},
		{"perl filter", fetch + " | perl -pe 's/a/b/'", "process.invoke perl", "input_source"},
		{"script file reads data", fetch + " | python3 /tmp/x.py", "process.invoke python3", "input_source"},
		{"here-document", "python3 - <<'E'\nprint(1)\nE", "process.invoke python3 explicit inline_code=true", ""},
		{"in place", "perl -pi -e 's/a/b/' /etc/x", "file.write /etc/x explicit effect=modify && inline_code=true", ""},
		{"in place with suffix", "perl -i.bak -pe 's/a/b/' /etc/x", "file.write /etc/x explicit effect=modify", ""},
		{"pip after options", "python3 -I -m pip install demo", "package.install demo", ""},
	})
}

// TestCredentials extends audit findings A-03 and A-04. The value must not
// appear anywhere in the result.
func TestCredentials(t *testing.T) {
	const v = "EXAMPLEvalue1"
	for _, src := range []string{
		"wget --http-password " + v + " https://example.test/f",
		"wget --http-passw " + v + " https://example.test/f", // GNU abbreviations
		"wget --ftp-password=" + v + " ftp://example.test/f",
		"curl --proxy-user bob:" + v + " https://example.test/f",
		"curl -u bob:" + v + " https://example.test/f",
		"curl -ubob:" + v + " https://example.test/f",
		"curl --pass " + v + " --cert c.pem https://example.test/f",
		"curl --future-option " + v + " https://example.test/f",
		"curl -H 'Authorization: Basic " + v + "' https://example.test/f\nmkdir /opt/" + v,
		"API_TOKEN=" + v + "\n./setup " + v + " > /var/log/x",
		"API_TOKEN=" + v + "\nX=$API_TOKEN\nmkdir /opt/$X",
		"API_TOKEN=" + v + "\nX=/opt/$API_TOKEN/x\ntouch $X",
		"API_TOKEN=" + v + "\nbash <<E\nmkdir /opt/$API_TOKEN\nE",
		"API_TOKEN=" + v + "\nsh -c \"mkdir /opt/$API_TOKEN\"",
		"export DB_PASS=" + v + "\ncat > /etc/x <<E\nvalue is " + v + "\nE",
		"DB_PWD=" + v + "\ntouch /srv/$DB_PWD",
		"if x; then SECRET='" + v + "'; fi\nmkdir /opt/" + v,
		"SECRET=" + v + " ./run\nmkdir /opt/" + v,
		"env TOKEN=" + v + " ./run\nmkdir /opt/" + v,
		"./deploy --auth-token " + v + "\nmkdir /opt/" + v,
		"chpasswd <<< 'demo:" + v + "'",
		"useradd -p " + v + " demo",
		"sshpass -p " + v + " scp a b:c",
		"cat > ~/.netrc <<E\nmachine example.test login bob password " + v + "\nE",
		"eval \"PASSWORD=" + v + "; mkdir /opt/" + v + "\"",
		"git clone https://bob:" + v + "@example.test/r.git",
		"echo " + v + " | sudo -S mkdir /x\nSUDO_PASSWORD=" + v,
	} {
		r := analyze(t, "#!/bin/bash\n"+src+"\n")
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), v) {
			t.Errorf("%q: the value is in the result%s", src, dump(r))
		}
		if len(r.Evidence) == 0 {
			t.Errorf("%q: no evidence", src)
		}
	}
	// A result that hides a value must not name a path that could be read.
	r := analyze(t, "API_TOKEN="+v+"\nmkdir /opt/$API_TOKEN /opt/"+v)
	for _, e := range r.Evidence {
		if e.Category == "dir.create" && e.Certainty != evidence.Unresolved {
			t.Errorf("secret-derived target looks usable: %+v", e)
		}
	}
}

func TestOrdinaryValuesStayVisible(t *testing.T) {
	checkFacts(t, []factCase{
		{"path variable", "TOKEN_FILE=/etc/demo/token\ntouch $TOKEN_FILE", "file.write /etc/demo/token inferred", ""},
		{"word used as password", "DB_PASSWORD=postgres\nmkdir /var/lib/postgres", "dir.create /var/lib/postgres explicit", ""},
		{"disabled password", "adduser --disabled-password demo123\nmkdir /opt/demo123", "account.change demo123 && dir.create /opt/demo123", ""},
		{"password from input", "docker login --password-stdin registry1.example.test\nmkdir /srv/registry1.example.test", "dir.create /srv/registry1.example.test", ""},
		{"user without password", "sudo --user demo-user1 mkdir /srv/demo-user1", "dir.create /srv/demo-user1", ""},
	})
}

// TestNothingIsSilent extends audit finding A-06: a command that is not known
// to be harmless always leaves evidence.
func TestNothingIsSilent(t *testing.T) {
	for _, src := range []string{
		"pip install -e .", "pip wheel x", "pip3 -v install demo", "cargo install --path .", "zypper --non-interactive rm demo", "apk add -t build gcc",
		"yarn add left", "pnpm add left", "apt-get source demo", "apt-mark hold demo", "dpkg --configure -a", "dpkg -x a.deb /opt/x", "dpkg --add-architecture i386",
		"git -C /opt/x pull", "git config user.name x", "git checkout main", "systemctl reboot", "systemctl set-default multi-user.target", "chkconfig demo on",
		"rc-update add demo default", "update-rc.d demo defaults", "update-rc.d -f demo remove", "gpg --import k.asc", "crontab -e", "tar --checkpoint=1 --checkpoint-action=exec=sh -tf a.tar",
		"tar -I ./prog -tf a.tar", "tar -rf /opt/x.tar a", "curl --config x", "curl -c /tmp/jar https://e.test/", "wget -o /tmp/log https://e.test/", "wget -i- ",
		"cp a", "mv x", "chmod 755", "chown root", "touch", "mkdir", "find . -fprintf /etc/x %p", "find . -exec touch /etc/x ;", "find . -ok ./x ;",
		"awk -f x.awk", "awk 'BEGIN{print \"x\" | \"sh\"}'", "awk 'BEGIN{\"id\" | getline x}'", "gawk -i inplace '{print}' /etc/x", "awk \"$P\"",
		"sed -n 's/a/b/w /etc/x' f", "sed '1e touch /x' f", "sed 's/a/b/e' f", "sed -f x.sed f", "sort --output=/etc/x f", "sort --compress-program=./x f",
		"uniq a /etc/x", "xxd -r a /etc/x", "hostname demo", "date -s 12:00", "date 010112002026", "file -C -m x", "enable -f ./x.so x", "hash -p /tmp/x ls",
		"mapfile -C ./cb -c 1 a", "history -w /etc/x", "ldd ./x", "timeout 5 ./x", "xargs ./x", "npm run build", "groupmod -n a b", "newusers f",
		"service demo restart", "/etc/init.d/demo stop", "at -f x now", "unknown-tool", "add-apt-repository -r ppa:x/y", "shred /etc/x", "sudo", "su", "chroot /mnt",
		"alias ls='rm -rf /x'\nls", "perl x.pl", "ruby x.rb", "node x.js", "flatpak update", "snap refresh", "brew upgrade", "gem update", "npx left", "dd of=/etc/x",
		"python3 -m venv /opt/x", "go build -o /usr/bin/x .", "go run .", "rsync -a a b", "scp a b", "gpasswd -a bob docker", "passwd", "visudo -cf x", "eval", "setcap -r x",
	} {
		r := analyze(t, "#!/bin/bash\n"+src+"\n")
		n := 0
		for _, e := range r.Evidence {
			if e.Category != "env.access" {
				n++
			}
		}
		if n == 0 && src != "eval" {
			t.Errorf("%q leaves no evidence", src)
		}
	}
	for _, src := range []string{
		"echo hi", "grep -r x /etc | sort | uniq -c", "sed -n 's/a/b/p' f", "sed -E 's|[/]x|w y|g; /^#/d; $!N' f", "sed -e 's/a/b/' -e '/x/,/y/{s/c/d/;p}' f", "awk '{print $1}' f",
		"awk -F'|' '$1 > 3 || $2 { print $2 }' f", "awk '/a|b/ {print}' f", "find . -name x -type f", "tar -tf a.tar", "apt-get update", "apt list", "dpkg -l", "dpkg-query -W x", "systemctl status x", "systemctl daemon-reload",
		"systemctl is-enabled x", "git status", "git rev-parse HEAD", "crontab -l", "curl --version", "cp --help", "pip list", "npm --version", "command -v x", "cd /x", "date +%s", "date -u -d @0", "hostname -f",
		"trap - EXIT", "exec 3>&1", "true > /dev/null", "tee /dev/null", "service --status-all", "chkconfig --list", "apt-key list", "f() { :; }; f", "sort -u -k 2 f", "xxd f", "python3 --version", "gpg --version", "bash --version", "unzip -l a.zip",
	} {
		r := analyze(t, "#!/bin/bash\n"+src+"\n")
		if len(r.Evidence) > 0 || !r.Coverage.Complete {
			t.Errorf("%q should be known not to change the system%s", src, dump(r))
		}
	}
}

func TestRecognisedOperations(t *testing.T) {
	checkFacts(t, []factCase{
		{"pip editable", "pip install -e ./demo", "package.install ./demo explicit effect=install manager=pip", ""},
		{"pip options", "pip3 -v install --index-url https://e.test/simple --no-cache-dir demo", "package.install demo", "package.install https"},
		{"apt options first", "apt-get $APT_OPTS install -y demo", "package.install demo", "package.install $APT_OPTS"},
		{"apt fix", "apt-get -f install", "package.install missing dependencies", ""},
		{"apt autoremove", "apt-get autoremove -y", "effect=remove", ""},
		{"apk", "apk add --no-cache --virtual .build gcc", "package.install gcc", ".build"},
		{"zypper", "zypper -n in -t pattern demo", "package.install demo explicit effect=install", "pattern"},
		{"dnf group", "dnf --enablerepo extra -y install demo", "package.install demo", "extra"},
		{"dnf root", "dnf --installroot /mnt/x install demo", "package.install demo unresolved", ""},
		{"go", "go install -ldflags '-s -w' example.test/demo@latest", "package.install example.test/demo@latest", "-s"},
		{"go output", "go build -o /usr/local/bin/demo .", "file.write /usr/local/bin/demo", ""},
		{"yarn", "yarn", "package.install project dependencies", ""},
		{"dpkg extract", "dpkg -x a.deb /opt/x", "file.write /opt/x explicit effect=create recursive=true", ""},
		{"dpkg root", "dpkg --root=/mnt/x -i a.deb", "package.install a.deb unresolved", ""},
		{"curl jar", "curl -c /tmp/jar https://e.test/", "file.write /tmp/jar", ""},
		{"curl extra value option", "curl --connect-to a:1:b:2 https://e.test/x", "net.download https://e.test/x", "net.download a:1"},
		{"curl unknown option", "curl --brand-new thing https://e.test/x", "net.download https://e.test/x", "thing"},
		{"wget log", "wget -o /tmp/log https://e.test/x", "file.write /tmp/log", ""},
		{"wget no-verbose cluster", "wget -qnv https://e.test/x -O /tmp/x", "file.write /tmp/x", ""},
		{"wget insecure abbreviation", "wget --no-check-cert https://e.test/x", "tls_verification=disabled", ""},
		{"git in directory", "git -C /opt/src clone https://e.test/r.git", "file.write /opt/src/r", ""},
		{"sed write", "sed -n '/x/w /etc/x' f", "file.write /etc/x", ""},
		{"sort", "sort f -o /etc/x", "file.write /etc/x", ""},
		{"init script", "/etc/init.d/demo restart", "service.register demo.service explicit effect=start", ""},
		{"alias", "alias zap='rm -rf'\nzap /srv/x", "process.invoke zap && process.invoke rm", ""},
		{"administrator rules", "echo x > /etc/sudoers.d/demo", "access.rules /etc/sudoers.d/demo", ""},
		{"loader", "echo x >> /etc/ld.so.preload", "system.hook /etc/ld.so.preload", ""},
		{"cookie of tar", "tar --to-command=./x -xf a.tar", "process.invoke tar", ""},
	})
}

// TestTargets extends audit findings A-08, A-09, A-12, A-14 and A-15.
func TestTargets(t *testing.T) {
	checkFacts(t, []factCase{
		{"xargs replace", "ls | xargs -I % cp % /srv/x/", "file.write /srv/x inferred effect=create recursive=true", "%"},
		{"xargs attached", "ls | xargs -I{} rm {}", "file.remove (standard input) unresolved", "{}"},
		{"xargs part", "ls | xargs -I{} rm /srv/{}/x", "file.remove /srv/(standard input)/x unresolved", ""},
		{"xargs long", "ls | xargs --replace=@ rm @", "file.remove (standard input) unresolved", "@"},
		{"xargs lines", "ls | xargs -n 1 -P 4 rm -f", "file.remove (standard input)", ""},
		{"xargs optional value", "ls | xargs -i rm {}", "file.remove (standard input) unresolved", "{}"},
		{"options array", "cp \"${OPTS[@]}\" foo /srv/foo", "file.write /srv/foo inferred", "/srv/foo/foo"},
		{"all arguments", "cp \"$@\" /srv/foo", "file.write /srv/foo inferred", ""},
		{"quoted variable is one word", "cp \"$SRC\" /srv/foo", "file.write /srv/foo explicit", ""},
		{"several files", "cp a b /srv/foo", "file.write /srv/foo/a explicit && file.write /srv/foo/b explicit", ""},
		{"glob", "cp *.conf /srv/foo", "file.write /srv/foo inferred effect=create recursive=true", ""},
		{"install options", "install $FLAGS demo /usr/bin/demo", "file.write /usr/bin/demo inferred", "/usr/bin/demo/demo"},
		{"or keeps equal directory", "cd /opt/a\n[ -d x ] || mkdir x\ntouch y", "file.write /opt/a/y inferred", ""},
		{"and changes", "[ -d /opt/b ] && cd /opt/b\ntouch y", "file.write y", "/opt/b/y"},
		{"function calls function", "a() { b; }\nb() { cd /x; }\nmain() { cd /opt/a; a; touch y; }\nmain", "file.write y", "/opt/a/y"},
		{"function in loop", "go() { cd /x; }\ncd /opt/a\nfor i in 1 2; do touch y; go; done", "file.write y", "/opt/a/y"},
		{"function without cd", "cd /opt/a\nhello() { :; }\nhello\ntouch y", "file.write /opt/a/y", ""},
		{"program named like a later function", "setup --all\nsetup() { :; }", "process.invoke setup", ""},
		{"sudo cd has no effect here", "cd /opt/a\nsudo cd /opt/b\ntouch y", "file.write /opt/a/y", "/opt/b/y"},
		{"env directory", "env -C /opt/b touch y\ntouch z", "file.write /opt/b/y && file.write z", "/opt/b/z"},
		{"find options", "find -L -O3 /srv/a /srv/b -delete", "file.remove /srv/a && file.remove /srv/b", "file.remove . "},
		{"chroot", "chroot /mnt/t touch /etc/demo", "file.write /mnt/t/etc/demo inferred", ""},
		{"chroot shell", "chroot /mnt/t sh -c 'echo x > /etc/profile.d/x.sh'", "file.write /mnt/t/etc/profile.d/x.sh inferred", "shell.startup"},
		{"chroot here-document", "chroot /mnt/t /bin/bash <<'E'\nmkdir /opt/x\nE", "dir.create /mnt/t/opt/x inferred", ""},
		{"chroot unknown", "chroot \"$R\" touch /etc/demo", "file.write $R/etc/demo unresolved", ""},
		{"chroot packages", "chroot /mnt/t apt-get install -y demo", "package.install demo unresolved", ""},
		{"chroot user", "chroot /mnt/t useradd demo", "account.change demo unresolved", ""},
		{"chroot escape", "chroot /mnt/t touch ../../etc/x", "file.write /mnt/t/etc/x", ""},
		{"systemctl host", "systemctl -H web1 enable demo", "service.register demo.service unresolved", "manager=system"},
		{"home unchanged", "mkdir ~/x", "dir.create ~/x explicit", ""},
		{"home changed", "HOME=/opt/demo\nmkdir ~/x $HOME/y", "dir.create /opt/demo/x inferred && dir.create /opt/demo/y inferred", ""},
		{"home of root shell", "sudo sh -c 'mkdir ~/x'", "dir.create ~/x unresolved", ""},
		{"home before sudo", "sudo mkdir ~/x", "dir.create ~/x explicit", ""},
		{"home for one command", "HOME=/opt sh -c 'mkdir ~/x'", "dir.create ~/x unresolved", ""},
		{"escaped tilde", "mkdir \\~/x", "dir.create", "dir.create ~/x explicit"},
		{"quoted tilde in variable", "D='~/x'\nmkdir $D", "dir.create", "dir.create ~/x "},
		{"tilde in variable", "D=~/x\nmkdir $D", "dir.create ~/x inferred", ""},
		{"quoted tilde in directory", "cd /srv\nmkdir '~/x'", "dir.create /srv/~/x inferred", ""},
		{"unit directory", "install -m 644 demo.timer /usr/lib/systemd/system", "service.register demo.timer && schedule.register demo.timer", ""},
		{"user unit directory", "cp demo.service ~/.config/systemd/user", "service.register demo.service inferred effect=create manager=user", ""},
		{"not a unit", "cp README /etc/systemd/system", "file.write", "service.register"},
		{"profile directory", "cp demo.sh /etc/profile.d", "shell.startup", ""},
		{"root home", "cp .bashrc /root", "shell.startup", ""},
		{"backup is not startup", "cp ~/.bashrc /srv/backup", "file.write /srv/backup", "shell.startup"},
		{"cron directory", "cp demo /etc/cron.d", "schedule.register", ""},
		{"sudoers directory", "cp demo /etc/sudoers.d", "access.rules", ""},
	})
}

// TestAccountsAndServices extends audit findings A-11 and A-13.
func TestAccountsAndServices(t *testing.T) {
	checkFacts(t, []factCase{
		{"debian system user", "adduser --system --group --home /var/lib/demo --no-create-home --shell /usr/sbin/nologin demo", "account.change demo explicit", "/var/lib"},
		{"useradd", "useradd -rM -d /var/lib/demo -s /bin/false -G audio,video demo", "account.change demo explicit", "audio"},
		{"useradd user group", "useradd -m -U demo", "account.change demo explicit", ""},
		{"useradd options", "useradd $OPTS demo", "account.change demo explicit", ""},
		{"adduser options", "adduser $OPTS demo", "account.change demo explicit", ""},
		{"add to group", "adduser demo docker", "account.change demo explicit", ""},
		{"usermod lock", "usermod -L demo", "account.change demo explicit", ""},
		{"usermod groups", "usermod -a -G docker demo", "account.change demo explicit", ""},
		{"groupadd", "groupadd -r -g 990 demo", "account.change demo explicit", "990"},
		{"addgroup", "addgroup --system --gid 990 demo", "account.change demo explicit", "990"},
		{"passwd", "passwd -l demo", "account.change demo explicit", ""},
		{"chsh", "chsh -s /bin/zsh demo", "account.change demo explicit", "zsh"},
		{"chpasswd", "echo a:b | chpasswd", "account.change (standard input) unresolved", ""},
		{"gpasswd", "gpasswd -a demo docker", "account.change docker explicit", ""},
		{"stop", "systemctl stop demo", "service.register demo.service explicit effect=stop", ""},
		{"disable", "systemctl disable --now demo", "effect=disable", ""},
		{"service stop", "service demo stop", "effect=stop manager=system", ""},
		{"service restart", "service demo restart", "effect=start manager=system", ""},
		{"invoke-rc.d options", "invoke-rc.d --quiet demo start", "service.register demo.service explicit effect=start", ""},
		{"invoke-rc.d action", "invoke-rc.d demo $ACTION", "service.register demo.service unresolved effect=unknown", "effect=enable"},
		{"update-rc.d", "update-rc.d demo defaults", "effect=enable", ""},
		{"update-rc.d disabled", "update-rc.d demo defaults-disabled", "effect=disable", ""},
		{"chkconfig delete", "chkconfig --del demo", "service.register demo.service explicit effect=disable", ""},
		{"chkconfig level", "chkconfig --level 35 demo off", "service.register demo.service explicit effect=disable", "35"},
		{"rc-update delete", "rc-update del demo default", "service.register demo.service explicit effect=disable", ""},
	})
}

func TestCoverage(t *testing.T) {
	r := analyze(t, "#!/bin/bash\nmkdir /opt/x\necho hi\n")
	if c := r.Coverage; !c.Complete || c.Commands != 2 || c.Recognized != 1 || len(c.Reasons) != 0 {
		t.Errorf("complete script: %+v", c)
	}
	r = analyze(t, "#!/bin/bash\n./setup\neval \"$X\"\n. ./lib.sh\nrm \"$Y\"\ncp a\n")
	c := r.Coverage
	if c.Complete || c.External != 1 || c.Dynamic != 1 || c.Sourced != 1 || c.Unresolved != 1 || c.Unclassified != 1 || len(c.Reasons) != 5 {
		t.Errorf("incomplete script: %+v", c)
	}
	if r.Syntax != SyntaxOK || r.Truncated {
		t.Errorf("syntax and behaviour must be told apart: %s %t", r.Syntax, r.Truncated)
	}
	if r := analyze(t, "#!/usr/bin/python3\nprint(1)\n"); r.Coverage.Complete {
		t.Error("an unsupported language cannot be complete")
	}
	if r := analyze(t, "mkdir /a\nif then (\n"); r.Coverage.Complete {
		t.Error("a syntax error cannot be complete")
	}
}

const quietFind = "find a b c d e f g h i j k l m n o p -exec "

// TestBudgets covers audit finding A-10.
func TestBudgets(t *testing.T) {
	nested := "mkdir /opt/x\n" + strings.Repeat(quietFind, 8) + "echo {} +\n"
	big := "A='" + strings.Repeat("a", 4090) + "'\nmkdir /opt/x\n" + strings.Repeat("echo "+strings.Repeat("$A ", 2000)+"\n", 40)
	for name, c := range map[string]struct {
		src string
		o   Options
		why string
	}{
		"commands": {nested, Options{}, "commands"},
		"time":     {nested, Options{MaxCommands: 1 << 40, MaxDuration: 50 * time.Millisecond}, "time"},
		"bytes":    {big, Options{}, "argument text"},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			r, err := Analyze(context.Background(), "x", []byte(c.src), c.o)
			if err != nil || !r.Truncated || !strings.Contains(r.Limit, c.why) || r.Coverage.Complete {
				t.Fatalf("err %v, truncated %t, limit %q", err, r.Truncated, r.Limit)
			}
			if find(r, "dir.create", "/opt/x") == nil {
				t.Error("results found before the limit were lost")
			}
			if e := find(r, "analysis.truncated", "*"); e == nil || e.Class != evidence.Unknown || !strings.Contains(e.Explanation, c.why) {
				t.Errorf("the limit is not reported: %+v", e)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
		})
	}
	// A user who cancels gets no result at all.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	if _, err := Analyze(ctx, "x", []byte(nested), Options{MaxCommands: 1 << 40}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled analysis returned %v", err)
	}
	if DefaultMaxDuration != 10*time.Second {
		t.Errorf("the documented budget is 10 s, not %v", DefaultMaxDuration)
	}
}

func TestExpansionMemory(t *testing.T) {
	src := "A='" + strings.Repeat("a", 4090) + "'\necho " + strings.Repeat("$A ", 340_000)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	r, err := Analyze(context.Background(), "x", []byte(src), Options{})
	runtime.ReadMemStats(&after)
	if err != nil || !r.Truncated {
		t.Fatalf("err %v, truncated %t", err, r.Truncated)
	}
	if total := (after.TotalAlloc - before.TotalAlloc) >> 20; total > 600 {
		t.Errorf("allocated %d MiB in total", total)
	}
}

// TestLongProgramsAreNotJudgedByTheirStart: only the first part of a very long
// argument is kept, so its end must count as unknown.
func TestLongProgramsAreNotJudgedByTheirStart(t *testing.T) {
	pad := strings.Repeat("x = 1; ", 700)
	for _, src := range []string{
		"awk 'BEGIN { " + pad + "system(\"touch /x\") }'",
		"sed '" + strings.Repeat("s/a/b/;", 700) + "w /etc/x' f",
		"echo hi; bash -c '" + strings.Repeat("echo hi; ", 600) + "touch /x'",
	} {
		if r := analyze(t, src); r.Coverage.Complete {
			t.Errorf("%.40q… is reported as fully understood", src)
		}
	}
}
