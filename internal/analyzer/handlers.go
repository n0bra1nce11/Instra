package analyzer

import (
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/pathinfo"
)

type (
	wrapper func(w *walker, name string, args []word, sc scope, from int)
	handler func(w *walker, name string, args []word, sc scope)
)

var (
	wrappers map[string]wrapper
	handlers map[string]handler
)

func init() {
	prefix := func(short, long string, skip int) wrapper {
		return func(w *walker, _ string, args []word, sc scope, from int) {
			_, rest := options(args, short, long, true)
			if len(rest) >= skip {
				w.command(rest[skip:], sc, from)
			}
		}
	}
	wrappers = map[string]wrapper{
		"sudo": elevate("ugprhCcDTRU", "user group prompt host chdir chroot role type other-user command-timeout close-from"),
		"doas": elevate("uC", ""), "pkexec": elevate("", "user"), "su": switchUser, "runuser": switchUser,
		"nohup": prefix("", "", 0), "setsid": prefix("", "", 0), "exec": prefix("a", "", 0), "builtin": prefix("", "", 0), "busybox": prefix("", "", 0),
		"nice": prefix("n", "adjustment", 0), "ionice": prefix("cnpPu", "class classdata", 0), "stdbuf": prefix("ioe", "input output error", 0),
		"time": prefix("fo", "format output", 0), "timeout": prefix("ks", "kill-after signal", 1), "chroot": prefix("", "", 1),
		"command": func(w *walker, _ string, args []word, sc scope, from int) {
			f, rest := options(args, "", "", true)
			if !f.has("v", "V") {
				w.command(rest, sc, from)
			}
		},
		"env": func(w *walker, _ string, args []word, sc scope, from int) {
			f, rest := options(args, "uCS", "unset chdir split-string", true)
			if s, ok := f.get("S", "split-string"); ok {
				w.runText("env -S", s, sc, from)
				return
			}
			w.command(skipAssignments(rest), sc, from)
		},
		"flock": func(w *walker, _ string, args []word, sc scope, from int) {
			_, rest := options(args, "wE", "timeout conflict-exit-code", true)
			if len(rest) > 2 && rest[1].text == "-c" {
				w.runText("flock -c", rest[2], sc, from)
			} else if len(rest) > 1 {
				w.command(rest[1:], sc, from)
			}
		},
		"xargs": func(w *walker, _ string, args []word, sc scope, from int) {
			_, rest := options(args, "IinLPsdaE", "replace max-args max-lines max-procs max-chars delimiter arg-file eof", true)
			if len(rest) > 0 {
				in := word{text: "(standard input)", cert: evidence.Unresolved}
				w.command(append(append([]word{}, rest...), in), sc, from)
			}
		},
		"eval": func(w *walker, _ string, args []word, sc scope, from int) {
			if len(args) == 0 {
				return
			}
			joined := word{cert: evidence.Explicit, node: args[0].node}
			var parts []string
			for _, a := range args {
				parts = append(parts, a.text)
				joined.cert = weaker(joined.cert, a.cert)
			}
			joined.text = strings.Join(parts, " ")
			w.runText("eval", joined, sc, from)
			w.dir = cwd{}
		},
		"trap": func(w *walker, _ string, args []word, sc scope, from int) {
			_, rest := options(args, "", "", true)
			if len(rest) > 1 && rest[0].text != "" && rest[0].text != "-" {
				w.runText("trap", rest[0], sc.tag("trap"), from)
			}
		},
		"sh": shell, "bash": shell, "dash": shell, "zsh": shell, "ksh": shell, "ash": shell,
		".": source, "source": source, "find": findCmd,
	}
	handlers = map[string]handler{
		"cd": func(w *walker, _ string, args []word, _ scope) {
			_, pos := options(args, "", "", false)
			if len(pos) == 0 {
				w.dir = cwd{"~", true}
				return
			}
			t := w.path(pos[0])
			w.dir = cwd{t.raw, t.cert != evidence.Unresolved && t.kind == "path" && pos[0].text != "-" && !strings.Contains(t.raw, "..")}
			if !w.dir.known {
				w.dir = cwd{}
			}
		},
		"pushd": func(w *walker, _ string, _ []word, _ scope) { w.dir = cwd{} },
		"popd":  func(w *walker, _ string, _ []word, _ scope) { w.dir = cwd{} },
		"tee": func(w *walker, _ string, args []word, sc scope) {
			f, pos := options(args, "", "", false)
			effect := "create"
			if f.has("a", "append") {
				effect = "modify"
			}
			for _, a := range pos {
				w.write(a, sc, attrs{"effect": effect, "via": "tee"})
			}
		},
		"cp": copyFiles, "mv": copyFiles, "install": copyFiles, "ln": copyFiles,
		"touch": func(w *walker, _ string, args []word, sc scope) {
			_, pos := options(args, "drt", "date reference time", false)
			for _, a := range pos {
				w.write(a, sc, attrs{"effect": "create", "via": "touch"})
			}
		},
		"truncate": func(w *walker, _ string, args []word, sc scope) {
			_, pos := options(args, "sr", "size reference", false)
			for _, a := range pos {
				w.write(a, sc, attrs{"effect": "modify", "via": "truncate"})
			}
		},
		"dd": func(w *walker, _ string, args []word, sc scope) {
			for _, a := range args {
				if v, ok := strings.CutPrefix(a.text, "of="); ok {
					w.write(word{text: v, cert: a.cert}, sc, attrs{"effect": "modify", "via": "dd"})
				}
			}
		},
		"sed": inPlace, "perl": inPlace,
		"tar": extractTar,
		"unzip": func(w *walker, _ string, args []word, sc scope) {
			f, pos := options(args, "dxP", "", false)
			if len(pos) == 0 || f.has("l", "t", "p", "v", "Z", "z") {
				return
			}
			dir, ok := f.get("d")
			if !ok {
				dir = word{text: ".", cert: evidence.Explicit}
			}
			w.write(dir, sc, attrs{"effect": "create", "via": "unzip", "recursive": "true"})
		},
		"gpg": func(w *walker, _ string, args []word, sc scope) {
			f, _ := options(args, "ou", "output keyserver recv-keys keyring homedir import-options", false)
			if o, ok := f.get("o", "output"); ok {
				w.write(o, sc, attrs{"effect": "create", "via": "gpg"})
			}
			if o, ok := f.get("keyring"); ok && f.has("import", "recv-keys") {
				w.write(o, sc, attrs{"effect": "modify", "via": "gpg"})
			}
		},
		"rm": remove, "rmdir": remove, "unlink": remove, "shred": remove,
		"mkdir": func(w *walker, _ string, args []word, sc scope) {
			f, pos := options(args, "m", "mode", false)
			m, _ := f.get("m", "mode")
			for _, a := range pos {
				w.onPath("dir.create", a, sc, attrs{"effect": "create", "mode": clean(m.text)})
			}
		},
		"mktemp": func(w *walker, _ string, args []word, sc scope) {
			category := "file.write"
			if f, _ := options(args, "p", "suffix tmpdir", false); f.has("d", "directory") {
				category = "dir.create"
			}
			w.emit(category, "path", "temporary path", evidence.Unresolved, sc, attrs{"effect": "create", "via": "mktemp"})
		},
		"apt": apt, "apt-get": apt, "aptitude": apt, "dpkg": dpkg, "gdebi": dpkg,
		"pip": manager("pip", "install"), "pip3": manager("pip", "install"), "pipx": manager("pipx", "install"),
		"npm": npm, "pnpm": npm, "yarn": npm,
		"gem": manager("gem", "install"), "cargo": manager("cargo", "install"), "go": manager("go", "install"),
		"snap": manager("snap", "install"), "flatpak": manager("flatpak", "install"), "dnf": manager("dnf", "install"),
		"yum": manager("yum", "install"), "zypper": manager("zypper", "install"), "brew": manager("brew", "install"), "apk": manager("apk", "add"),
		"python": python, "python3": python,
		"curl": curl, "wget": wget, "git": git,
		"aria2c": fetchAny, "scp": fetchAny, "sftp": fetchAny, "rsync": fetchAny, "ftp": fetchAny, "svn": fetchAny, "nc": fetchAny, "ncat": fetchAny,
		"chmod": func(w *walker, _ string, args []word, sc scope) {
			f, pos := modeArgs(args)
			if len(pos) < 2 {
				return
			}
			for _, a := range pos[1:] {
				w.onPath("perm.change", a, sc, attrs{"effect": "mode", "mode": clean(pos[0].text), "recursive": recursive(f)})
			}
		},
		"chown": chown, "chgrp": chown,
		"setcap": func(w *walker, _ string, args []word, sc scope) {
			_, pos := options(args, "n", "", false)
			for i := 0; i+1 < len(pos); i += 2 {
				w.onPath("perm.change", pos[i+1], sc, attrs{"effect": "mode", "capabilities": clean(pos[i].text)})
			}
		},
		"setfacl": func(w *walker, _ string, args []word, sc scope) {
			f, pos := options(args, "mxMX", "modify remove set", false)
			for _, a := range pos {
				w.onPath("perm.change", a, sc, attrs{"effect": "mode", "acl": "true", "recursive": recursive(f.has("R", "recursive"))})
			}
		},
		"chattr": func(w *walker, _ string, args []word, sc scope) {
			for _, a := range args {
				if !strings.HasPrefix(a.text, "-") && !strings.HasPrefix(a.text, "+") && !strings.HasPrefix(a.text, "=") {
					w.onPath("perm.change", a, sc, attrs{"effect": "mode", "file_attributes": "true"})
				}
			}
		},
		"systemctl": systemctl,
		"service": func(w *walker, _ string, args []word, sc scope) {
			if len(args) > 1 && args[1].text != "status" && !strings.HasPrefix(args[0].text, "-") {
				w.unitOp(args[0], sc, attrs{"effect": "start", "action": clean(args[1].text), "manager": "system"})
			}
		},
		"update-rc.d": initTool, "chkconfig": initTool, "rc-update": initTool, "invoke-rc.d": initTool,
		"crontab": func(w *walker, _ string, args []word, sc scope) {
			f, pos := options(args, "u", "", false)
			if f.has("l", "V", "e") {
				return
			}
			at := attrs{"effect": "schedule"}
			if u, ok := f.get("u"); ok {
				at["user"] = clean(u.text)
			}
			if f.has("r") {
				at["effect"] = "remove"
			}
			if len(pos) > 0 && pos[0].text != "-" {
				at["file"] = clean(pos[0].text)
			}
			w.emit("schedule.register", "schedule", "user crontab", evidence.Explicit, sc, at)
		},
		"at": atJob, "batch": atJob,
		"add-apt-repository": addRepo, "apt-add-repository": addRepo,
		"apt-key": func(w *walker, _ string, args []word, sc scope) {
			_, pos := options(args, "", "keyring keyserver recv-keys", false)
			if len(pos) > 0 && (pos[0].text == "list" || pos[0].text == "finger" || pos[0].text == "export") {
				return
			}
			w.emit("repo.change", "command", "apt-key", evidence.Explicit, sc, attrs{"effect": "repo"})
		},
		"useradd": account, "adduser": account, "groupadd": account, "addgroup": account, "usermod": account, "userdel": account, "deluser": account,
		"groupdel": account, "delgroup": account, "gpasswd": account, "passwd": account, "chpasswd": account, "chsh": account, "visudo": account,
	}
}

func elevate(short, long string) wrapper {
	return func(w *walker, name string, args []word, sc scope, from int) {
		f, rest := options(args, short, long, true)
		if f.has("V", "version", "h", "help", "l", "list", "K", "k") && len(rest) == 0 {
			return
		}
		at := attrs{}
		if u, ok := f.get("u", "user"); ok {
			at["user"] = clean(u.text)
		}
		w.emit("privilege.request", "command", name, evidence.Explicit, sc, at)
		sc.privileged = true
		rest = skipAssignments(rest)
		if f.has("s", "i", "shell", "login") && len(rest) == 0 {
			w.shellInput(name, sc)
			return
		}
		w.command(rest, sc, from)
	}
}

func switchUser(w *walker, name string, args []word, sc scope, from int) {
	f, rest := options(args, "cugGsw", "command user group shell", false)
	at := attrs{}
	if u, ok := f.get("u", "user"); ok {
		at["user"] = clean(u.text)
	} else if len(rest) > 0 && rest[0].text != "-" {
		at["user"] = clean(rest[0].text)
	}
	w.emit("privilege.request", "command", name, evidence.Explicit, sc, at)
	sc.privileged = true
	if c, ok := f.get("c", "command"); ok {
		w.runText(name+" -c", c, sc, from)
	} else if f.has("u", "user") {
		w.command(rest, sc, from)
	}
}

func hasSubstitution(a word) bool {
	found := false
	if a.node != nil {
		for _, p := range a.node.Parts {
			if _, ok := p.(*syntax.ProcSubst); ok {
				found = true
			}
		}
	}
	return found
}

func shell(w *walker, name string, args []word, sc scope, from int) {
	f, rest := options(args, "oO", "rcfile init-file", true)
	if f.has("version", "help") {
		return
	}
	switch {
	case f.has("c"):
		if len(rest) > 0 {
			w.runText(name+" -c", rest[0], sc, from)
		}
	case len(rest) > 0 && !f.has("s"):
		if hasSubstitution(rest[0]) {
			i := w.emit("dynamic.command", "command", name, evidence.Unresolved, sc, attrs{"input": "process substitution"})
			w.linkDownloads(i, from, len(w.ev)-1)
			return
		}
		w.onPath("script.source", rest[0], sc, attrs{"interpreter": name})
	default:
		w.shellInput(name, sc)
	}
}

// shellInput handles a shell that reads its commands from standard input.
func (w *walker) shellInput(name string, sc scope) {
	if h := sc.hdoc; h != nil {
		if h.Op == syntax.WordHdoc {
			w.runText(name, w.resolve(h.Word), sc, len(w.ev))
			return
		}
		if h.Hdoc != nil && sc.strings < maxStringDepth {
			src := w.unit.src[h.Hdoc.Pos().Offset():h.Hdoc.End().Offset()]
			w.runSource(name, string(src), w.line(h.Hdoc), sc)
			return
		}
	}
	if sc.piped {
		i := w.emit("dynamic.command", "command", name, evidence.Unresolved, sc, attrs{"input": "pipeline"})
		w.linkDownloads(i, sc.from, sc.to)
	}
}

func source(w *walker, _ string, args []word, sc scope, from int) {
	w.dir = cwd{}
	if len(args) == 0 {
		return
	}
	if hasSubstitution(args[0]) {
		i := w.emit("dynamic.command", "command", "source", evidence.Unresolved, sc, attrs{"input": "process substitution"})
		w.linkDownloads(i, from, len(w.ev)-1)
		return
	}
	w.onPath("script.source", args[0], sc, attrs{"interpreter": "current shell"})
}

func findCmd(w *walker, _ string, args []word, sc scope, from int) {
	n := 0
	for n < len(args) && !strings.HasPrefix(args[n].text, "-") && args[n].text != "(" && args[n].text != "!" {
		n++
	}
	roots := args[:n]
	if n == 0 {
		roots = []word{{text: ".", cert: evidence.Explicit}}
	}
	for i := n; i < len(args); i++ {
		switch args[i].text {
		case "-delete":
			for _, r := range roots {
				w.onPath("file.remove", r, sc, attrs{"effect": "remove", "recursive": "true"})
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			end := i + 1
			for end < len(args) && args[end].text != ";" && args[end].text != "+" {
				end++
			}
			for _, r := range roots[:min(len(roots), 16)] {
				inner := make([]word, 0, end-i)
				for _, a := range args[i+1 : end] {
					if a.text == "{}" {
						a = word{text: r.text, cert: weaker(r.cert, evidence.Inferred), under: true}
					}
					inner = append(inner, a)
				}
				w.command(inner, sc, from)
			}
			i = end
		}
	}
}

func copyFiles(w *walker, name string, args []word, sc scope) {
	short, long := "tS", "target-directory suffix"
	if name == "install" {
		short, long = "tSmog", "target-directory suffix mode owner group"
	}
	f, pos := options(args, short, long, false)
	at := attrs{"effect": "create", "via": name}
	for flag, key := range map[string]string{"m": "mode", "mode": "mode", "o": "owner", "owner": "owner", "g": "group", "group": "group"} {
		if v, ok := f.get(flag); ok && name == "install" {
			at[key] = clean(v.text)
		}
	}
	if name == "install" && f.has("d", "directory") {
		for _, a := range pos {
			w.onPath("dir.create", a, sc, at)
		}
		return
	}
	if name != "install" && f.has("r", "R", "a", "recursive", "archive") {
		at["recursive"] = "true"
	}
	if name == "ln" {
		at["effect"] = "link"
	}
	dest, intoDir := f.get("t", "target-directory")
	sources := pos
	if !intoDir {
		if len(pos) == 1 && name == "ln" {
			dest, intoDir = word{text: ".", cert: evidence.Explicit}, true
		} else {
			if len(pos) < 2 {
				return
			}
			dest, sources = pos[len(pos)-1], pos[:len(pos)-1]
			intoDir = len(sources) > 1 || strings.HasSuffix(dest.text, "/")
		}
	}
	for _, s := range sources {
		one := attrs{}
		for k, v := range at {
			one[k] = v
		}
		if name == "ln" {
			one["link_target"] = clean(s.text)
		}
		base := path.Base(s.text)
		if intoDir {
			child := word{text: strings.TrimSuffix(dest.text, "/") + "/" + base, cert: weaker(dest.cert, s.cert)}
			w.write(child, sc, one)
		} else {
			if s.resolved() && base != "." && base != "/" && !f.has("T", "no-target-directory") {
				one["child"] = clean(base) // used if the destination is a directory
			}
			w.write(dest, sc, one)
		}
		if name == "mv" {
			w.onPath("file.remove", s, sc, attrs{"effect": "remove", "via": "mv"})
		}
	}
}

func inPlace(w *walker, name string, args []word, sc scope) {
	edit, script := false, false
	var pos []word
	for i := 0; i < len(args); i++ {
		t := args[i].text
		switch {
		case strings.HasPrefix(t, "--in-place"):
			edit = true
		case t == "--expression" || t == "--file" || t == "-f":
			script = true
			i++
		case strings.HasPrefix(t, "--"):
			script = script || strings.HasPrefix(t, "--expression=") || strings.HasPrefix(t, "--file=")
		case len(t) > 1 && t[0] == '-':
			body := t[1:]
			ii, ee := strings.IndexByte(body, 'i'), strings.IndexByte(body, 'e')
			if ii >= 0 && (ee < 0 || ii < ee || name == "perl") {
				edit = true
			}
			if ee >= 0 && (ii < 0 || ee < ii || name == "perl") {
				script = true
				if ee == len(body)-1 {
					i++
				}
			}
		default:
			pos = append(pos, args[i])
		}
	}
	if !edit {
		if name == "perl" {
			w.invoke(name, args, sc)
		}
		return
	}
	if !script && len(pos) > 0 {
		pos = pos[1:]
	}
	for _, a := range pos {
		w.write(a, sc, attrs{"effect": "modify", "via": name})
	}
}

func extractTar(w *walker, _ string, args []word, sc scope) {
	if len(args) == 0 {
		return
	}
	if !strings.HasPrefix(args[0].text, "-") && args[0].resolved() {
		args = append([]word{{text: "-" + args[0].text, cert: args[0].cert}}, args[1:]...)
	}
	f, _ := options(args, "fCTXbgIKNV", "file directory files-from exclude exclude-from strip-components transform use-compress-program owner group", false)
	if !f.has("x", "extract", "get") {
		if o, ok := f.get("f", "file"); ok && f.has("c", "create") && o.text != "-" {
			w.write(o, sc, attrs{"effect": "create", "via": "tar"})
		}
		return
	}
	if f.has("O", "to-stdout") {
		return
	}
	dir, ok := f.get("C", "directory")
	if !ok {
		dir = word{text: ".", cert: evidence.Explicit}
	}
	w.write(dir, sc, attrs{"effect": "create", "via": "tar", "recursive": "true"})
}

func remove(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "ns", "iterations size", false)
	if name == "rm" {
		f, pos = options(args, "", "", false)
	}
	if name == "shred" && !f.has("u", "remove") {
		for _, a := range pos {
			w.write(a, sc, attrs{"effect": "modify", "via": "shred"})
		}
		return
	}
	for _, a := range pos {
		w.onPath("file.remove", a, sc, attrs{"effect": "remove", "recursive": recursive(f.has("r", "R", "recursive"))})
	}
}

func apt(w *walker, _ string, args []word, sc scope) {
	f, pos := options(args, "otc", "option target-release default-release config-file", false)
	if len(pos) == 0 {
		return
	}
	at := attrs{"manager": "apt"}
	switch pos[0].text {
	case "install", "reinstall", "build-dep", "satisfy":
		at["effect"] = "install"
	case "remove", "purge", "autoremove", "autopurge":
		at["effect"] = "remove"
	case "upgrade", "dist-upgrade", "full-upgrade", "safe-upgrade":
		at["effect"] = "install"
		w.emit("package.install", "package_set", "all upgradable packages", evidence.Explicit, sc, at)
		return
	default:
		return
	}
	if f.has("allow-unauthenticated", "force-yes", "allow-insecure-repositories") {
		at["unauthenticated"] = "true"
	}
	w.packages(pos[1:], sc, at)
}

func (w *walker) packages(list []word, sc scope, at attrs) {
	for _, a := range list {
		kind, value := "package", a.text
		one := attrs{}
		for k, v := range at {
			one[k] = v
		}
		if a.resolved() {
			if strings.HasSuffix(value, ".deb") {
				kind = "package_file"
			} else if at["manager"] == "apt" {
				if n, v, ok := strings.Cut(value, "="); ok {
					value, one["version"] = n, clean(v)
				}
				value, _, _ = strings.Cut(value, "/")
			}
		}
		w.emit("package.install", kind, clean(value), a.cert, sc, one)
	}
}

func dpkg(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "D", "root admindir instdir force", false)
	at := attrs{"manager": "dpkg", "effect": "install"}
	switch {
	case name == "gdebi" || f.has("i", "install", "unpack"):
	case f.has("r", "remove", "P", "purge"):
		at["effect"] = "remove"
	default:
		return
	}
	w.packages(pos, sc, at)
}

func manager(name, verb string) handler {
	return func(w *walker, cmd string, args []word, sc scope) {
		f, pos := options(args, "ritecv", "requirement index-url extra-index-url target version root prefix git path branch", false)
		if len(pos) == 0 || pos[0].text != verb && !(pos[0].text == "remove" || pos[0].text == "uninstall") {
			if cmd == "go" || cmd == "cargo" || cmd == "brew" {
				w.invoke(cmd, args, sc)
			}
			return
		}
		at := attrs{"manager": name, "effect": "install"}
		if pos[0].text != verb {
			at["effect"] = "remove"
		}
		list := pos[1:]
		if r, ok := f.get("r", "requirement"); ok {
			list = append(list, r)
		}
		w.packages(list, sc, at)
	}
}

func npm(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "", "prefix registry", false)
	if len(pos) == 0 {
		return
	}
	at := attrs{"manager": "npm", "effect": "install"}
	verb := pos[0].text
	pos = pos[1:]
	if name == "yarn" && verb == "global" && len(pos) > 0 {
		f["g"], verb, pos = []word{{}}, pos[0].text, pos[1:]
	}
	switch verb {
	case "install", "i", "add", "ci":
	case "uninstall", "remove", "rm":
		at["effect"] = "remove"
	default:
		w.invoke(name, args, sc)
		return
	}
	if f.has("g", "global") {
		at["global"] = "true"
	}
	if len(pos) == 0 {
		w.emit("package.install", "package_set", "project dependencies", evidence.Explicit, sc, at)
	}
	w.packages(pos, sc, at)
}

func python(w *walker, name string, args []word, sc scope) {
	if len(args) > 1 && args[0].text == "-m" && args[1].text == "pip" {
		manager("pip", "install")(w, "pip", args[2:], sc)
		return
	}
	w.invoke(name, args, sc)
}

func (w *walker) download(a word, sc scope, tool string, extra attrs) {
	at := attrs{"tool": tool}
	for k, v := range extra {
		at[k] = v
	}
	if a.resolved() && (tool == "curl" || tool == "wget") && a.text != "" && !strings.Contains(a.text, "://") {
		at["transport"] = "assumed_http" // both tools use unencrypted HTTP if no scheme is given
	}
	w.emit("net.download", "url", clean(a.text), a.cert, sc, at)
}

// urlFile is the file name a downloader derives from a URL.
func urlFile(u word) word {
	s, _, _ := strings.Cut(u.text, "?")
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	b := path.Base(s)
	if !strings.Contains(s, "/") || b == "." || strings.HasSuffix(s, "/") {
		b = "index.html"
	}
	return word{text: b, cert: weaker(u.cert, evidence.Inferred)}
}

func inDir(dir word, ok bool, f word) word {
	if !ok {
		return f
	}
	return word{text: strings.TrimSuffix(dir.text, "/") + "/" + f.text, cert: weaker(dir.cert, f.cert)}
}

func curl(w *walker, _ string, args []word, sc scope) {
	f, urls := options(args, "AbcCdDeEFHKmoPQrtTuUwxXyYz",
		"output header data request user url output-dir connect-timeout max-time retry retry-delay retry-max-time proto proto-redir cacert capath cert key user-agent referer cookie cookie-jar write-out proxy range form data-raw data-binary data-urlencode upload-file resolve interface ciphers json limit-rate max-redirs", false)
	urls = append(urls, f["url"]...)
	at := attrs{}
	if f.has("k", "insecure") {
		at["tls_verification"] = "disabled"
	}
	if f.has("d", "data", "data-raw", "data-binary", "data-urlencode", "F", "form", "T", "upload-file", "json") {
		at["sends_data"] = "true"
	}
	outs := append(append([]word{}, f["o"]...), f["output"]...)
	dir, hasDir := f.get("output-dir")
	for i, u := range urls {
		w.download(u, sc, "curl", at)
		switch {
		case i < len(outs) && outs[i].text != "-":
			w.write(inDir(dir, hasDir, outs[i]), sc, attrs{"effect": "create", "via": "curl"})
		case len(outs) == 0 && f.has("O", "remote-name", "remote-name-all"):
			w.write(inDir(dir, hasDir, urlFile(u)), sc, attrs{"effect": "create", "via": "curl"})
		}
	}
}

func wget(w *walker, _ string, args []word, sc scope) {
	kept := args[:0:0]
	for _, a := range args {
		if !strings.HasPrefix(a.text, "-n") { // -nv, -nc, -nd, -np, -nH
			kept = append(kept, a)
		}
	}
	f, urls := options(kept, "oOPtTwQUleaiBAXRDI",
		"output-document directory-prefix header user password user-agent tries timeout post-data post-file method body-data body-file input-file ca-certificate output-file wait level", false)
	at := attrs{}
	if f.has("no-check-certificate") {
		at["tls_verification"] = "disabled"
	}
	if f.has("post-data", "post-file", "body-data", "body-file") {
		at["sends_data"] = "true"
	}
	out, hasOut := f.get("O", "output-document")
	dir, hasDir := f.get("P", "directory-prefix")
	for _, u := range urls {
		w.download(u, sc, "wget", at)
		if !hasOut && !f.has("spider") {
			w.write(inDir(dir, hasDir, urlFile(u)), sc, attrs{"effect": "create", "via": "wget"})
		}
	}
	if hasOut && out.text != "-" && len(urls) > 0 {
		w.write(out, sc, attrs{"effect": "create", "via": "wget"})
	}
}

func git(w *walker, _ string, args []word, sc scope) {
	_, pos := options(args, "Ccboju", "depth branch origin config reference jobs template upload-pack git-dir work-tree", false)
	if len(pos) == 0 {
		return
	}
	switch pos[0].text {
	case "clone":
		if len(pos) < 2 {
			return
		}
		w.download(pos[1], sc, "git", nil)
		dest := urlFile(pos[1])
		dest.text = strings.TrimSuffix(dest.text, ".git")
		if len(pos) > 2 {
			dest = pos[2]
		}
		w.write(dest, sc, attrs{"effect": "create", "via": "git", "recursive": "true"})
	case "pull", "fetch", "submodule":
		w.emit("net.download", "url", "configured Git remote", evidence.Unresolved, sc, attrs{"tool": "git"})
	}
}

func fetchAny(w *walker, name string, args []word, sc scope) {
	_, pos := options(args, "eioPpFlcSJ", "rsh port exclude include log-file dir out", false)
	for _, a := range pos {
		if strings.Contains(a.text, "://") || name != "rsync" && name != "svn" || strings.Contains(a.text, ":") {
			w.download(a, sc, name, nil)
			return
		}
	}
	w.invoke(name, args, sc)
}

var modeFlags = regexp.MustCompile(`^-[RvcfhHLP]+$`)

// modeArgs separates flags from operands such as "-x", which chmod accepts as
// a mode.
func modeArgs(args []word) (isRecursive bool, pos []word) {
	for i, a := range args {
		switch {
		case a.text == "--":
			return isRecursive, append(pos, args[i+1:]...)
		case modeFlags.MatchString(a.text):
			isRecursive = isRecursive || strings.Contains(a.text, "R")
		case strings.HasPrefix(a.text, "--"):
			isRecursive = isRecursive || a.text == "--recursive"
			if strings.HasPrefix(a.text, "--reference=") {
				pos = append(pos, a)
			}
		default:
			pos = append(pos, a)
		}
	}
	return isRecursive, pos
}

func chown(w *walker, name string, args []word, sc scope) {
	rec, pos := modeArgs(args)
	if len(pos) < 2 {
		return
	}
	owner := pos[0].text
	if name == "chgrp" {
		owner = ":" + owner
	}
	for _, a := range pos[1:] {
		w.onPath("owner.change", a, sc, attrs{"effect": "owner", "owner": clean(owner), "recursive": recursive(rec)})
	}
}

func (w *walker) unitOp(a word, sc scope, at attrs) {
	name := path.Base(a.text)
	if a.resolved() && !pathinfo.HasUnitSuffix(name) {
		name += ".service"
	}
	w.emit("service.register", "unit", clean(name), a.cert, sc, at)
	if strings.HasSuffix(name, ".timer") && (at["effect"] == "enable" || at["effect"] == "start") {
		w.emit("schedule.register", "unit", clean(name), a.cert, sc, attrs{"effect": "schedule", "manager": at["manager"]})
	}
}

func systemctl(w *walker, _ string, args []word, sc scope) {
	f, pos := options(args, "HMtpno", "host machine type property root", false)
	if len(pos) == 0 {
		return
	}
	effect := map[string]string{"enable": "enable", "reenable": "enable", "preset": "enable", "link": "link", "unmask": "unmask",
		"disable": "disable", "mask": "disable", "stop": "disable", "start": "start", "restart": "start", "try-restart": "start",
		"reload-or-restart": "start", "reload": "start", "set-default": "enable", "isolate": "start", "edit": "modify"}[pos[0].text]
	if effect == "" {
		return
	}
	mgr := "system"
	if f.has("user", "global") {
		mgr = "user"
	}
	for _, a := range pos[1:] {
		w.unitOp(a, sc, attrs{"effect": effect, "action": pos[0].text, "manager": mgr, "starts_now": recursive(f.has("now") && effect == "enable")})
	}
}

func initTool(w *walker, name string, args []word, sc scope) {
	_, pos := options(args, "", "level", false)
	if name == "rc-update" && len(pos) > 1 {
		pos = pos[1:]
	}
	if len(pos) > 1 || name == "rc-update" && len(pos) > 0 {
		effect := "enable"
		if last := pos[len(pos)-1].text; last == "remove" || last == "disable" || last == "off" {
			effect = "disable"
		}
		w.unitOp(pos[0], sc, attrs{"effect": effect, "action": name, "manager": "system"})
	}
}

func atJob(w *walker, name string, args []word, sc scope) {
	if f, _ := options(args, "fqt", "", false); f.has("l", "V", "d", "r", "c") {
		return
	}
	w.emit("schedule.register", "schedule", name, evidence.Explicit, sc, attrs{"effect": "schedule"})
}

func addRepo(w *walker, _ string, args []word, sc scope) {
	f, pos := options(args, "PSUCpsc", "", false)
	at := attrs{"effect": "repo"}
	if f.has("r", "remove") {
		at["effect"] = "remove"
	}
	for _, k := range []string{"P", "S", "U"} {
		pos = append(pos, f[k]...)
	}
	for _, a := range pos {
		w.emit("repo.change", "repository", clean(a.text), a.cert, sc, at)
	}
}

func account(w *walker, name string, args []word, sc scope) {
	_, pos := options(args, "cdefgGkKpRsuaMA", "comment home home-dir shell uid gid groups group ingroup password system-group", false)
	subject := word{text: "(standard input)", cert: evidence.Unresolved}
	if len(pos) > 0 {
		subject = pos[len(pos)-1]
		if name == "adduser" || name == "gpasswd" {
			subject = pos[0]
		}
	} else if name == "visudo" {
		subject = word{text: "sudoers", cert: evidence.Explicit}
	}
	w.emit("account.change", "account", clean(subject.text), subject.cert, sc, attrs{"tool": name})
}
