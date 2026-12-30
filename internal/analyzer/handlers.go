package analyzer

import (
	"maps"
	"path"
	"regexp"
	"slices"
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
			if len(rest) > skip {
				w.child(rest[skip:], sc, from)
			}
		}
	}
	wrappers = map[string]wrapper{
		"sudo": elevate("ugprhCcDTRU", "user group prompt host chdir chroot role type other-user command-timeout close-from"),
		"doas": elevate("uC", ""), "pkexec": elevate("", "user"), "su": switchUser, "runuser": switchUser,
		"nohup": prefix("", "", 0), "setsid": prefix("", "", 0), "busybox": prefix("", "", 0),
		"nice": prefix("n", "adjustment", 0), "ionice": prefix("cnpPu", "class classdata pid", 0), "stdbuf": prefix("ioe", "input output error", 0),
		"time": prefix("fo", "format output", 0), "timeout": prefix("ks", "kill-after signal", 1),
		"exec": func(w *walker, _ string, args []word, sc scope, from int) {
			_, rest := options(args, "a", "", true)
			w.command(rest, sc, from) // without a command, only redirections apply
		},
		"builtin": func(w *walker, _ string, args []word, sc scope, from int) { w.command(args, sc, from) },
		"chroot": func(w *walker, _ string, args []word, sc scope, from int) {
			_, rest := options(args, "", "userspec groups", true)
			if len(rest) == 0 {
				return
			}
			sc = w.otherRoot(rest[0], sc)
			if len(rest) == 1 {
				w.newShell(sc, func(sc scope) { w.shellInput("chroot", sc) })
				return
			}
			w.child(rest[1:], sc, from)
		},
		"command": func(w *walker, _ string, args []word, sc scope, from int) {
			f, rest := options(args, "", "", true)
			if w.known = f.has("v", "V"); !w.known {
				w.command(rest, sc, from)
			}
		},
		"env": func(w *walker, _ string, args []word, sc scope, from int) {
			f, rest := options(args, "uCS", "unset chdir split-string", true)
			rest, home := skipAssignments(rest)
			sc.otherHome = sc.otherHome || home || f.has("i", "ignore-environment", "u", "unset")
			w.isolated(func() {
				if d, ok := f.get("C", "chdir"); ok {
					w.enter(d, sc)
				}
				if s, ok := f.get("S", "split-string"); ok {
					w.runText("env -S", s, sc, from)
					return
				}
				w.command(rest, sc, from) // without a command it only prints
			})
		},
		"flock": func(w *walker, _ string, args []word, sc scope, from int) {
			_, rest := options(args, "wE", "timeout conflict-exit-code", true)
			if len(rest) > 2 && rest[1].text == "-c" {
				w.newShell(sc, func(sc scope) { w.runText("flock -c", rest[2], sc, from) })
			} else if len(rest) > 1 {
				w.child(rest[1:], sc, from)
			} else {
				w.known = true
			}
		},
		"xargs": func(w *walker, _ string, args []word, sc scope, from int) {
			f, rest := parse(args, spec{short: "IPnLsdaE", attached: "ile", wrapper: true,
				long: "max-args max-procs max-chars delimiter arg-file process-slot-var"})
			if len(rest) == 0 {
				w.known = true // it prints its input
				return
			}
			mark, replaces := "{}", f.has("I", "i", "replace")
			if m, ok := f.get("I", "i", "replace"); ok && m.text != "" {
				mark = m.text
			}
			const in = "(standard input)"
			list := make([]word, 0, len(rest)+1)
			for _, a := range rest {
				if replaces && strings.Contains(a.text, mark) {
					a = word{text: strings.ReplaceAll(a.text, mark, in), cert: evidence.Unresolved}
				}
				list = append(list, a)
			}
			if !replaces {
				list = append(list, word{text: in, cert: evidence.Unresolved, glob: true})
			}
			fed := sc.in
			sc.in = nil
			before := len(w.ev)
			w.child(list, sc, from)
			for i := before; fed != nil && i < len(w.ev); i++ {
				if w.ev[i].Category == "dynamic.command" {
					w.linkInput(i, fed)
				}
			}
		},
		"eval": func(w *walker, _ string, args []word, sc scope, from int) {
			if len(args) == 0 {
				w.known = true
				return
			}
			joined := word{cert: evidence.Explicit, node: args[0].node}
			var parts []string
			for _, a := range args {
				parts = append(parts, a.text)
				joined.cert = weaker(joined.cert, a.cert)
			}
			joined.text = strings.Join(parts, " ")
			i := w.runText("eval", joined, sc, from)
			for _, a := range args[1:] {
				if a.node != nil {
					w.linkVariables(i, a.node)
				}
			}
			w.dir = cwd{}
		},
		"trap": func(w *walker, _ string, args []word, sc scope, from int) {
			_, rest := options(args, "", "", true)
			if len(rest) > 1 && rest[0].text != "" && rest[0].text != "-" {
				w.isolated(func() {
					w.inFunc++ // it runs later, when all functions are defined
					w.runText("trap", rest[0], sc.tag("trap"), from)
					w.inFunc--
				})
				return
			}
			w.known = true
		},
		"alias": func(w *walker, _ string, args []word, sc scope, from int) {
			w.known = true
			for _, a := range args {
				if name, text, ok := strings.Cut(a.text, "="); ok && !strings.HasPrefix(name, "-") {
					w.isolated(func() {
						w.runText("alias", word{text: text, cert: a.cert, node: a.node}, sc.tag("alias:"+clean(name)), from)
					})
				}
			}
		},
		"sh": shell, "bash": shell, "dash": shell, "zsh": shell, "ksh": shell, "ash": shell,
		".": source, "source": source, "find": findCmd,
	}
	for name := range interpreters {
		wrappers[name] = interpret
	}
	handlers = map[string]handler{
		"cd": func(w *walker, _ string, args []word, sc scope) {
			w.known = true
			_, pos := options(args, "", "", false)
			if len(pos) == 0 {
				pos = []word{w.homeWord()}
			}
			w.enter(pos[0], sc)
		},
		"pushd": func(w *walker, _ string, args []word, sc scope) {
			w.known = true
			f, pos := options(args, "", "", false)
			if len(pos) != 1 || f.has("n") || strings.HasPrefix(pos[0].text, "+") {
				w.dir = cwd{}
				return
			}
			w.enter(pos[0], sc)
		},
		"popd": func(w *walker, _ string, _ []word, _ scope) { w.dir, w.known = cwd{}, true },
		"tee": func(w *walker, _ string, args []word, sc scope) {
			f, pos := options(args, "", "", false)
			effect := "create"
			if f.has("a", "append") {
				effect = "modify"
			}
			w.known = len(pos) == 0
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
		"sed": sed, "awk": awk, "gawk": awk, "mawk": awk,
		"sort": func(w *walker, _ string, args []word, sc scope) {
			f, _ := options(args, "koStT", "key output buffer-size field-separator temporary-directory compress-program files0-from batch-size parallel random-source sort", false)
			w.known = !f.has("compress-program")
			if o, ok := f.get("o", "output"); ok {
				w.write(o, sc, attrs{"effect": "create", "via": "sort"})
			}
		},
		"uniq": secondOperand("fsw", "skip-fields skip-chars check-chars"),
		"xxd":  secondOperand("cglos", "cols groupsize len seek"),
		"date": func(w *walker, _ string, args []word, _ scope) {
			f, pos := options(args, "dfrs", "date file reference set", false)
			w.known = !f.has("s", "set") && (len(pos) == 0 || strings.HasPrefix(pos[0].text, "+"))
		},
		"hostname": func(w *walker, _ string, args []word, _ scope) {
			f, pos := options(args, "F", "file", false)
			w.known = len(pos) == 0 && !f.has("F", "file", "b", "boot")
		},
		"file":    unlessOption("C", "compile"),
		"enable":  unlessOption("f", ""),
		"hash":    unlessOption("p", ""),
		"mapfile": unlessOption("C", ""), "readarray": unlessOption("C", ""),
		"tar": extractTar,
		"unzip": func(w *walker, _ string, args []word, sc scope) {
			f, pos := options(args, "dxP", "", false)
			if w.known = f.has("l", "t", "p", "v", "Z", "z"); len(pos) == 0 || w.known {
				return
			}
			dir, ok := f.get("d")
			if !ok {
				dir = word{text: ".", cert: evidence.Explicit}
			}
			w.write(dir, sc, attrs{"effect": "create", "via": "unzip", "recursive": "true"})
		},
		"gpg": func(w *walker, _ string, args []word, sc scope) {
			f, _ := options(args, "ourNZ", "output keyserver keyring homedir import-options local-user recipient status-fd passphrase passphrase-fd passphrase-file trust-model", false)
			w.known = f.has("verify", "list-keys", "k", "show-keys", "fingerprint", "version", "print-md", "list-packets")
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
		"pip": managers["pip"].handle, "pip3": managers["pip"].handle, "pipx": managers["pipx"].handle,
		"npm": npm, "pnpm": npm, "yarn": npm,
		"gem": managers["gem"].handle, "cargo": cargo, "go": goTool,
		"snap": managers["snap"].handle, "flatpak": managers["flatpak"].handle, "dnf": managers["dnf"].handle,
		"yum": managers["dnf"].handle, "microdnf": managers["dnf"].handle, "zypper": managers["zypper"].handle, "brew": managers["brew"].handle, "apk": managers["apk"].handle,
		"curl": curl, "wget": wget, "git": git,
		"aria2c": aria2, "scp": scp, "sftp": sftp, "rsync": rsync, "ftp": ftp, "svn": svn, "nc": netcat, "ncat": netcat, "netcat": netcat,
		"chmod": func(w *walker, _ string, args []word, sc scope) {
			f, pos := modeArgs(args)
			if len(pos) < 2 {
				return
			}
			for _, a := range pos[1:] {
				w.onPath("perm.change", a, sc, attrs{"effect": "mode", "mode": clean(pos[0].text), "recursive": recursive(f), "unclassified": recursive(!pos[0].resolved())})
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
			if len(args) > 0 && args[0].text == "--status-all" {
				w.known = true
			} else if len(args) > 1 {
				w.serviceAction(args[0], args[1], sc)
			}
		},
		"invoke-rc.d": func(w *walker, _ string, args []word, sc scope) {
			if _, pos := options(args, "", "", false); len(pos) > 1 {
				w.serviceAction(pos[0], pos[1], sc)
			}
		},
		"update-rc.d": initTool, "chkconfig": initTool, "rc-update": initTool,
		"crontab": func(w *walker, _ string, args []word, sc scope) {
			f, pos := options(args, "u", "", false)
			if w.known = f.has("l", "V"); w.known || f.has("e") {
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
				w.known = true
				return
			}
			w.emit("repo.change", "command", "apt-key", evidence.Explicit, sc, attrs{"effect": "repo"})
		},
	}
	for name := range accountTools {
		handlers[name] = account
	}
}

// child runs a command in a process of its own, which cannot change the
// directory of the script.
func (w *walker) child(args []word, sc scope, from int) {
	w.isolated(func() { w.command(args, sc, from) })
}

// enter makes a the working directory.
func (w *walker) enter(a word, sc scope) {
	t := w.path(a, sc)
	w.dir = cwd{t.raw, true}
	if t.cert == evidence.Unresolved || t.kind != "path" || t.foreign || a.text == "-" || strings.Contains(t.raw, "..") {
		w.dir = cwd{}
	}
}

// homeWord is the directory that a plain "cd" enters.
func (w *walker) homeWord() word {
	if w.unit.writes["HOME"] > 0 || w.unit.foreignHome {
		return word{text: "$HOME", cert: evidence.Unresolved}
	}
	return word{text: "~", cert: evidence.Inferred, tilde: true}
}

// otherRoot makes commands act below another root directory.
func (w *walker) otherRoot(a word, sc scope) scope {
	t := w.path(a, sc)
	if t.kind == "path" && t.raw == "/" {
		return sc
	}
	sc.root, sc.otherHome = &t, true
	return sc
}

// otherSystem makes commands act on another computer or container.
func otherSystem(a word, sc scope) scope {
	sc.root = &target{kind: "system", value: clean(a.text), raw: a.text, cert: evidence.Unresolved}
	return sc
}

// secondOperand handles filters whose second operand is an output file.
func secondOperand(short, long string) handler {
	return func(w *walker, name string, args []word, sc scope) {
		_, pos := options(args, short, long, false)
		w.known = len(pos) < 2
		if len(pos) > 1 {
			w.write(pos[1], sc, attrs{"effect": "create", "via": name})
		}
	}
}

// unlessOption handles tools that only act if one option is given.
func unlessOption(letter, long string) handler {
	return func(w *walker, _ string, args []word, _ scope) {
		f, _ := options(args, letter, "", false)
		w.known = !f.has(letter) && (long == "" || !f.has(long))
	}
}

func elevate(short, long string) wrapper {
	return func(w *walker, name string, args []word, sc scope, from int) {
		f, rest := options(args, short, long, true)
		if f.has("V", "version", "h", "help", "l", "list", "K", "k") && len(rest) == 0 {
			w.known = true
			return
		}
		at := attrs{}
		if u, ok := f.get("u", "user"); ok {
			at["user"] = clean(u.text)
		}
		w.emit("privilege.request", "command", name, evidence.Explicit, sc, at)
		sc.privileged, sc.otherHome = true, true
		if r, ok := f.get("R", "chroot"); ok && name == "sudo" {
			sc = w.otherRoot(r, sc)
		}
		w.isolated(func() {
			if name == "sudo" && f.has("i", "login") {
				w.dir = cwd{} // a login shell starts in another directory
			}
			if d, ok := f.get("D", "chdir"); ok && name == "sudo" {
				w.enter(d, sc)
			}
			rest, _ = skipAssignments(rest)
			if f.has("s", "i", "shell", "login") && len(rest) == 0 {
				w.newShell(sc, func(sc scope) { w.shellInput(name, sc) })
			} else if len(rest) > 0 {
				w.command(rest, sc, from)
			}
		})
	}
}

func switchUser(w *walker, name string, args []word, sc scope, from int) {
	f, rest := options(args, "cugGsw", "command user group shell supp-group whitelist-environment", false)
	sc.bash = true // the user's own shell, of which Bash understands most
	at := attrs{}
	if u, ok := f.get("u", "user"); ok {
		at["user"] = clean(u.text)
	} else if len(rest) > 0 && rest[0].text == "-" {
		rest = rest[1:]
	}
	if len(rest) > 0 && at["user"] == "" {
		at["user"] = clean(rest[0].text)
	}
	w.emit("privilege.request", "command", name, evidence.Explicit, sc, at)
	sc.privileged, sc.otherHome = true, true
	w.isolated(func() {
		if f.has("l", "login") || len(args) > 0 && args[0].text == "-" {
			w.dir = cwd{} // a login shell starts in another directory
		}
		if c, ok := f.get("c", "command"); ok {
			w.newShell(sc, func(sc scope) { w.runText(name+" -c", c, sc, from) })
		} else if f.has("u", "user") {
			if len(rest) > 0 {
				w.command(rest, sc, from)
			}
		} else if len(rest) > 1 { // operands after the user are for the shell
			shell(w, "sh", rest[1:], sc, from)
		} else if sc.in != nil {
			w.newShell(sc, func(sc scope) { w.shellInput(name, sc) })
		}
	})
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
	f, rest := parse(args, spec{short: "oO", long: "rcfile init-file", plus: true, dash: true, wrapper: true})
	if f.has("version", "help", "n") {
		w.known = true // -n only checks the syntax
		return
	}
	sc.bash = sc.bash && name == "sh" || name == "bash" || name == "zsh" || name == "ksh"
	w.newShell(sc, func(sc scope) {
		switch {
		case f.has("c"):
			if len(rest) > 0 {
				w.runText(name+" -c", rest[0], sc, from)
			}
		case len(rest) > 0 && !f.has("s") && !isStdin(rest[0].text):
			if hasSubstitution(rest[0]) {
				i := w.dynamic(name, sc, attrs{"input": "process substitution"})
				w.linkDownloads(i, from, len(w.ev)-1)
				return
			}
			w.onPath("script.source", rest[0], sc, attrs{"interpreter": name})
		default:
			w.shellInput(name, sc)
		}
	})
}

func source(w *walker, _ string, args []word, sc scope, from int) {
	w.dir = cwd{}
	switch {
	case len(args) == 0:
	case isStdin(args[0].text):
		sc.sameShell = true
		w.shellInput("source", sc)
		w.dir = cwd{}
	case hasSubstitution(args[0]):
		i := w.dynamic("source", sc, attrs{"input": "process substitution"})
		w.linkDownloads(i, from, len(w.ev)-1)
	default:
		w.onPath("script.source", args[0], sc, attrs{"interpreter": "current shell"})
	}
}

func findCmd(w *walker, _ string, args []word, sc scope, from int) {
	for len(args) > 0 && (args[0].text == "-H" || args[0].text == "-L" || args[0].text == "-P" || strings.HasPrefix(args[0].text, "-O") || args[0].text == "-D") {
		skip := 1
		if args[0].text == "-D" {
			skip = min(2, len(args))
		}
		args = args[skip:]
	}
	w.known = true // searching changes nothing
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
		case "-fprint", "-fprint0", "-fls", "-fprintf":
			if i+1 < len(args) {
				i++
				w.write(args[i], sc, attrs{"effect": "create", "via": "find"})
			}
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
				if w.stop() {
					return
				}
				if n := end - i; n > 256 { // the arguments are copied for each place
					w.spend(64 * n)
				}
				inner := make([]word, 0, end-i)
				for _, a := range args[i+1 : end] {
					if a.text != "{}" && strings.Contains(a.text, "{}") {
						a = word{text: strings.ReplaceAll(a.text, "{}", "(each file found)"), cert: evidence.Unresolved}
					} else if a.text == "{}" {
						a = word{text: r.text, cert: weaker(r.cert, evidence.Inferred), under: true, tilde: r.tilde}
					}
					inner = append(inner, a)
				}
				w.child(inner, sc, from)
			}
			if len(roots) > 16 {
				w.emit("process.invoke", "command", "find", evidence.Explicit, sc, attrs{"unclassified": "true"})
			}
			i = end
		}
	}
}

// fileName returns the name of the file that a word stands for. The directory
// may be unknown, but the name must be written out in full.
func fileName(a word) (string, bool) {
	i := strings.LastIndexByte(a.text, '/')
	name := a.text[i+1:]
	if a.under || a.clipped || name == "" || name == "." || name == ".." || !a.resolved() && (i < 0 || strings.ContainsAny(name, "$`\"'(){}[]*?\\ \t\n")) {
		if a.resolved() && !a.under && i == len(a.text)-1 {
			return path.Base(a.text), path.Base(a.text) != "/"
		}
		if t := strings.TrimSuffix(name, `"`); !a.resolved() && t != name && strings.HasPrefix(a.text, `"`) {
			a.text = a.text[:len(a.text)-1]
			return fileName(a)
		}
		return "", false
	}
	return name, true
}

func copyFiles(w *walker, name string, args []word, sc scope) {
	short, long := "tS", "target-directory suffix"
	if name == "install" {
		short, long = "tSmog", "target-directory suffix mode owner group strip-program"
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
			single := 0
			for _, s := range sources {
				if !s.multi {
					single++
				}
				intoDir = intoDir || s.glob // several files need a directory
			}
			intoDir = intoDir || single > 1 || strings.HasSuffix(dest.text, "/")
			if single < len(sources) && !intoDir {
				dest.cert = weaker(dest.cert, evidence.Inferred)
				sc.lowConf = "An argument may expand to options, to several words or to nothing, so the exact target is not certain."
			}
		}
	}
	if f.has("T", "no-target-directory") {
		intoDir = false
	}
	whole := false // the destination was reported as a directory
	for _, s := range sources {
		one := maps.Clone(at)
		if name == "ln" {
			one["link_target"] = clean(s.text)
		}
		base, named := fileName(s)
		switch {
		case intoDir && named:
			cert := s.cert
			if !s.resolved() {
				cert = evidence.Inferred // the name is known, only its origin is not
			}
			w.write(word{text: strings.TrimSuffix(dest.text, "/") + "/" + base, cert: weaker(dest.cert, cert), tilde: dest.tilde}, sc, one)
		case intoDir:
			if !whole {
				w.write(word{text: dest.text, cert: weaker(dest.cert, evidence.Inferred), tilde: dest.tilde, under: true}, sc, one)
			}
			whole = true
		case s.multi && len(sources) > 1:
			continue // options, or a file that the other operands cover
		default:
			if named && !f.has("T", "no-target-directory") {
				one["child"] = clean(base) // used if the destination is a directory
			}
			w.write(dest, sc, one)
		}
		if name == "mv" {
			w.onPath("file.remove", s, sc, attrs{"effect": "remove", "via": "mv"})
		}
	}
}

func sed(w *walker, name string, args []word, sc scope) {
	f, pos := parse(args, spec{short: "efl", attached: "i", long: "expression file line-length"})
	scripts := append(append([]word{}, f["e"]...), f["expression"]...)
	if f.has("f", "file") {
		w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"inline_code": "true"})
	} else if len(scripts) == 0 && len(pos) > 0 {
		scripts, pos = pos[:1], pos[1:]
	}
	if w.known = len(scripts) > 0 || f.has("f", "file"); !w.known {
		return
	}
	for _, s := range scripts {
		files, exec, ok := sedEffects(s.text)
		for _, file := range files {
			w.write(word{text: file, cert: s.cert}, sc, attrs{"effect": "create", "via": name})
		}
		if exec {
			w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"inline_code": "true"})
		} else if !ok || s.clipped {
			w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"unclassified": "true"})
		}
	}
	if f.has("i", "in-place") {
		for _, a := range pos {
			w.write(a, sc, attrs{"effect": "modify", "via": name})
		}
	}
}

func awk(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "Fvfeil", "assign field-separator file source include load", true)
	programs := append(append([]word{}, f["e"]...), f["source"]...)
	if len(programs) == 0 && !f.has("f", "file") && len(pos) > 0 {
		programs, pos = pos[:1], pos[1:]
	}
	if inc, ok := f.get("i", "include"); ok && inc.text == "inplace" {
		for _, a := range pos {
			w.write(a, sc, attrs{"effect": "modify", "via": name})
		}
	}
	if w.known = len(programs) > 0 && !f.has("f", "file", "i", "include", "l", "load"); !w.known {
		if len(args) > 0 {
			w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"inline_code": "true"})
		}
		return
	}
	for _, p := range programs {
		if t := strings.Trim(p.text, `" `); !p.resolved() && strings.HasPrefix(t, "$") {
			w.linkVariables(w.dynamic(name, sc, attrs{"input": "argument"}), p.node)
		} else if awkActs(p.text) || p.clipped {
			w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"inline_code": "true"})
		}
	}
}

var tarSpec = spec{
	short: "fCTXbgIKNVFHL",
	long: `file directory files-from exclude exclude-from strip-components transform use-compress-program owner group mode mtime format to-command checkpoint-action
		info-script new-volume-script rmt-command rsh-command newer after-date label blocking-factor record-size listed-incremental starting-file
		tape-length level sort suffix xform owner-map group-map quoting-style volno-file newer-mtime exclude-ignore exclude-tag add-file occurrence`,
	flags: `extract get list create append update diff compare delete catenate concatenate dereference hard-dereference verbose verify version gzip gunzip ungzip
		bzip2 xz lzma lzip lzop zstd compress uncompress auto-compress no-auto-compress absolute-names same-owner no-same-owner same-permissions preserve-permissions
		no-same-permissions same-order preserve-order numeric-owner overwrite overwrite-dir no-overwrite-dir keep-old-files skip-old-files keep-newer-files unlink-first
		recursive-unlink to-stdout touch wildcards no-wildcards wildcards-match-slash anchored no-anchored ignore-case no-ignore-case ignore-zeros
		ignore-failed-read ignore-command-error sparse totals warning help usage remove-files no-recursion recursion one-file-system exclude-vcs
		exclude-vcs-ignores exclude-backups exclude-caches selinux acls xattrs no-selinux no-acls no-xattrs delay-directory-restore keep-directory-symlink null
		one-top-level no-null seek no-seek force-local interactive confirmation multi-volume checkpoint show-defaults show-omitted-dirs block-number full-time utc backup
		incremental check-links portability old-archive posix unquote restrict index-file`,
}

func extractTar(w *walker, _ string, args []word, sc scope) {
	if len(args) == 0 {
		return
	}
	if !strings.HasPrefix(args[0].text, "-") && args[0].resolved() {
		// In the old style, the values of all letters follow in order.
		var list []word
		rest := args[1:]
		for _, l := range args[0].text {
			list = append(list, word{text: "-" + string(l), cert: args[0].cert})
			if strings.ContainsRune(tarSpec.short, l) && len(rest) > 0 {
				list, rest = append(list, rest[0]), rest[1:]
			}
		}
		args = append(list, rest...)
	}
	f, _ := parse(args, tarSpec)
	if f.has("I", "use-compress-program", "to-command", "checkpoint-action", "F", "info-script", "new-volume-script", "rmt-command", "rsh-command") {
		w.emit("process.invoke", "command", "tar", evidence.Explicit, sc, attrs{"inline_code": "true"}) // it starts another program
	}
	if !f.has("x", "extract", "get") {
		w.known = f.has("t", "list", "d", "diff", "compare")
		if o, ok := f.get("f", "file"); f.has("c", "create", "r", "append", "u", "update", "A", "catenate", "concatenate", "delete") {
			if !ok || o.text == "-" {
				w.known = true
				return
			}
			w.write(o, sc, attrs{"effect": "create", "via": "tar"})
		}
		return
	}
	if f.has("O", "to-stdout", "to-command") {
		w.known = true
		return
	}
	dir, ok := f.get("C", "directory")
	if !ok {
		dir = word{text: ".", cert: evidence.Explicit}
	}
	if top, has := f.get("one-top-level"); has && top.text != "" {
		if strings.HasPrefix(top.text, "/") {
			ok = false
		}
		dir = inDir(dir, ok, top)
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
	f, pos := options(args, "otcaP", "option target-release default-release config-file host-architecture build-profiles", false)
	pos = fromVerb(pos)
	if len(pos) == 0 {
		return
	}
	at := attrs{"manager": "apt", "effect": "install"}
	if f.has("allow-unauthenticated", "force-yes", "allow-insecure-repositories") {
		at["unauthenticated"] = "true"
	}
	switch pos[0].text {
	case "install", "reinstall", "build-dep", "satisfy":
		if len(pos) == 1 {
			w.emit("package.install", "package_set", "missing dependencies", evidence.Explicit, sc, at)
		}
	case "remove", "purge", "autoremove", "autopurge":
		at["effect"] = "remove"
		if len(pos) == 1 {
			w.emit("package.install", "package_set", "packages no longer needed", evidence.Explicit, sc, at)
		}
	case "upgrade", "dist-upgrade", "full-upgrade", "safe-upgrade":
		w.emit("package.install", "package_set", "all upgradable packages", evidence.Explicit, sc, at)
	case "update", "list", "search", "show", "policy", "depends", "rdepends", "showsrc", "changelog", "check", "clean", "autoclean", "moo", "help":
		w.known = true
		return
	default:
		return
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
	f, pos := options(args, "D", "root admindir instdir", false)
	at := attrs{"manager": "dpkg", "effect": "install"}
	if r, ok := f.get("root", "instdir", "admindir"); ok {
		sc = w.otherRoot(r, sc)
	}
	switch {
	case name == "gdebi" || f.has("i", "install", "unpack"):
	case f.has("r", "remove", "P", "purge"):
		at["effect"] = "remove"
	case f.has("x", "extract", "X", "vextract") && len(pos) > 1:
		w.write(pos[1], sc, attrs{"effect": "create", "via": "dpkg", "recursive": "true"})
		return
	default:
		w.known = f.has("l", "list", "L", "listfiles", "s", "status", "S", "search", "p", "print-avail", "print-architecture", "print-foreign-architectures",
			"compare-versions", "get-selections", "V", "verify", "C", "audit", "c", "contents", "I", "info", "f", "field", "W", "show", "version", "help", "assert-multi-arch", "validate-version")
		return
	}
	w.packages(pos, sc, at)
}

// packageManager describes a package manager that is used by verbs.
type packageManager struct {
	name            string
	install, remove string
	upgrade         string // without package names: everything
	read            string // verbs that change nothing
	short, long     string
	root            string // option that selects another root directory
	extra           string // options whose value is a package too
}

var managers = map[string]packageManager{
	"pip": {name: "pip", install: "install", remove: "uninstall", read: "list show freeze check help index search inspect hash", short: "rcetfi",
		long:  "requirement constraint editable index-url extra-index-url find-links trusted-host target platform python-version implementation abi root prefix src upgrade-strategy no-binary only-binary cache-dir proxy log retries timeout exists-action cert client-cert progress-bar config-settings global-option report python keyring-provider use-feature use-deprecated group",
		extra: "r requirement e editable group"},
	"pipx": {name: "pipx", install: "install inject", remove: "uninstall uninstall-all", upgrade: "upgrade upgrade-all", read: "list environment help", long: "spec pip-args python index-url suffix"},
	"gem":  {name: "gem", install: "install i", remove: "uninstall", upgrade: "update", read: "list search info environment env help which outdated", short: "vinsP", long: "version install-dir bindir source platform trust-policy"},
	"snap": {name: "snap", install: "install", remove: "remove", upgrade: "refresh", read: "list find info version help changes", long: "channel revision name cohort"},
	"flatpak": {name: "flatpak", install: "install", remove: "uninstall remove", upgrade: "update upgrade", read: "list info search remotes remote-ls ps history",
		long: "arch installation sideload-repo subpath commit"},
	"dnf": {name: "dnf", install: "install localinstall reinstall downgrade groupinstall", remove: "remove erase autoremove groupremove", upgrade: "upgrade update distro-sync",
		read: "list info search repolist check-update makecache history provides repoquery deplist help", short: "cxdeR",
		long: "config enablerepo disablerepo repo repoid repofrompath exclude releasever installroot setopt color comment advisory forcearch destdir downloaddir debuglevel errorlevel", root: "installroot"},
	"zypper": {name: "zypper", install: "install in", remove: "remove rm", upgrade: "update up dist-upgrade dup patch", read: "search se info if list-updates lu repos lr refresh ref packages pa patterns pt help", short: "tcCDR",
		long: "type repo from config root reposd-dir cache-dir solv-cache-dir raw-cache-dir pkg-cache-dir plus-repo plus-content releasever", root: "root"},
	"brew": {name: "brew", install: "install reinstall", remove: "uninstall remove rm", upgrade: "upgrade", read: "list ls info search outdated deps config doctor help"},
	"apk": {name: "apk", install: "add", remove: "del", upgrade: "upgrade", read: "info search list policy version stats update dot audit verify", short: "tXp",
		long: "virtual repository root arch keys-dir repositories-file cache-dir cache-max-age wait progress-fd", root: "root"},
}

func (m packageManager) handle(w *walker, _ string, args []word, sc scope) {
	f, pos := options(args, m.short, m.long, false)
	if m.root != "" {
		letter := map[string]string{"apk": "p", "zypper": "R"}[m.name]
		if r, ok := f.get(m.root, letter); ok {
			sc = w.otherRoot(r, sc)
		}
	}
	pos = fromVerb(pos)
	if len(pos) == 0 {
		return
	}
	verb, list := pos[0].text, pos[1:]
	at := attrs{"manager": m.name, "effect": "install"}
	upgrade := fieldSet(m.upgrade)[verb]
	switch {
	case fieldSet(m.read)[verb]:
		w.known = true
		return
	case fieldSet(m.install)[verb], upgrade:
	case fieldSet(m.remove)[verb]:
		at["effect"] = "remove"
	default:
		return
	}
	for _, o := range strings.Fields(m.extra) {
		if o == "r" || o == "requirement" {
			for _, a := range f[o] {
				w.emit("package.install", "package_set", "packages listed in "+clean(a.text), evidence.Unresolved, sc, at)
			}
			continue
		}
		list = append(list[:len(list):len(list)], f[o]...)
	}
	if m.name == "flatpak" && verb == "install" && len(list) > 1 && !strings.Contains(list[0].text, ".") {
		list = list[1:] // the first operand is the remote
	}
	switch {
	case len(list) > 0:
		w.packages(list, sc, at)
	case upgrade:
		w.emit("package.install", "package_set", "all upgradable packages", evidence.Explicit, sc, at)
	case verb == "autoremove":
		w.emit("package.install", "package_set", "packages no longer needed", evidence.Explicit, sc, at)
	}
}

func cargo(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "FjpZ", "git path branch tag rev version vers root registry index target target-dir features profile jobs bin example config color", false)
	pos = fromVerb(pos)
	if len(pos) > 0 && strings.HasPrefix(pos[0].text, "+") { // toolchain
		pos = pos[1:]
	}
	if len(pos) == 0 {
		return
	}
	at := attrs{"manager": "cargo", "effect": "install"}
	switch pos[0].text {
	case "install":
	case "uninstall":
		at["effect"] = "remove"
	case "search", "tree", "metadata", "help":
		w.known = true
		return
	default:
		w.invoke(name, args, sc)
		return
	}
	list := pos[1:]
	if u, ok := f.get("git"); ok {
		w.download(u, sc, "cargo", nil)
		if len(list) == 0 {
			list = []word{u}
		}
	} else if p, ok := f.get("path"); ok && len(list) == 0 {
		list = []word{p}
	}
	w.packages(list, sc, at)
}

// goTool handles the go command, whose options have one dash and full names.
func goTool(w *walker, name string, args []word, sc scope) {
	if len(args) == 0 || !args[0].resolved() {
		return
	}
	values := fieldSet("ldflags tags gcflags asmflags gccgoflags mod modfile overlay p pkgdir toolexec buildmode compiler buildvcs installsuffix C exec")
	var pos, outs []word
	for i := 1; i < len(args); i++ {
		t := args[i].text
		if !strings.HasPrefix(t, "-") {
			pos = append(pos, args[i:]...)
			break
		}
		opt, val, ok := strings.Cut(strings.TrimLeft(t, "-"), "=")
		switch {
		case opt == "o" && ok:
			outs = append(outs, word{text: val, cert: args[i].cert})
		case opt == "o" && i+1 < len(args):
			i++
			outs = append(outs, args[i])
		case !ok && values[opt]:
			i++
		}
	}
	switch args[0].text {
	case "install", "get":
		if len(pos) == 0 {
			pos = []word{{text: "./", cert: evidence.Explicit}}
		}
		w.packages(pos, sc, attrs{"manager": "go", "effect": "install"})
	case "version", "env", "list", "doc", "help", "vet":
		w.known = len(outs) == 0 && !slices.ContainsFunc(args, func(a word) bool { return a.text == "-w" || a.text == "-u" })
	default:
		for _, o := range outs {
			w.write(o, sc, attrs{"effect": "create", "via": "go"})
		}
		w.invoke(name, args, sc)
	}
}

func npm(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "wC", "prefix registry workspace cwd dir cache userconfig globalconfig tag loglevel omit include scope filter modules-folder", false)
	at := attrs{"manager": name, "effect": "install"}
	verb := ""
	if pos = fromVerb(pos); len(pos) > 0 {
		verb, pos = pos[0].text, pos[1:]
	} else if name == "yarn" && !f.has("version", "v", "help", "h") {
		verb = "install"
	}
	if name == "yarn" && verb == "global" && len(pos) > 0 {
		f["g"], verb, pos = []word{{}}, pos[0].text, pos[1:]
	}
	switch verb {
	case "":
		w.known = f.has("version", "v", "help", "h")
		return
	case "install", "i", "add", "ci", "in", "update", "upgrade", "up":
	case "uninstall", "remove", "rm", "un", "r":
		at["effect"] = "remove"
	case "list", "ls", "view", "info", "outdated", "root", "bin", "help", "search", "ping", "whoami":
		w.known = true
		return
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
	return word{text: strings.TrimSuffix(dir.text, "/") + "/" + f.text, cert: weaker(dir.cert, f.cert), tilde: dir.tilde}
}

// The option lists follow "curl --help all" and "wget --help", with older and
// newer options added. A word after an option that is in neither list may be
// the value of that option, so it is never shown.
var (
	curlSpec = spec{
		short: "AbcCdDeEFhHKmoPQrtTuUwxXyYz",
		long: `abstract-unix-socket alt-svc aws-sigv4 cacert capath cert cert-type ciphers config connect-timeout connect-to continue-at cookie cookie-jar
			create-file-mode crlfile curves data data-ascii data-binary data-raw data-urlencode delegation dns-interface dns-ipv4-addr dns-ipv6-addr dns-servers
			doh-url dump-header ech egd-file engine etag-compare etag-save expect100-timeout form form-string ftp-account ftp-alternative-to-user ftp-method
			ftp-port ftp-ssl-ccc-mode happy-eyeballs-timeout-ms haproxy-clientip header hostpubmd5 hostpubsha256 hsts interface ip-tos ipfs-gateway json
			keepalive-cnt keepalive-time key key-type knownhosts krb libcurl limit-rate local-port login-options mail-auth mail-from mail-rcpt max-filesize
			max-redirs max-time netrc-file noproxy oauth2-bearer output output-dir parallel-max parallel-max-host pass pinnedpubkey preproxy proto proto-default
			proto-redir proxy proxy-cacert proxy-capath proxy-cert proxy-cert-type proxy-ciphers proxy-crlfile proxy-header proxy-key proxy-key-type proxy-pass
			proxy-pinnedpubkey proxy-service-name proxy-tls13-ciphers proxy-tlsauthtype proxy-tlspassword proxy-tlsuser proxy-user proxy1.0 pubkey quote
			random-file range rate referer request request-target resolve retry retry-delay retry-max-time sasl-authzid service-name sigalgs socks4 socks4a socks5
			socks5-gssapi-service socks5-hostname speed-limit speed-time ssl-sessions stderr telnet-option tftp-blksize time-cond tls-max tls13-ciphers
			tlsauthtype tlspassword tlsuser trace trace-ascii trace-config unix-socket upload-file upload-flags url url-query user user-agent variable
			vlan-priority write-out`,
		flags: `help anyauth append basic ca-native cert-status compressed compressed-ssh create-dirs crlf digest disable disable-eprt disable-epsv
			disallow-username-in-url doh-cert-status doh-insecure dump-ca-embed fail fail-early fail-with-body false-start follow form-escape ftp-create-dirs
			ftp-pasv ftp-pret ftp-skip-pasv-ip ftp-ssl ftp-ssl-reqd ftp-ssl-ccc ftp-ssl-control get globoff haproxy-protocol head http0.9 http1.0 http1.1 http2
			http2-prior-knowledge http3 http3-only ignore-content-length include insecure ipv4 ipv6 junk-session-cookies list-only location location-trusted
			mail-rcpt-allowfails manual metalink mptcp negotiate netrc netrc-optional next no-alpn no-buffer no-clobber no-fail no-keepalive no-npn
			no-progress-meter no-sessionid no-silent no-insecure no-location no-verbose no-compressed ntlm ntlm-wb out-null parallel parallel-immediate path-as-is
			post301 post302 post303 progress-bar progress-meter proxy-anyauth proxy-basic proxy-ca-native proxy-digest proxy-http2 proxy-http3 proxy-insecure
			proxy-negotiate proxy-ntlm proxy-ssl-allow-beast proxy-ssl-auto-client-cert proxy-tlsv1 proxytunnel raw remote-header-name remote-name
			remote-name-all remote-time remove-on-error retry-all-errors retry-connrefused sasl-ir show-error show-headers silent skip-existing socks5-basic
			socks5-gssapi socks5-gssapi-nec ssl ssl-allow-beast ssl-auto-client-cert ssl-no-revoke ssl-reqd ssl-revoke-best-effort sslv2 sslv3 styled-output
			suppress-connect-headers tcp-fastopen tcp-nodelay tftp-no-options tls-earlydata tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 tr-encoding trace-ids
			trace-time use-ascii verbose version xattr`,
	}
	wgetSpec = spec{
		short: "eoaiBtOTwQPUlARDIXn", // -n takes letters, as in -nv
		long: `execute output-file append-output report-speed input-file base config rejected-log tries retry-on-http-error output-document start-pos progress
			timeout dns-timeout connect-timeout read-timeout wait waitretry quota bind-address limit-rate restrict-file-names prefer-family user password
			use-askpass local-encoding remote-encoding directory-prefix cut-dirs http-user http-password http-passwd default-page header compression max-redirect
			proxy-user proxy-password proxy-passwd referer user-agent load-cookies save-cookies post-data post-file method body-data body-file secure-protocol
			certificate certificate-type private-key private-key-type ca-certificate ca-directory crl-file pinnedpubkey ciphers random-file egd-file hsts-file
			ftp-user ftp-password ftp-passwd warc-file warc-header warc-max-size warc-dedup warc-tempdir level backups accept reject accept-regex reject-regex
			regex-type domains exclude-domains follow-tags ignore-tags include-directories exclude-directories dns-servers bind-dns-address preferred-location proxy`,
		flags: `adjust-extension ask-password auth-no-challenge background backup-converted content-disposition content-on-error continue convert-file-only
			convert-links debug delete-after dont-remove-listing follow-ftp force-directories force-html ftps-clear-data-connection ftps-fallback-to-ftp ftps-implicit
			ftps-resume-ssl help html-extension https-only if-modified-since ignore-case ignore-length inet4-only inet6-only iri keep-badhash keep-session-cookies
			metalink-over-http mirror no-cache no-check-certificate no-clobber no-config no-cookies no-directories no-dns-cache no-glob no-host-directories no-hsts
			no-http-keep-alive no-if-modified-since no-iri no-netrc no-parent no-passive-ftp no-proxy no-remove-listing no-use-server-timestamps no-verbose
			no-warc-compression no-warc-digests no-warc-keep-log no-xattr no-check-crl page-requisites passive-ftp preserve-permissions protocol-directories quiet
			random-wait recursive relative retr-symlinks retry-connrefused retry-on-host-error save-headers server-response show-progress span-hosts spider
			strict-comments timestamping trust-server-names unlink use-server-timestamps verbose version warc-cdx xattr`,
	}
)

// addresses drops operands that are more likely options or their values.
func (w *walker) addresses(f flags, list []word, tool string, sc scope) []word {
	for name, values := range f {
		if sensitiveName(name) || name == "pass" || name == "proxy-pass" {
			for _, v := range values {
				if !locates(name, v.text) {
					w.secret(v.text) // also covers abbreviated option names
				}
			}
		}
	}
	var out []word
	for _, a := range list {
		if a.unsure && !strings.Contains(a.text, "://") {
			w.secret(a.text)
			continue
		}
		if a.multi && len(list) > 1 {
			w.emit("process.invoke", "command", tool, evidence.Explicit, sc, attrs{"unclassified": "true"}) // unknown options
			continue
		}
		w.userinfo(a.text)
		if a.unsure {
			a.cert = evidence.Unresolved
		}
		out = append(out, a)
	}
	return out
}

func (w *walker) outputs(f flags, sc scope, via string, names ...string) {
	for _, n := range names {
		for _, o := range f[n] {
			if o.text != "-" && o.text != "%" && o.text != "" {
				w.write(o, sc, attrs{"effect": "create", "via": via})
			}
		}
	}
}

func curl(w *walker, _ string, args []word, sc scope) {
	f, urls := parse(args, curlSpec)
	urls = w.addresses(f, append(urls, f["url"]...), "curl", sc)
	w.known = len(urls) == 0 && f.has("V", "version", "h", "help", "M", "manual")
	at := attrs{}
	if f.has("k", "insecure") {
		at["tls_verification"] = "disabled"
	}
	if f.has("d", "data", "data-ascii", "data-raw", "data-binary", "data-urlencode", "F", "form", "form-string", "T", "upload-file", "json", "url-query") {
		at["sends_data"] = "true"
	}
	if c, ok := f.get("K", "config"); ok {
		w.emit("net.download", "url", "addresses in "+clean(c.text), evidence.Unresolved, sc, attrs{"tool": "curl"})
	}
	outs := append(append([]word{}, f["o"]...), f["output"]...)
	dir, hasDir := f.get("output-dir")
	for i, u := range urls {
		w.download(u, sc, "curl", at)
		switch {
		case i < len(outs) && outs[i].text != "-":
			w.write(inDir(dir, hasDir, outs[i]), sc, attrs{"effect": "create", "via": "curl"})
		case i >= len(outs) && f.has("O", "remote-name", "remote-name-all"):
			w.write(inDir(dir, hasDir, urlFile(u)), sc, attrs{"effect": "create", "via": "curl"})
		}
	}
	w.outputs(f, sc, "curl", "c", "cookie-jar", "D", "dump-header", "trace", "trace-ascii", "stderr", "etag-save", "libcurl", "hsts", "alt-svc", "ssl-sessions")
}

func wget(w *walker, _ string, args []word, sc scope) {
	f, urls := parse(args, wgetSpec)
	urls = w.addresses(f, urls, "wget", sc)
	w.known = len(urls) == 0 && f.has("V", "version", "h", "help")
	at := attrs{}
	if f.has("no-check-certificate") {
		at["tls_verification"] = "disabled"
	}
	if f.has("post-data", "post-file", "body-data", "body-file") {
		at["sends_data"] = "true"
	}
	if c, ok := f.get("i", "input-file"); ok {
		w.emit("net.download", "url", "addresses in "+clean(c.text), evidence.Unresolved, sc, attrs{"tool": "wget"})
	}
	out, hasOut := f.get("O", "output-document")
	dir, hasDir := f.get("P", "directory-prefix")
	for _, u := range urls {
		w.download(u, sc, "wget", at)
		switch {
		case hasOut || f.has("spider"):
		case f.has("r", "recursive", "m", "mirror", "p", "page-requisites"):
			if !hasDir {
				dir = word{text: ".", cert: evidence.Explicit}
			}
			w.write(dir, sc, attrs{"effect": "create", "via": "wget", "recursive": "true"})
		default:
			w.write(inDir(dir, hasDir, urlFile(u)), sc, attrs{"effect": "create", "via": "wget"})
		}
	}
	if hasOut && out.text != "-" && len(urls) > 0 {
		w.write(out, sc, attrs{"effect": "create", "via": "wget"})
	}
	w.outputs(f, sc, "wget", "o", "output-file", "a", "append-output", "save-cookies", "rejected-log", "warc-file")
}

func git(w *walker, name string, args []word, sc scope) {
	g, rest := options(args, "Cc", "git-dir work-tree namespace exec-path config-env", true)
	if rest = fromVerb(rest); len(rest) == 0 {
		w.known = g.has("version", "help", "h", "v")
		return
	}
	w.isolated(func() {
		if d, ok := g.get("C"); ok {
			w.enter(d, sc)
		}
		_, pos := options(rest[1:], "bocju", "depth branch origin config reference reference-if-able jobs template upload-pack separate-git-dir shallow-since shallow-exclude filter server-option bundle-uri", false)
		switch rest[0].text {
		case "clone":
			if len(pos) == 0 {
				return
			}
			w.download(pos[0], sc, "git", nil)
			dest := urlFile(pos[0])
			dest.text = strings.TrimSuffix(dest.text, ".git")
			if len(pos) > 1 {
				dest = pos[1]
			}
			w.write(dest, sc, attrs{"effect": "create", "via": "git", "recursive": "true"})
		case "pull", "fetch", "submodule", "ls-remote":
			w.emit("net.download", "url", "configured Git remote", evidence.Unresolved, sc, attrs{"tool": "git"})
		case "status", "log", "rev-parse", "describe", "ls-files", "ls-tree", "rev-list", "show-ref", "merge-base", "cat-file", "blame", "shortlog", "version", "help":
			w.known = true
		default:
			w.invoke(name, args, sc)
		}
	})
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
	if (a.resolved() || at["effect"] == "unknown" && !strings.Contains(name, "$")) && !pathinfo.HasUnitSuffix(name) {
		name += ".service"
	}
	w.emit("service.register", "unit", clean(name), a.cert, sc, at)
	if strings.HasSuffix(name, ".timer") && (at["effect"] == "enable" || at["effect"] == "start") {
		w.emit("schedule.register", "unit", clean(name), a.cert, sc, attrs{"effect": "schedule", "manager": at["manager"]})
	}
}

// unitEffects maps an action on a service to its effect.
var unitEffects = map[string]string{
	"enable": "enable", "reenable": "enable", "preset": "enable", "set-default": "enable", "add-wants": "enable", "add-requires": "enable",
	"link": "link", "unmask": "unmask", "disable": "disable", "mask": "disable", "edit": "modify", "revert": "modify", "set-property": "modify",
	"start": "start", "restart": "start", "try-restart": "start", "condrestart": "start", "reload-or-restart": "start", "try-reload-or-restart": "start",
	"reload": "start", "force-reload": "start", "isolate": "start", "stop": "stop", "kill": "stop",
}

func systemctl(w *walker, _ string, args []word, sc scope) {
	f, pos := options(args, "HMtpnosP", "host machine type property root image signal kill-whom kill-who lines output state job-mode boot-loader-entry firmware-setup timestamp drop-in what when", false)
	if pos = fromVerb(pos); len(pos) == 0 {
		w.known = !f.has("H", "host", "M", "machine")
		return
	}
	if r, ok := f.get("root", "image"); ok {
		sc = w.otherRoot(r, sc)
	}
	if h, ok := f.get("H", "host", "M", "machine"); ok {
		sc = otherSystem(h, sc)
	}
	verb := pos[0].text
	switch verb {
	case "status", "show", "cat", "help", "get-default", "is-active", "is-enabled", "is-failed", "is-system-running", "show-environment", "daemon-reload", "daemon-reexec", "reset-failed":
		w.known = true
		return
	}
	if strings.HasPrefix(verb, "list-") {
		w.known = true
		return
	}
	effect := unitEffects[verb]
	if effect == "" || !pos[0].resolved() {
		return
	}
	mgr := "system"
	if f.has("user", "global") {
		mgr = "user"
	}
	units := pos[1:]
	if verb == "set-property" && len(units) > 1 {
		units = units[:1]
	}
	for _, a := range units {
		w.unitOp(a, sc, attrs{"effect": effect, "action": verb, "manager": mgr, "starts_now": recursive(f.has("now") && effect == "enable")})
	}
}

// serviceAction handles "service NAME ACTION" and similar tools.
func (w *walker) serviceAction(name, action word, sc scope) {
	at := attrs{"action": clean(action.text), "manager": "system"}
	if action.resolved() {
		if action.text == "status" {
			w.known = true
			return
		}
		if at["effect"] = unitEffects[action.text]; at["effect"] == "" {
			return // an action that only the script itself defines
		}
	} else {
		at["effect"], name.cert = "unknown", evidence.Unresolved
	}
	w.unitOp(name, sc, at)
}

func initTool(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "", "level", false)
	effects := map[string]string{"defaults": "enable", "enable": "enable", "on": "enable", "reset": "enable", "resetpriorities": "enable", "add": "enable",
		"defaults-disabled": "disable", "remove": "disable", "disable": "disable", "off": "disable", "del": "disable", "delete": "disable", "start": "enable", "stop": "disable"}
	verb := word{}
	switch {
	case f.has("list", "help", "version"), name == "rc-update" && (len(pos) == 0 || pos[0].text == "show"):
		w.known = true
		return
	case name == "chkconfig" && len(pos) > 0 && f.has("add", "del"):
		verb = word{text: "add"}
		if f.has("del") {
			verb.text = "del"
		}
	case name == "rc-update" && len(pos) > 1:
		verb, pos = pos[0], pos[1:]
	case len(pos) > 1:
		verb = pos[1]
	default:
		w.known = name == "chkconfig" && len(pos) == 1 // it only asks
		return
	}
	if effect := effects[verb.text]; effect != "" {
		w.unitOp(pos[0], sc, attrs{"effect": effect, "action": name, "manager": "system"})
	}
}

func atJob(w *walker, name string, args []word, sc scope) {
	if f, _ := options(args, "fqt", "", false); f.has("l", "V", "d", "r", "c") {
		w.known = f.has("l", "V", "c")
		return
	}
	w.emit("schedule.register", "schedule", name, evidence.Explicit, sc, attrs{"effect": "schedule"})
}

func addRepo(w *walker, _ string, args []word, sc scope) {
	f, pos := options(args, "PSUCpsc", "", false)
	at := attrs{"effect": "repo"}
	if w.known = f.has("l", "list"); w.known {
		return
	}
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

// accountTool describes how one tool names the account it changes.
type accountTool struct {
	short, long string
	first       bool   // the account is the first operand, not the last
	fallback    string // subject without an operand
	read        string // letters that only show or check something
}

var accountTools = map[string]accountTool{
	"useradd": {short: "bcdefgGkKpRPsuZ", long: "base-dir comment home-dir home expiredate inactive gid groups skel key password root prefix shell uid selinux-user selinux-range"},
	"usermod": {short: "cdefgGlpRPsuvVwWZ", long: "comment home expiredate inactive gid groups login password root prefix shell uid add-subuids del-subuids add-subgids del-subgids selinux-user selinux-range"},
	"userdel": {short: "RP", long: "root prefix"},
	"adduser": {short: "bcdefgGhkKpRsu", first: true,
		long: "home shell uid firstuid lastuid firstgid lastgid ingroup gid gecos comment conf add-extra-groups-list home-dir base-dir groups password root expiredate inactive skel key"},
	"deluser":  {long: "conf backup-to backup-suffix", first: true},
	"groupadd": {short: "gKpRPU", long: "gid key password root prefix users"},
	"groupmod": {short: "gnpRPU", long: "gid new-name password root prefix users"},
	"groupdel": {short: "RP", long: "root prefix"},
	"addgroup": {short: "gc", long: "gid firstgid lastgid conf shell", first: true},
	"delgroup": {long: "conf", first: true},
	"gpasswd":  {short: "adAMQR", long: "add delete administrators members root"},
	"passwd":   {short: "inwxRPr", long: "inactive mindays warndays maxdays root prefix repository", first: true, fallback: "current user", read: "S"},
	"chpasswd": {short: "csRP", long: "crypt-method sha-rounds root prefix"},
	"newusers": {short: "csR", long: "crypt-method sha-rounds root", fallback: "accounts in a file"},
	"chage":    {short: "dEImMRPW", long: "lastday expiredate inactive mindays maxdays root prefix warndays", read: "l"},
	"chsh":     {short: "sRP", long: "shell root prefix", first: true, fallback: "current user"},
	"visudo":   {short: "f", long: "file", fallback: "sudoers", read: "c"},
}

func account(w *walker, name string, args []word, sc scope) {
	t := accountTools[name]
	f, pos := options(args, t.short, t.long, false)
	if t.read != "" && f.has(t.read) && name != "visudo" {
		w.known = true
		return
	}
	if name == "visudo" && f.has("c", "check") {
		w.known = true
		return
	}
	if r, ok := f.get("root", "R", "prefix", "P"); ok {
		sc = w.otherRoot(r, sc)
	}
	subject := word{text: "(not determined)", cert: evidence.Unresolved}
	switch {
	case name == "chpasswd":
		subject.text = "(standard input)"
	case name == "newusers" || name == "visudo":
		subject = word{text: t.fallback, cert: evidence.Explicit}
	case len(pos) > 0 && t.first:
		subject = pos[0]
		if rest := fromVerb(pos); len(rest) > 0 {
			subject = rest[0]
		}
	case len(pos) > 0:
		subject = pos[len(pos)-1]
	case t.fallback != "":
		subject = word{text: t.fallback, cert: evidence.Explicit}
	}
	w.emit("account.change", "account", clean(subject.text), subject.cert, sc, attrs{"tool": name})
}
