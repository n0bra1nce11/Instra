package analyzer

import (
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/pathinfo"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

type attrs = map[string]string

// Text describing each category. Wording states what a command could do.
var about = map[string][2]string{
	"file.write":        {"Could create or modify this path.", "Shows which parts of the system the installer would change."},
	"file.remove":       {"Could remove this path.", "Removal can lose data or disable existing software."},
	"dir.create":        {"Could create this directory.", "Shows where the software would place files."},
	"package.install":   {"Requests a package manager change.", "Packages can run their own scripts with administrator rights."},
	"net.download":      {"Could download from this address.", "Downloaded content was not part of this analysis and can change at any time."},
	"privilege.request": {"Requests elevated privileges.", "Commands run this way can change any part of the system."},
	"perm.change":       {"Could change permissions or capabilities.", "Broad permissions, setuid bits and capabilities can weaken the system."},
	"owner.change":      {"Could change file ownership.", "Ownership decides who can modify the files later."},
	"service.register":  {"Could register or control a background service.", "Services can start automatically and keep running."},
	"shell.startup":     {"Could change a shell startup file.", "Startup files run every time a shell opens."},
	"schedule.register": {"Could register a scheduled task.", "Scheduled tasks run later without interaction."},
	"repo.change":       {"Could change package sources or their signing keys.", "Package sources decide which software the system trusts for updates."},
	"dynamic.command":   {"Runs a command that is only known at run time.", "Static analysis cannot show what this would do."},
	"process.invoke":    {"Runs another program.", "The behaviour of that program was not analysed."},
	"script.source":     {"Runs shell code from another file.", "The contents of that file were not analysed."},
	"access.rules":      {"Could change who may log in or act as administrator.", "These files decide who can log in or gets elevated rights."},
	"system.hook":       {"Could change a file that the system loads by itself.", "Such files take effect without anyone starting the software."},
	"account.change":    {"Could change user or group accounts.", "Accounts and group membership grant access."},
}

// emit records one predicted operation for the current command.
func (w *walker) emit(category, kind, value string, cert evidence.Certainty, sc scope, extra attrs) int {
	at := attrs{}
	maps.Copy(at, extra)
	if foreign := sc.root != nil && kind != "path" && kind != "relative_path" && kind != "url" && kind != "command"; foreign {
		cert = evidence.Unresolved
		at["root"] = clean(sc.root.value)
		if at["manager"] == "system" || at["manager"] == "user" {
			at["manager"] = "other system"
		}
	}
	conf := map[evidence.Certainty]evidence.Confidence{
		evidence.Explicit: evidence.High, evidence.Inferred: evidence.Medium, evidence.Unresolved: evidence.Low}[cert]
	for k, v := range at {
		if v == "" {
			delete(at, k)
		}
	}
	if special := pathinfo.SpecialMode(at["mode"]); len(special) > 0 {
		at["special"] = strings.Join(special, ", ")
	}
	if len(sc.tags) > 0 {
		at["context"] = sanitize.Clip(strings.Join(sc.tags, ","), 256)
		if slices.Contains(sc.tags, "conditional") {
			at["conditional"] = "true"
		}
	}
	if sc.privileged {
		at["privileged"] = "true"
	}
	if sc.background {
		at["background"] = "true"
	}
	var limits []string
	if at["root"] != "" {
		limits = append(limits, "This applies to another root directory or system, not to the one the script runs on.")
	} else if cert == evidence.Unresolved {
		limits = append(limits, "The target depends on run-time values and could not be determined.")
	}
	if cert == evidence.Inferred {
		limits = append(limits, "The target was derived from other parts of the script, or from the home directory.")
	}
	if kind == "relative_path" {
		limits = append(limits, "The path is relative and the working directory is not known.")
	}
	if sc.lowConf != "" {
		conf = evidence.Low
		limits = append(limits, sc.lowConf)
	}
	excerpt := w.currentExcerpt()
	return w.add(evidence.Evidence{
		Class: evidence.Predicted, Category: category,
		Source:  evidence.Source{Line: w.line(w.cur), Column: int(w.cur.Pos().Col()), EndLine: w.endLine},
		Subject: evidence.Subject{Kind: kind, Value: value}, Certainty: cert, Confidence: conf, Availability: evidence.Available,
		Excerpt: excerpt, Explanation: about[category][0], Relevance: about[category][1], Limitations: limits, Attributes: at,
	})
}

func clean(s string) string {
	return sanitize.Clip(sanitize.Redact(sanitize.Terminal(s)), 1024)
}

// target is a path after working-directory resolution.
type target struct {
	kind, value string // value is escaped and redacted
	raw         string // unescaped, for name checks
	cert        evidence.Certainty
	under       bool
	foreign     bool // below another root directory
}

func (w *walker) path(a word, sc scope) target {
	t := target{kind: "path", raw: a.text, cert: a.cert, under: a.under}
	switch {
	case !a.resolved():
	case strings.HasPrefix(a.text, "/"):
		t.raw = path.Clean(a.text)
	case a.tilde:
		t.raw = homeJoin(a.text[1:])
	case sc.root != nil: // a new root starts at its top directory
		t.raw = path.Join("/", a.text)
	case w.dir.known:
		t.cert = evidence.Inferred
		if strings.HasPrefix(w.dir.dir, "~") {
			t.raw = homeJoin(w.dir.dir[1:] + "/" + a.text)
		} else {
			t.raw = path.Join(w.dir.dir, a.text)
		}
	default:
		t.kind = "relative_path"
		if strings.HasPrefix(a.text, "~") {
			t.raw = "./" + a.text // a file name, not a home directory
		}
	}
	if r := sc.root; r != nil {
		t.foreign = true
		switch {
		case r.cert == evidence.Unresolved || r.kind != "path" || t.cert == evidence.Unresolved || strings.HasPrefix(t.raw, "~"):
			t.cert = evidence.Unresolved
			if strings.HasPrefix(t.raw, "/") {
				t.raw = strings.TrimSuffix(r.raw, "/") + t.raw
			}
		default:
			t.raw, t.cert = path.Join(r.raw, t.raw), evidence.Inferred
		}
	}
	if t.cert == evidence.Unresolved {
		t.value = clean(t.raw) // source text, not a path
	} else {
		v, _ := sanitize.Path(t.raw)
		t.value = sanitize.Clip(v, 4096)
	}
	return t
}

// homeJoin cleans a home-relative path. Paths that climb out of the home
// directory are returned unclean so that they never match by accident.
func homeJoin(rest string) string {
	p := path.Clean("./" + rest)
	if p == "." {
		return "~"
	}
	if strings.HasPrefix(p, "..") {
		return "~/" + p
	}
	return "~/" + p
}

func recursive(on bool) string {
	if on {
		return "true"
	}
	return ""
}

func (w *walker) onPath(category string, a word, sc scope, extra attrs) int {
	t := w.path(a, sc)
	if t.under {
		extra = maps.Clone(extra)
		extra["recursive"] = "true"
	}
	return w.emit(category, t.kind, t.value, t.cert, sc, extra)
}

func (w *walker) write(a word, sc scope, extra attrs) {
	t := w.path(a, sc)
	if t.resolvedIgnored() {
		w.known = true
		return
	}
	if t.under {
		extra = maps.Clone(extra)
		extra["recursive"] = "true"
	}
	if strings.HasPrefix(t.raw, "/dev/tcp/") || strings.HasPrefix(t.raw, "/dev/udp/") {
		w.emit("net.download", "url", t.value, t.cert, sc, attrs{"tool": "bash network redirection"})
		return
	}
	w.emit("file.write", t.kind, t.value, t.cert, sc, extra)
	if !t.foreign {
		w.implied(t, sc, extra)
	}
}

// startupDirs hold startup files directly, so a file copied there takes effect.
var startupDirs = set("~", "/root", "/etc/skel", "/etc", "/etc/zsh", "/etc/profile.d", "~/.config/fish/conf.d")

// systemParents contain directories whose files take effect by being there. A
// tree of unknown files copied into them can change nearly anything.
var systemParents = set("/", "/etc", "/etc/systemd", "/etc/ssh", "/etc/udev", "/etc/xdg", "/etc/skel", "/usr", "/usr/lib", "/usr/lib/systemd", "/usr/lib/udev",
	"/usr/share", "/lib", "/lib/systemd", "/lib/udev", "/var", "/var/spool", "/root", "~", "~/.config", "~/.config/systemd", "~/.config/fish", "~/.ssh", "/root/.ssh")

// copies lists tools that put a file into a directory if that is their target.
var copies = set("cp", "mv", "install", "ln", "scp", "rsync", "sftp")

// implied reports what writing t means besides the file itself. If t may be a
// directory that receives a file, the file in it is judged instead.
func (w *walker) implied(t target, sc scope, extra attrs) {
	raw := strings.Trim(t.raw, `"'`)
	list := pathinfo.Categories(raw)
	if len(list) == 0 && extra["child"] == "" && w.special(t, raw, sc, extra) {
		return
	}
	if len(list) == 0 && (extra["recursive"] == "true" || copies[extra["via"]] && extra["child"] == "") {
		d := raw
		if c := extra["child"]; c != "" { // a named directory is copied into it
			d = strings.TrimSuffix(raw, "/") + "/" + c
		}
		if systemParents[d] {
			t.value, _ = sanitize.Path(d)
			w.emit("file.write", t.kind, "(unknown files below "+t.value+")", evidence.Unresolved, sc, attrs{"effect": extra["effect"], "via": extra["via"]})
			return
		}
	}
	if name := extra["child"]; name != "" && len(list) == 0 && !strings.HasPrefix(raw, "/etc/init.d/") {
		joined := strings.TrimSuffix(raw, "/") + "/" + name
		if list = pathinfo.Categories(joined); len(list) > 0 || strings.HasPrefix(joined, "/etc/init.d/") {
			if slices.Contains(list, "shell.startup") && !startupDirs[raw] {
				return // a copy of a startup file somewhere else
			}
			raw = joined
			if t.kind == "path" && t.cert != evidence.Unresolved {
				v, _ := sanitize.Path(joined)
				t.value, t.cert = sanitize.Clip(v, 4096), evidence.Inferred
			}
			sc.lowConf = "The destination is taken to be an existing directory."
		}
	}
	effect := extra["effect"]
	for _, c := range list {
		if c != "service.register" && (c != "schedule.register" || pathinfo.UnitName(raw) == "") {
			w.emit(c, t.kind, t.value, t.cert, sc, attrs{"effect": effect})
		}
	}
	unit := pathinfo.UnitName(raw)
	if n, ok := strings.CutPrefix(raw, "/etc/init.d/"); ok && n != "" && !strings.Contains(n, "/") {
		unit = n + ".service"
	}
	if unit == "" {
		return
	}
	if e := pathinfo.UnitEffect(raw); e != "" && e != "create" {
		effect = e
	}
	at := attrs{"effect": effect, "action": "write unit file", "manager": pathinfo.UnitManager(raw)}
	w.emit("service.register", "unit", clean(unit), t.cert, sc, at)
	if strings.HasSuffix(unit, ".timer") {
		w.emit("schedule.register", "unit", clean(unit), t.cert, sc, attrs{"effect": effect, "manager": at["manager"]})
	}
}

// special handles a write into a directory whose files take effect by being
// there, when their names are not known.
func (w *walker) special(t target, dir string, sc scope, extra attrs) bool {
	found := false
	for _, c := range pathinfo.Categories(dir + "/x") {
		w.emit(c, t.kind, t.value, evidence.Unresolved, sc, attrs{"effect": extra["effect"]})
		found = true
	}
	if !found && (dir == "/etc/init.d" || pathinfo.UnitName(dir+"/x.service") != "") {
		w.emit("service.register", "unit", "(files in "+t.value+")", evidence.Unresolved, sc,
			attrs{"effect": extra["effect"], "action": "write unit file", "manager": pathinfo.UnitManager(dir + "/x.service")})
		found = true
	}
	return found
}

func (t target) resolvedIgnored() bool {
	switch t.raw {
	case "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/stdin", "/dev/zero":
		return true
	}
	return strings.HasPrefix(t.raw, "/dev/fd/")
}

func (w *walker) redirect(r *syntax.Redirect, sc scope) {
	if r.Word != nil {
		w.scan(r.Word, sc)
	}
	if r.Hdoc != nil {
		if r.Word.Lit() != "" { // with a quoted delimiter nothing is expanded
			w.scan(r.Hdoc, sc)
		}
		return
	}
	effect := "create"
	switch r.Op {
	case syntax.AppOut, syntax.AppAll, syntax.RdrInOut:
		effect = "modify"
	case syntax.RdrOut, syntax.RdrClob, syntax.RdrAll:
	case syntax.DplOut:
		if t := r.Word.Lit(); t == "-" || strings.Trim(t, "0123456789-") == "" {
			return
		}
	default:
		return
	}
	w.write(w.resolve(r.Word), sc, attrs{"effect": effect, "via": "redirection"})
}

var standardDirs = set("/bin", "/usr/bin", "/sbin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin")

// quiet lists builtins and utilities that do not change the system by
// themselves, whatever their arguments. Redirections on them are still
// reported. Tools that can write files or run commands do not belong here.
var quiet = set("echo", "printf", "test", "[", "true", "false", ":", "pwd", "exit", "return", "shift", "set", "shopt", "local", "declare",
	"typeset", "export", "readonly", "unset", "read", "getopts", "break", "continue", "wait", "jobs", "type", "which",
	"whereis", "umask", "ulimit", "grep", "egrep", "fgrep", "cut", "tr", "head", "tail", "cat", "tac", "ls",
	"wc", "seq", "basename", "dirname", "readlink", "realpath", "stat", "id", "whoami", "groups", "uname", "sleep", "expr",
	"tput", "clear", "column", "fold", "fmt", "nl", "paste", "join", "comm", "diff", "cmp", "md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum",
	"shasum", "b2sum", "cksum", "sum", "base64", "od", "hexdump", "jq", "less", "more", "man", "df", "du", "free", "ps", "pgrep", "lsb_release", "getent", "arch", "nproc", "locale",
	"let", "times", "logname", "tty", "yes", "getconf", "lscpu", "lsblk", "lsmod", "logger", "dpkg-query", "apt-cache", "apt-config", "printenv",
	"unalias", "disown", "fg", "bg", "help", "caller", "logout", "suspend", "sync", "rev", "who", "uptime", "zcat", "bzcat", "xzcat", "dirs")

// command classifies one simple command. from is the index of the first
// evidence item produced by its own arguments. Every command either is known
// to change nothing or leaves evidence.
func (w *walker) command(args []word, sc scope, from int) {
	if len(args) == 0 {
		w.known = true
		return
	}
	if w.stop() {
		return
	}
	if w.commands++; w.commands > w.opts.MaxCommands {
		w.limit(fmt.Sprintf("%d commands", w.opts.MaxCommands))
		return
	}
	name := args[0].text
	if !args[0].resolved() {
		i := w.dynamic(clean(name), sc, nil)
		w.linkDownloads(i, from, len(w.ev)-1)
		if args[0].node != nil {
			w.linkVariables(i, args[0].node)
		}
		if sc.in != nil && namesShell(name) && (len(args) == 1 || args[1].text == "-" || args[1].text == "-s") {
			w.linkInput(i, sc.in)
		}
		if lower := strings.ToLower(name); len(args) > 1 && (strings.Contains(lower, "sudo") || strings.Contains(lower, "root")) && sc.wrappers < maxWrapperDepth {
			sc.wrappers++
			sc.lowConf = "The command prefix is a variable that appears to hold a privilege wrapper."
			w.command(args[1:], sc, from)
		}
		return
	}
	if sc.wrappers > maxWrapperDepth {
		w.dynamic("deeply nested wrappers", sc, nil)
		return
	}
	w.known = false
	if fn := w.funcs[name]; fn != nil && !sc.noFuncs && (fn.passed || w.inFunc > 0) {
		if fn.cd {
			w.dir = cwd{}
		}
		if sc.in != nil && sc.in.fn == nil && len(w.calls) < 1000 {
			w.calls = append(w.calls, inputCall{fn, sc.in})
		}
		if tool(name) == "" && (fn.defined || w.inFunc > 0) && fn.applies(sc) {
			w.known = true
			return // the function body is analysed where it is defined
		}
		sc.lowConf = "The script defines a function with this name, which may be what runs."
	}
	if d := path.Dir(name); standardDirs[d] {
		name = path.Base(name)
	}
	w.noteLetters(name, args[1:])
	before := len(w.ev)
	if script, ok := strings.CutPrefix(name, "/etc/init.d/"); ok && len(args) > 1 {
		w.serviceAction(word{text: script, cert: args[0].cert}, args[1], sc)
	} else {
		w.run(name, args[1:], sc, from)
	}
	if len(w.ev) > before || w.known || w.truncated {
		return
	}
	if len(args) == 2 && (args[1].text == "--help" || args[1].text == "--version") {
		w.known = true
		return
	}
	w.emit("process.invoke", "command", clean(name), evidence.Explicit, sc, attrs{"unclassified": "true"})
}

// inShell lists wrappers that run their text in the current shell. All others
// start a program, so functions of the script do not apply.
var inShell = set("eval", "trap", "alias", ".", "source")

// applies reports whether a call certainly reaches the function.
func (f *function) applies(sc scope) bool {
	return f.certain && !f.removed && (f.owners[""] || slices.ContainsFunc(sc.tags, func(t string) bool { return f.owners[t] }))
}

func functionTag(name string) string {
	return "function:" + sanitize.Clip(sanitize.Terminal(name), 80)
}

// newShell runs f as another shell does, which knows no functions of this one.
func (w *walker) newShell(sc scope, f func(scope)) {
	funcs, inFunc := w.funcs, w.inFunc
	w.funcs, w.inFunc = map[string]*function{}, 0
	sc.noFuncs, sc.sameShell = false, false
	w.isolated(func() { f(sc) })
	w.funcs, w.inFunc = funcs, inFunc
}

// namesShell reports whether the variable in a command such as "$SHELL" is
// named like a shell.
func namesShell(s string) bool {
	s = strings.ToLower(strings.Trim(s, `"${}`))
	return strings.HasSuffix(s, "sh") || strings.HasSuffix(s, "shell")
}

// tool returns the name under which a command is classified, or "".
func tool(name string) string {
	if wrappers[name] != nil || handlers[name] != nil {
		return name
	}
	if base := strings.TrimRight(name, "0123456789."); base != name {
		if _, ok := interpreters[base]; ok {
			return base
		}
	}
	return ""
}

func (w *walker) run(name string, args []word, sc scope, from int) {
	switch t := tool(name); {
	case wrappers[t] != nil:
		sc.wrappers++
		sc.sameShell = inShell[t]
		sc.noFuncs = sc.noFuncs || !inShell[t]
		wrappers[t](w, name, args, sc, from)
	case handlers[t] != nil:
		handlers[t](w, name, args, sc)
	case quiet[name]:
		w.known = true
	default:
		w.invoke(name, args, sc)
	}
}

// handle runs the handler of another tool on behalf of the current command.
func (w *walker) handle(name string, args []word, sc scope) { handlers[name](w, name, args, sc) }

func (w *walker) invoke(name string, args []word, sc scope) {
	at := attrs{}
	for _, a := range args {
		if a.text == "-c" || a.text == "-e" {
			at["inline_code"] = "true"
		}
	}
	w.emit("process.invoke", "command", clean(name), evidence.Explicit, sc, at)
}

// runText analyses a command string given to eval or sh -c. Text that is not
// certain is reported as dynamic instead; the index of that evidence is
// returned, or -1.
func (w *walker) runText(label string, a word, sc scope, from int) int {
	if !a.resolved() || sc.strings >= maxStringDepth {
		i := w.dynamic(label, sc, nil)
		w.linkDownloads(i, from, len(w.ev)-1)
		if a.node != nil {
			w.linkVariables(i, a.node)
		}
		return i
	}
	line := w.line(w.cur)
	if a.node != nil {
		line = w.line(a.node)
	}
	w.runSource(label, a.text, line, sc, false)
	return -1
}

// runSource analyses shell source that is part of the script. frozen means
// that the variables in it were already expanded outside.
func (w *walker) runSource(label, src string, line int, sc scope, frozen bool) {
	u := &unit{src: []byte(src), variant: w.unit.variant, lineBase: line - 1, frozen: frozen,
		foreignHome: w.unit.foreignHome || sc.otherHome || w.unit.writes["HOME"] > 0}
	if sc.bash {
		u.variant = syntax.LangBash
	}
	if sc.sameShell {
		u.outer = w.unit
	}
	if err := u.parse(w.ctx, w.deadline); errors.Is(err, errBudget) {
		w.outOfTime()
	} else if err != nil {
		w.dynamic(label, sc, attrs{"reason": "the command text could not be parsed"})
	}
	sc.strings++
	w.runUnit(u, sc, w.dir)
	w.known = true
}

// Describe returns the standard explanation and relevance for a category.
func Describe(category string) (explanation, relevance string) {
	return about[category][0], about[category][1]
}
