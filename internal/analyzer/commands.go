package analyzer

import (
	"maps"
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/n0bra1nce11/instra/internal/evidence"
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
	"account.change":    {"Could change user or group accounts.", "Accounts and group membership grant access."},
}

// emit records one predicted operation for the current command.
func (w *walker) emit(category, kind, value string, cert evidence.Certainty, sc scope, extra attrs) int {
	conf := map[evidence.Certainty]evidence.Confidence{
		evidence.Explicit: evidence.High, evidence.Inferred: evidence.Medium, evidence.Unresolved: evidence.Low}[cert]
	at := attrs{}
	maps.Copy(at, extra)
	for k, v := range at {
		if v == "" {
			delete(at, k)
		}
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
	if cert == evidence.Unresolved {
		limits = append(limits, "The target depends on run-time values and could not be determined.")
	}
	if cert == evidence.Inferred {
		limits = append(limits, "The target was derived from earlier literal values in the script, or from the home directory.")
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
	slash       bool
	under       bool
}

func (w *walker) path(a word) target {
	t := target{kind: "path", raw: a.text, cert: a.cert, under: a.under, slash: strings.HasSuffix(a.text, "/")}
	switch {
	case !a.resolved():
	case strings.HasPrefix(a.text, "/"):
		t.raw = path.Clean(a.text)
	case a.text == "~" || strings.HasPrefix(a.text, "~/"):
		t.raw = homeJoin(a.text[1:])
	case w.dir.known:
		t.cert = evidence.Inferred
		if strings.HasPrefix(w.dir.dir, "~") {
			t.raw = homeJoin(w.dir.dir[1:] + "/" + a.text)
		} else {
			t.raw = path.Join(w.dir.dir, a.text)
		}
	default:
		t.kind = "relative_path"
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

func (w *walker) onPath(category string, a word, sc scope, extra attrs) {
	t := w.path(a)
	if t.under {
		extra = maps.Clone(extra)
		extra["recursive"] = "true"
	}
	w.emit(category, t.kind, t.value, t.cert, sc, extra)
}

func (w *walker) write(a word, sc scope, extra attrs) {
	t := w.path(a)
	if t.resolvedIgnored() {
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
	raw, effect := t.raw, extra["effect"]
	if isStartupFile(raw) {
		w.emit("shell.startup", t.kind, t.value, t.cert, sc, attrs{"effect": effect})
	}
	if isRepoFile(raw) {
		w.emit("repo.change", t.kind, t.value, t.cert, sc, attrs{"effect": effect})
	}
	if strings.HasPrefix(raw, "/etc/cron") || strings.HasPrefix(raw, "/var/spool/cron") {
		w.emit("schedule.register", t.kind, t.value, t.cert, sc, attrs{"effect": effect})
	}
	if strings.Contains(raw, "/systemd/") || strings.HasPrefix(raw, "/etc/init.d/") {
		base := clean(path.Base(raw))
		if strings.HasPrefix(raw, "/etc/init.d/") {
			base += ".service"
		}
		if hasUnitSuffix(base) && t.cert != evidence.Unresolved {
			w.emit("service.register", "unit", base, t.cert, sc, attrs{"effect": effect, "action": "write unit file"})
			if strings.HasSuffix(base, ".timer") {
				w.emit("schedule.register", "unit", base, t.cert, sc, attrs{"effect": effect})
			}
		}
	}
}

func (t target) resolvedIgnored() bool {
	switch t.raw {
	case "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/stdin", "/dev/zero":
		return true
	}
	return strings.HasPrefix(t.raw, "/dev/fd/")
}

var startupNames = set(".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".kshrc", ".cshrc", ".xprofile", ".xsessionrc", "config.fish")

func isStartupFile(p string) bool {
	if startupNames[path.Base(strings.Trim(p, `"'`))] {
		return true
	}
	return p == "/etc/profile" || p == "/etc/bash.bashrc" || p == "/etc/environment" ||
		strings.HasPrefix(p, "/etc/profile.d/") || strings.HasPrefix(p, "/etc/zsh/") || strings.Contains(p, "/.config/fish/conf.d/")
}

func isRepoFile(p string) bool {
	return strings.HasPrefix(p, "/etc/apt/") || strings.HasPrefix(p, "/usr/share/keyrings/") || strings.HasPrefix(p, "/etc/yum.repos.d/")
}

func hasUnitSuffix(s string) bool {
	switch path.Ext(s) {
	case ".service", ".timer", ".socket", ".path", ".target", ".mount", ".slice":
		return true
	}
	return false
}

func (w *walker) redirect(r *syntax.Redirect, sc scope) {
	if r.Word != nil {
		w.scan(r.Word, sc)
	}
	if r.Hdoc != nil {
		w.scan(r.Hdoc, sc)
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
// themselves. Redirections on them are still reported.
var quiet = set("echo", "printf", "test", "[", "true", "false", ":", "pwd", "exit", "return", "shift", "set", "shopt", "local", "declare",
	"typeset", "export", "readonly", "unset", "read", "mapfile", "readarray", "getopts", "break", "continue", "wait", "jobs", "type", "hash", "which",
	"whereis", "umask", "ulimit", "grep", "egrep", "fgrep", "awk", "gawk", "mawk", "cut", "tr", "head", "tail", "cat", "tac", "ls", "sort", "uniq",
	"wc", "seq", "basename", "dirname", "readlink", "realpath", "stat", "file", "id", "whoami", "groups", "uname", "hostname", "date", "sleep", "expr",
	"tput", "clear", "column", "fold", "fmt", "nl", "paste", "join", "comm", "diff", "cmp", "md5sum", "sha1sum", "sha256sum", "sha512sum", "cksum",
	"base64", "xxd", "od", "hexdump", "jq", "less", "more", "man", "df", "du", "free", "ps", "pgrep", "lsb_release", "getent", "arch", "nproc", "locale",
	"let", "times", "logname", "tty", "yes", "getconf", "ldd", "lscpu", "lsblk", "lsmod", "logger", "dpkg-query", "apt-cache", "apt-config", "env", "printenv",
	"alias", "unalias", "history", "fc", "bind", "complete", "compgen", "disown", "fg", "bg", "help", "caller", "enable", "logout", "suspend", "sync")

// command classifies one simple command. from is the index of the first
// evidence item produced by its own arguments.
func (w *walker) command(args []word, sc scope, from int) {
	if len(args) == 0 || w.stop() {
		return
	}
	name := args[0].text
	if !args[0].resolved() {
		i := w.emit("dynamic.command", "command", clean(name), evidence.Unresolved, sc, nil)
		w.linkDownloads(i, from, len(w.ev)-1)
		if lower := strings.ToLower(name); len(args) > 1 && (strings.Contains(lower, "sudo") || strings.Contains(lower, "root")) && sc.wrappers < maxWrapperDepth {
			sc.wrappers++
			sc.lowConf = "The command prefix is a variable that appears to hold a privilege wrapper."
			w.command(args[1:], sc, from)
		}
		return
	}
	if sc.wrappers > maxWrapperDepth {
		w.emit("dynamic.command", "command", "deeply nested wrappers", evidence.Unresolved, sc, nil)
		return
	}
	if d := path.Dir(name); standardDirs[d] {
		name = path.Base(name)
	}
	if changesDir, defined := w.funcs[name]; defined {
		if changesDir {
			w.dir = cwd{}
		}
		if handlers[name] == nil && wrappers[name] == nil {
			return // the function body is analysed where it is defined
		}
		sc.lowConf = "The script defines a function with this name, which may be what runs."
	}
	if f := wrappers[name]; f != nil {
		sc.wrappers++
		f(w, name, args[1:], sc, from)
		return
	}
	if f := handlers[name]; f != nil {
		f(w, name, args[1:], sc)
		return
	}
	if quiet[name] {
		return
	}
	w.invoke(name, args[1:], sc)
}

func (w *walker) invoke(name string, args []word, sc scope) {
	at := attrs{}
	for _, a := range args {
		if a.text == "-c" || a.text == "-e" {
			at["inline_code"] = "true"
		}
	}
	w.emit("process.invoke", "command", clean(name), evidence.Explicit, sc, at)
}

func (w *walker) linkDownloads(i, from, to int) {
	for j := from; j < to && j < len(w.ev); j++ {
		if w.ev[j].Category == "net.download" {
			w.link(i, j)
		}
	}
}

// runText analyses a command string given to eval or sh -c. Text that is not
// certain is reported as dynamic instead.
func (w *walker) runText(label string, a word, sc scope, from int) {
	if !a.resolved() || sc.strings >= maxStringDepth {
		i := w.emit("dynamic.command", "command", label, evidence.Unresolved, sc, nil)
		w.linkDownloads(i, from, len(w.ev)-1)
		return
	}
	line := w.line(w.cur)
	if a.node != nil {
		line = w.line(a.node)
	}
	w.runSource(label, a.text, line, sc)
}

func (w *walker) runSource(label, src string, line int, sc scope) {
	u := &unit{src: []byte(src), variant: w.unit.variant, lineBase: line - 1}
	if err := u.parse(w.ctx); err != nil {
		w.emit("dynamic.command", "command", label, evidence.Unresolved, sc, attrs{"reason": "the command text could not be parsed"})
	}
	sc.strings++
	sc.piped, sc.hdoc = false, nil
	w.runUnit(u, sc, w.dir)
}

// PathCategories returns the categories, besides file.write, that writing to an
// absolute path implies. Package inspection and comparison share it so that the
// same path is always described the same way.
func PathCategories(p string) []string {
	var out []string
	if isStartupFile(p) {
		out = append(out, "shell.startup")
	}
	if isRepoFile(p) {
		out = append(out, "repo.change")
	}
	if strings.HasPrefix(p, "/etc/cron") || strings.HasPrefix(p, "/var/spool/cron") || strings.HasSuffix(p, ".timer") && strings.Contains(p, "/systemd/") {
		out = append(out, "schedule.register")
	}
	if UnitName(p) != "" {
		out = append(out, "service.register")
	}
	return out
}

// UnitName returns the systemd unit a path defines, or "".
func UnitName(p string) string {
	base := path.Base(p)
	dir := path.Base(path.Dir(p))
	if strings.Contains(p, "/systemd/") && (dir == "system" || dir == "user") && hasUnitSuffix(base) {
		return base
	}
	return ""
}

// Describe returns the standard explanation and relevance for a category.
func Describe(category string) (explanation, relevance string) {
	return about[category][0], about[category][1]
}
