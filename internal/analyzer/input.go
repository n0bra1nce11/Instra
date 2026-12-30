package analyzer

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/n0bra1nce11/instra/internal/evidence"
)

// input describes where a command reads its standard input from. A nil input
// means that nothing in the script determines it.
type input struct {
	kind     string // shown in evidence
	from, to int    // evidence produced by the source of the input
	node     syntax.Node
	file     *word            // input comes from this file
	hdoc     *syntax.Redirect // here-document or here-string
	unit     *unit            // unit that hdoc belongs to
	fn       *function        // input of the function that contains the command
	none     bool             // closed, or /dev/null
}

// function is what is known about a shell function.
type function struct {
	cd      bool // calling it may change the directory
	passed  bool // a definition has been passed
	defined bool // a definition that certainly applies has been passed
	certain bool // there is a definition that certainly applies
	removed bool // the script removes it somewhere
	// owners holds the tags of the functions that contain such a definition;
	// "" is the script itself.
	owners  map[string]bool
	readers []int
}

type inputCall struct {
	fn *function
	in *input
}

func isStdin(s string) bool {
	return s == "/dev/stdin" || s == "/dev/fd/0" || s == "/proc/self/fd/0"
}

// inputOf returns the standard input after the redirection r, whose own
// evidence starts at from.
func (w *walker) inputOf(r *syntax.Redirect, current *input, from int) *input {
	if r.N != nil && r.N.Value != "0" {
		return current
	}
	in := &input{from: from, to: len(w.ev), node: r.Word, unit: w.unit}
	switch r.Op {
	case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		in.kind, in.hdoc = "here-document", r
	case syntax.RdrIn, syntax.RdrInOut:
		a := w.resolve(r.Word)
		switch {
		case a.resolved() && isStdin(a.text):
			return current
		case a.resolved() && a.text == "/dev/null":
			in.none = true
		case hasSubstitution(a):
			in.kind = "process substitution"
		default:
			in.kind, in.file = "file", &a
		}
	case syntax.DplIn:
		if t := r.Word.Lit(); t == "0" {
			return current
		} else if t == "-" {
			in.none = true
		}
		in.kind = "another file descriptor"
	default:
		return current
	}
	return in
}

// linkInput connects evidence i to the downloads that feed the input.
func (w *walker) linkInput(i int, in *input) {
	if i < 0 || in == nil {
		return
	}
	w.linkDownloads(i, in.from, in.to)
	w.linkVariables(i, in.node)
	if in.fn != nil && len(in.fn.readers) < 64 {
		in.fn.readers = append(in.fn.readers, i)
	}
}

func (w *walker) linkDownloads(i, from, to int) {
	for j := from; i >= 0 && j < to && j < len(w.ev) && !w.stop(); j++ {
		if w.ev[j].Category == "net.download" {
			w.link(i, j)
			w.ev[i].Attributes["input_source"] = "download"
		}
	}
}

// linkVariables connects evidence i to downloads whose output is held in a
// variable that node uses.
func (w *walker) linkVariables(i int, node syntax.Node) {
	if i < 0 || node == nil || len(w.downloaded) == 0 {
		return
	}
	syntax.Walk(node, func(n syntax.Node) bool {
		if p, ok := n.(*syntax.ParamExp); ok && p.Param != nil {
			for _, j := range w.downloaded[p.Param.Value] {
				w.link(i, j)
				w.ev[i].Attributes["input_source"] = "download"
			}
		}
		return !w.stop()
	})
}

// assign scans an assignment and remembers downloads that it stores.
func (w *walker) assign(a *syntax.Assign, sc scope) {
	from := len(w.ev)
	w.scan(a, sc)
	if a.Name == nil {
		return
	}
	for j := from; j < len(w.ev) && len(w.downloaded[a.Name.Value]) < 16; j++ {
		if w.ev[j].Category == "net.download" {
			w.downloaded[a.Name.Value] = append(w.downloaded[a.Name.Value], j)
		}
	}
}

// dynamic records a command that is only known at run time.
func (w *walker) dynamic(label string, sc scope, extra attrs) int {
	return w.emit("dynamic.command", "command", label, evidence.Unresolved, sc, extra)
}

// shellInput handles a shell that reads its commands from standard input.
func (w *walker) shellInput(name string, sc scope) {
	in := sc.in
	switch {
	case in == nil:
		w.invoke(name, nil, sc)
	case in.none:
		w.known = true
	case in.file != nil:
		w.onPath("script.source", *in.file, sc, attrs{"interpreter": name, "input": in.kind})
	case in.hdoc != nil && sc.strings < maxStringDepth:
		sc.in = nil // commands inside do not read the same text again
		w.inUnit(in.unit, func() {
			if in.hdoc.Op == syntax.WordHdoc {
				w.linkInput(w.runText(name, w.resolveQuoted(in.hdoc.Word), sc, in.from), in)
				return
			}
			if in.hdoc.Hdoc == nil {
				w.known = true // empty
				return
			}
			src, literal := w.heredoc(in.hdoc)
			w.runSource(name, src, w.line(in.hdoc.Hdoc), sc, !literal)
		})
	default:
		w.linkInput(w.dynamic(name, sc, attrs{"input": in.kind}), in)
	}
}

// inUnit runs f with positions and variables of another unit.
func (w *walker) inUnit(u *unit, f func()) {
	prev := w.unit
	w.unit = u
	f()
	w.unit = prev
}

// heredoc returns the text a here-document passes on. literal is false if the
// outer shell expands it first. Values it cannot know stay as written.
func (w *walker) heredoc(r *syntax.Redirect) (text string, literal bool) {
	literal = r.Word.Lit() == "" || strings.Contains(r.Word.Lit(), `\`)
	var b strings.Builder
	for _, p := range r.Hdoc.Parts {
		if l, ok := p.(*syntax.Lit); ok {
			if literal {
				b.WriteString(l.Value)
			} else {
				b.WriteString(unescapeHeredoc(l.Value))
			}
			continue
		}
		res := resolver{w: w, cert: evidence.Explicit, noSplit: true, resolved: true, keepHome: true}
		res.part(p, false, true)
		b.WriteString(res.b.String())
		if w.spend(res.b.Len()) {
			break
		}
	}
	return b.String(), literal
}

func unescapeHeredoc(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("$`\\", s[i+1]) >= 0 {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// interpreter describes how a program that is not a shell receives its code.
type interpreter struct {
	code     string // letters whose value is code
	codeLong string
	short    string // other letters that take a value
	attached string
	long     string
	module   bool // -m runs a module
}

var (
	nodeLike     = interpreter{code: "ep", codeLong: "eval print", short: "rC", long: "require import loader experimental-loader conditions env-file input-type title"}
	interpreters = map[string]interpreter{
		"python": {code: "c", short: "WX", long: "check-hash-based-pycs", module: true},
		"perl":   {code: "eE", attached: "iMmIxFCDdV"},
		"ruby":   {code: "e", short: "rIEC", attached: "iKFTxW0", long: "encoding external-encoding internal-encoding"},
		"node":   nodeLike, "nodejs": nodeLike,
		"php":  {code: "rBRE", short: "cdztS", long: "php-ini define docroot"},
		"lua":  {code: "e", short: "l"},
		"fish": {code: "cC", long: "command init-command"},
		"pwsh": {}, "Rscript": {code: "e"}, "bun": nodeLike, "deno": nodeLike, "tclsh": {},
	}
)

// interpret handles programs that run code in other languages. The code is not
// analysed; what matters is whether the script itself determines it.
func interpret(w *walker, name string, args []word, sc scope, from int) {
	base := strings.TrimRight(name, "0123456789.")
	if base == "bun" && len(args) > 0 && set("add", "install", "i", "remove", "rm", "update")[args[0].text] {
		npm(w, name, args, sc)
		return
	}
	it := interpreters[base]
	var codes, rest []word
	inPlace, stdin, info := false, false, false
	var script *word
	next := func(i *int, attached string, a word) (word, bool) {
		if attached != "" {
			return word{text: attached, cert: a.cert, node: a.node}, true
		}
		if *i+1 < len(args) {
			*i++
			return args[*i], true
		}
		return word{}, false
	}
scan:
	for i := 0; i < len(args); i++ {
		a := args[i]
		t := a.text
		switch {
		case t == "-" || isStdin(t):
			stdin, rest = true, args[i+1:]
			break scan
		case t == "--":
			rest = args[i+1:]
			if base != "php" && base != "node" && base != "nodejs" && len(codes) == 0 && len(rest) > 0 {
				script, rest = &rest[0], rest[1:]
			}
			break scan
		case strings.HasPrefix(t, "--"):
			opt, val, ok := strings.Cut(t[2:], "=")
			switch {
			case fieldSet(it.codeLong)[opt]:
				if v, found := next(&i, val, a); found {
					codes = append(codes, v)
				}
			case !ok && fieldSet(it.long)[opt]:
				i++
			case opt == "version" || opt == "help":
				info = true
			}
		case len(t) > 1 && t[0] == '-':
			for j := 1; j < len(t); j++ {
				l := t[j : j+1]
				switch {
				case strings.Contains(it.code, l):
					if v, found := next(&i, t[j+1:], a); found {
						codes = append(codes, v)
					}
				case it.module && l == "m":
					if m, found := next(&i, t[j+1:], a); found {
						w.module(name, m, args[i+1:], sc)
						return
					}
				case base == "php" && l == "f":
					if v, found := next(&i, t[j+1:], a); found {
						script = &v
					}
				case strings.Contains(it.attached, l):
					inPlace = inPlace || l == "i"
				case strings.Contains(it.short, l):
					next(&i, t[j+1:], a)
				default:
					info = info || strings.Contains("vVh", l) && len(t) == 2
					continue
				}
				break
			}
		default:
			if rest = args[i:]; len(codes) == 0 && script == nil {
				script, rest = &args[i], args[i+1:]
			}
			break scan
		}
	}
	if inPlace {
		for _, a := range rest {
			w.write(a, sc, attrs{"effect": "modify", "via": base})
		}
	}
	switch {
	case len(codes) > 0:
		w.code(name, codes, sc, from)
	case script != nil && hasSubstitution(*script):
		i := w.dynamic(clean(name), sc, attrs{"input": "process substitution"})
		w.linkDownloads(i, from, len(w.ev)-1)
	case script != nil && !stdin:
		w.emit("process.invoke", "command", clean(name), evidence.Explicit, sc, attrs{"script": clean(script.text)})
	case info:
		w.known = true
	default:
		w.interpreterInput(name, sc)
	}
}

func (w *walker) code(name string, codes []word, sc scope, from int) {
	for _, c := range codes {
		if !c.resolved() {
			i := w.dynamic(clean(name), sc, attrs{"input": "argument"})
			w.linkDownloads(i, from, len(w.ev)-1)
			w.linkVariables(i, c.node)
			return
		}
	}
	w.emit("process.invoke", "command", clean(name), evidence.Explicit, sc, attrs{"inline_code": "true"})
}

func (w *walker) module(name string, m word, args []word, sc scope) {
	if m.text == "pip" || m.text == "pipx" {
		w.handle(m.text, args, sc)
		return
	}
	w.emit("process.invoke", "command", clean(name), evidence.Explicit, sc, attrs{"module": clean(m.text)})
}

func (w *walker) interpreterInput(name string, sc scope) {
	name = clean(name)
	in := sc.in
	switch {
	case in == nil:
		w.emit("process.invoke", "command", name, evidence.Explicit, sc, nil)
	case in.none:
		w.known = true
	case in.file != nil:
		w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"script": clean(in.file.text)})
	case in.hdoc != nil:
		cat, cert, at := "process.invoke", evidence.Explicit, attrs{"inline_code": "true"}
		for j := in.from; j < in.to && j < len(w.ev); j++ {
			if w.ev[j].Category == "net.download" {
				cat, cert, at = "dynamic.command", evidence.Unresolved, attrs{"input": in.kind}
			}
		}
		if i := w.emit(cat, "command", name, cert, sc, at); cat == "dynamic.command" {
			w.linkInput(i, in)
		}
	default:
		w.linkInput(w.dynamic(name, sc, attrs{"input": in.kind}), in)
	}
}
