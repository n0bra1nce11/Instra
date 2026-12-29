package analyzer

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

// word is a shell word after conservative resolution. Unresolved words keep
// their source text for display and must never be used for matching.
type word struct {
	text  string
	cert  evidence.Certainty
	node  *syntax.Word
	under bool // stands for anything beneath text (find ... {})
}

func (a word) resolved() bool { return a.cert != evidence.Unresolved }

type variable struct {
	value string
	from  uint // usable only after this offset
}

const noPoison = ^uint(0)

// poison marks a point after which any variable may have changed: from the
// start of the enclosing top-level statement onwards, and in every function
// body, because those can run later.
func (u *unit) poison(stack []syntax.Node) {
	u.poisonFrom = min(u.poisonFrom, stack[0].Pos().Offset())
}

// gather finds variables whose value is certain: exactly one write in the whole
// unit, at top level, unconditional, with a resolvable value.
func (u *unit) gather(w *walker) {
	u.writes, u.cdNodes, u.vars = map[string]int{}, map[syntax.Node]bool{}, map[string]variable{}
	u.firstWrite, u.poisonFrom = map[string]uint{}, noPoison
	var stack []syntax.Node
	for _, s := range u.stmts {
		if w.stop() {
			return
		}
		syntax.Walk(s, func(n syntax.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			u.note(n, stack)
			return true
		})
	}
	for _, s := range u.stmts {
		if s.Background || s.Negated {
			continue
		}
		var assigns []*syntax.Assign
		switch c := s.Cmd.(type) {
		case *syntax.CallExpr:
			if len(c.Args) == 0 {
				assigns = c.Assigns
			}
		case *syntax.DeclClause:
			if c.Variant.Value == "export" || c.Variant.Value == "readonly" {
				assigns = c.Args
			}
		}
		for _, a := range assigns {
			if a.Name == nil || a.Value == nil || a.Append || a.Naked || a.Index != nil || u.writes[a.Name.Value] != 1 {
				continue
			}
			w.unit = u
			if v := w.resolveQuoted(a.Value); v.resolved() && len(v.text) <= maxValue {
				u.vars[a.Name.Value] = variable{v.text, a.End().Offset()}
			}
		}
	}
	// Reads of variables this unit never writes come from the environment.
	for _, s := range u.stmts {
		if w.stop() {
			return
		}
		syntax.Walk(s, func(n syntax.Node) bool {
			if p, ok := n.(*syntax.ParamExp); ok && p.Param != nil && p.Dollar.IsValid() {
				name := p.Param.Value
				if name != "" && (name[0] == '_' || isLetter(name[0])) && (u.writes[name] == 0 || p.Pos().Offset() < u.firstWrite[name]) && !shellVariable[name] {
					if i, ok := w.env[name]; ok {
						w.envUses[i].uses++
					} else if len(w.envUses) < 1000 {
						w.env[name] = len(w.envUses)
						w.envUses = append(w.envUses, envUse{name, u.lineBase + int(p.Pos().Line()), 1})
					}
				}
			}
			return true
		})
	}
}

// shellVariable lists variables maintained by the shell itself.
var shellVariable = set("RANDOM", "SECONDS", "LINENO", "BASH_SOURCE", "BASH_VERSION", "BASH_VERSINFO", "FUNCNAME", "PPID", "UID", "EUID",
	"OPTARG", "OPTIND", "REPLY", "PIPESTATUS", "BASH_REMATCH", "PWD", "OLDPWD", "GROUPS", "HOSTTYPE", "OSTYPE", "MACHTYPE", "BASHPID", "SHLVL", "IFS")

func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

func (u *unit) write(name string) {
	u.writes[name]++
	if name == "IFS" {
		u.ifs = true
	}
}

func arithName(x syntax.ArithmExpr) string {
	switch n := x.(type) {
	case *syntax.Word:
		if l := n.Lit(); l != "" {
			return l
		}
		if len(n.Parts) == 1 {
			if p, ok := n.Parts[0].(*syntax.ParamExp); ok && p.Param != nil {
				return p.Param.Value
			}
		}
	}
	return ""
}

func (u *unit) note(n syntax.Node, stack []syntax.Node) {
	switch x := n.(type) {
	case *syntax.Assign:
		if x.Name != nil && !x.Naked {
			if _, ok := u.firstWrite[x.Name.Value]; !ok {
				u.firstWrite[x.Name.Value] = x.End().Offset()
			}
			u.write(x.Name.Value)
		}
	case *syntax.DeclClause:
		for _, a := range x.Args {
			switch {
			case a.Name == nil:
				if a.Value != nil && !strings.HasPrefix(a.Value.Lit(), "-") && !strings.HasPrefix(a.Value.Lit(), "+") {
					u.poison(stack) // the declared name is dynamic
				} else if a.Value != nil && strings.Contains(a.Value.Lit(), "n") {
					u.poison(stack) // name references alias other variables
				}
			case a.Naked && x.Variant.Value != "export" && x.Variant.Value != "readonly":
				u.write(a.Name.Value)
			}
		}
	case *syntax.WordIter:
		if x.Name != nil {
			u.writes[x.Name.Value] += 2 // a loop variable is never constant
		}
	case *syntax.CoprocClause:
		u.write("COPROC")
		if x.Name != nil {
			u.write(x.Name.Lit())
		}
	case *syntax.Redirect:
		if x.N != nil && strings.HasPrefix(x.N.Value, "{") {
			u.write(strings.Trim(x.N.Value, "{}"))
		}
	case *syntax.ParamExp:
		if x.Exp != nil && x.Param != nil && (x.Exp.Op == syntax.AssignUnset || x.Exp.Op == syntax.AssignUnsetOrNull) {
			u.writes[x.Param.Value] += 2
		}
	case *syntax.BinaryArithm:
		switch op := x.Op.String(); {
		case op == "==" || op == "!=" || op == "<=" || op == ">=":
		case strings.HasSuffix(op, "="):
			u.writes[arithName(x.X)] += 2
		}
	case *syntax.UnaryArithm:
		if x.Op == syntax.Inc || x.Op == syntax.Dec {
			u.writes[arithName(x.X)] += 2
		}
	case *syntax.CallExpr:
		u.noteCall(x, stack)
	}
}

func (u *unit) noteCall(c *syntax.CallExpr, stack []syntax.Node) {
	args := c.Args
	name := func() string {
		if len(args) == 0 {
			return ""
		}
		return strings.TrimPrefix(plain(args[0]), `\`)
	}
	for name() == "builtin" || name() == "command" {
		args = args[1:]
	}
	switch cmd := name(); cmd {
	case "cd", "pushd", "popd", "eval", "source", ".":
		for i := len(stack) - 1; i >= 0; i-- {
			switch stack[i].(type) {
			case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst:
				i = -1
				continue
			}
			if i < 0 || u.cdNodes[stack[i]] {
				break
			}
			u.cdNodes[stack[i]] = true
		}
		if cmd == "eval" || cmd == "source" || cmd == "." {
			u.poison(stack) // it can change any variable
		}
	case "read", "mapfile", "readarray", "getopts", "unset", "printf", "wait", "local", "declare", "typeset", "export", "readonly":
		for i, a := range args[1:] {
			l := plain(a)
			switch {
			case cmd == "printf":
				if i > 0 && plain(args[i]) == "-v" {
					u.writes[l] += 2
				}
			case l == "" && len(a.Parts) > 0:
				if cmd != "unset" || !quotedLiteral(a) {
					u.poison(stack)
				}
			default:
				n, _, _ := strings.Cut(l, "=")
				u.writes[n] += 2
			}
		}
	case "trap", "alias":
		for _, a := range args[1:] {
			if strings.Contains(u.text(a.Pos(), a.End()), "=") {
				u.poison(stack)
			}
		}
	}
}

func quotedLiteral(w *syntax.Word) bool { return plain(w) != "" }

// plain returns the text of a word made only of literals and simple quotes.
func plain(w *syntax.Word) string {
	var b strings.Builder
	for _, p := range w.Parts {
		switch p := p.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				l, ok := q.(*syntax.Lit)
				if !ok {
					return ""
				}
				b.WriteString(l.Value)
			}
		default:
			return ""
		}
	}
	return b.String()
}

type resolver struct {
	w        *walker
	b        strings.Builder
	cert     evidence.Certainty
	noSplit  bool // assignment values are not split or globbed
	resolved bool
}

func (w *walker) resolve(n *syntax.Word) word       { return w.resolveWord(n, false) }
func (w *walker) resolveQuoted(n *syntax.Word) word { return w.resolveWord(n, true) }

func (w *walker) resolveWord(n *syntax.Word, noSplit bool) word {
	r := resolver{w: w, cert: evidence.Explicit, noSplit: noSplit, resolved: true}
	for i, p := range n.Parts {
		r.part(p, i == 0, false)
		if r.b.Len() > maxValue {
			r.resolved = false
			break
		}
	}
	if !r.resolved {
		return word{text: sanitize.Clip(r.b.String(), maxValue), cert: evidence.Unresolved, node: n}
	}
	return word{text: r.b.String(), cert: r.cert, node: n}
}

func (r *resolver) fail(n syntax.Node) {
	r.resolved = false
	t := r.w.unit.text(n.Pos(), n.End())
	r.b.WriteString(sanitize.Clip(t, 512))
}

func (r *resolver) part(p syntax.WordPart, first, quoted bool) {
	switch p := p.(type) {
	case *syntax.Lit:
		if quoted {
			r.b.WriteString(unescape(p.Value, true))
			return
		}
		v := p.Value
		if first && strings.HasPrefix(v, "~") && v != "~" && !strings.HasPrefix(v, "~/") {
			r.resolved = false // another user's home
		}
		if !r.noSplit && globbed(v) {
			r.resolved = false
		}
		r.b.WriteString(unescape(v, false))
	case *syntax.SglQuoted:
		if p.Dollar && strings.Contains(p.Value, `\`) {
			r.fail(p)
			return
		}
		r.b.WriteString(p.Value)
	case *syntax.DblQuoted:
		for _, q := range p.Parts {
			r.part(q, false, true)
			if r.b.Len() > maxValue {
				return
			}
		}
	case *syntax.ParamExp:
		r.param(p, quoted)
	default:
		r.fail(p)
	}
}

func (r *resolver) param(p *syntax.ParamExp, quoted bool) {
	u := r.w.unit
	simple := p.Param != nil && !p.Excl && !p.Length && !p.Width && !p.IsSet && p.Index == nil && p.Slice == nil &&
		p.Repl == nil && p.Names == 0 && p.Exp == nil && p.Flags == nil && len(p.Modifiers) == 0
	if simple && p.Param.Value == "HOME" && u.writes["HOME"] == 0 && r.b.Len() == 0 {
		r.b.WriteString("~") // kept symbolic; never expanded
		if r.cert == evidence.Explicit {
			r.cert = evidence.Inferred
		}
		return
	}
	if !simple || p.Pos().Offset() >= u.poisonFrom || u.poisonFrom != noPoison && r.w.inFunc > 0 {
		r.fail(p)
		return
	}
	v, ok := u.vars[p.Param.Value]
	unsplit := quoted || r.noSplit || !u.ifs && !strings.ContainsAny(v.value, " \t\n*?[")
	if !ok || p.Pos().Offset() < v.from || !unsplit {
		r.fail(p)
		return
	}
	r.b.WriteString(v.value)
	if r.cert == evidence.Explicit {
		r.cert = evidence.Inferred
	}
}

// globbed reports unescaped glob or brace syntax in an unquoted literal.
func globbed(s string) bool {
	brace, closeBracket, closeBrace := false, strings.LastIndexByte(s, ']'), strings.LastIndexByte(s, '}')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '*', '?':
			return true
		case '[':
			if closeBracket > i+1 {
				return true
			}
		case '{':
			brace = true
		case ',', '.':
			if brace && closeBrace > i {
				return true
			}
		}
	}
	return false
}

func unescape(s string, quoted bool) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == '\n' {
				i++
				continue
			}
			if !quoted || strings.IndexByte("$`\"\\", s[i+1]) >= 0 {
				i++
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
