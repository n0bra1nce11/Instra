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
	text    string
	cert    evidence.Certainty
	node    *syntax.Word
	under   bool // stands for anything beneath text (find ... {})
	tilde   bool // text starts with a symbolic home directory
	multi   bool // may expand to several words, or to none
	glob    bool // may expand to several file names
	clipped bool // only the start of a longer text is kept
	unsure  bool // follows an option that is not known, so it may be its value
}

func (a word) resolved() bool { return a.cert != evidence.Unresolved }

type variable struct {
	value string
	from  uint // usable only after this offset
	tilde bool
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
	u.firstWrite, u.poisonFrom, u.unset = map[string]uint{}, noPoison, map[string]bool{}
	u.certain, u.tainted = map[*syntax.FuncDecl]bool{}, map[string]bool{}
	var stack []syntax.Node
	for _, s := range u.stmts {
		syntax.Walk(s, func(n syntax.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if w.stop() {
				return false
			}
			stack = append(stack, n)
			u.note(n, stack)
			return true
		})
	}
	u.followSecrets()
	for _, v := range u.secrets {
		w.secret(v)
	}
	u.followCalls(w)
	if w.stop() {
		return // facts about variables would be incomplete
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
			if a.Name == nil || a.Value == nil && a.Array != nil || a.Append || a.Naked || a.Index != nil || u.writes[a.Name.Value] != 1 {
				continue
			}
			w.unit = u
			v := word{cert: evidence.Explicit} // "NAME=" is empty
			if a.Value != nil {
				v = w.resolveQuoted(a.Value)
			}
			if v.resolved() && len(v.text) <= maxValue {
				if sensitiveName(a.Name.Value) && !locates(a.Name.Value, v.text) {
					w.secret(v.text) // it may come from another variable
					continue         // show the name of the variable, never its value
				}
				u.vars[a.Name.Value] = variable{v.text, a.End().Offset(), v.tilde}
			}
		}
	}
	// Reads of variables this unit never writes come from the environment.
	for _, s := range u.stmts {
		syntax.Walk(s, func(n syntax.Node) bool {
			if w.stop() {
				return false
			}
			if p, ok := n.(*syntax.ParamExp); ok && p.Param != nil && p.Dollar.IsValid() {
				name := p.Param.Value
				if name != "" && (name[0] == '_' || isLetter(name[0])) && (u.writes[name] == 0 || p.Pos().Offset() < u.firstWrite[name]) && !shellVariable[name] && !u.outerSets(name) {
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

// outerSets reports whether the shell that runs this text sets a variable
// outside of it.
func (u *unit) outerSets(name string) bool {
	for o := u.outer; o != nil; o = o.outer {
		if o.writes[name] > 0 {
			return true
		}
	}
	return false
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
	case *syntax.FuncDecl:
		if x.Name != nil {
			u.decls = append(u.decls, declOf(x, stack))
		}
	case *syntax.Assign:
		u.noteAssignment(x)
		u.assigns = append(u.assigns, x)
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
	case *syntax.IfClause:
		if _, inner := stack[max(0, len(stack)-2)].(*syntax.IfClause); !inner {
			u.noteBranches(x, stack)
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

// noteBranches finds functions that every branch of an if statement defines.
func (u *unit) noteBranches(c *syntax.IfClause, stack []syntax.Node) {
	if !certainAt(stack) {
		return
	}
	var all map[string][]*syntax.FuncDecl
	complete := false
	for n := c; n != nil; n = n.Else {
		here := map[string][]*syntax.FuncDecl{}
		complete = n != c && len(n.Cond) == 0
		for _, s := range n.Then {
			if f, ok := s.Cmd.(*syntax.FuncDecl); ok && f.Name != nil && !s.Background {
				if before := all[f.Name.Value]; n == c || before != nil { // so far in every branch
					here[f.Name.Value] = append(before, f)
				}
			}
		}
		all = here
	}
	if complete {
		for _, l := range all {
			for _, f := range l {
				u.certain[f] = true
			}
		}
	}
}

// certainAt reports whether the last node of stack always runs, in this shell,
// when the function around it does.
func certainAt(stack []syntax.Node) bool {
	for _, n := range stack[:len(stack)-1] {
		switch n := n.(type) {
		case *syntax.Stmt:
			if n.Background || n.Negated {
				return false
			}
		case *syntax.Block, *syntax.FuncDecl:
		default:
			return false
		}
	}
	return true
}

// decl is one definition of a function.
type decl struct {
	name, owner string
	node        *syntax.FuncDecl
	certain     bool
}

func declOf(x *syntax.FuncDecl, stack []syntax.Node) decl {
	d := decl{name: x.Name.Value, node: x, certain: certainAt(stack)}
	for _, n := range stack[:len(stack)-1] {
		if n, ok := n.(*syntax.FuncDecl); ok && n.Name != nil {
			d.owner = functionTag(n.Name.Value)
		}
	}
	return d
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
	if name() == "unset" {
		for _, a := range args[1:] {
			if n := plain(a); n != "" {
				u.unset[n] = true
			} else {
				u.unset["*"] = true
			}
		}
	}
	switch cmd := name(); cmd {
	case "cd", "pushd", "popd", "eval", "source", ".":
		u.markCD(stack)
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

// markCD notes that the nodes enclosing a command may change the directory.
func (u *unit) markCD(stack []syntax.Node) (changed bool) {
	for i := len(stack) - 1; i >= 0; i-- {
		switch stack[i].(type) {
		case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst:
			return changed
		}
		if u.cdNodes[stack[i]] {
			return changed
		}
		u.cdNodes[stack[i]] = true
		changed = true
	}
	return changed
}

// followCalls extends cdNodes to calls of functions that change the directory,
// wherever those are defined, and makes all functions known in advance.
func (u *unit) followCalls(w *walker) {
	for pass := 0; ; pass++ {
		changes := false
		for _, d := range u.decls {
			fn := w.funcs[d.name]
			if fn == nil {
				fn = &function{owners: map[string]bool{}}
				w.funcs[d.name] = fn
			}
			if pass == 0 {
				fn.removed = fn.removed || u.unset[d.name] || u.unset["*"]
				if d.certain || u.certain[d.node] {
					u.certain[d.node], fn.certain, fn.owners[d.owner] = true, true, true
				}
			}
			if u.cdNodes[d.node] || pass > 16 {
				fn.cd = true
			}
			changes = changes || fn.cd
		}
		if !changes || pass > 17 {
			return
		}
		again := false
		var stack []syntax.Node
		for _, s := range u.stmts {
			syntax.Walk(s, func(n syntax.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				if w.stop() {
					return false
				}
				stack = append(stack, n)
				if c, ok := n.(*syntax.CallExpr); ok && len(c.Args) > 0 {
					if fn := w.funcs[plain(c.Args[0])]; fn != nil && fn.cd && u.markCD(stack) {
						again = true
					}
				}
				return true
			})
		}
		if !again {
			return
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
	keepHome bool // leave $HOME as written
	resolved bool
	tilde    bool
	multi    bool
	glob     bool
}

func (w *walker) resolve(n *syntax.Word) word       { return w.resolveWord(n, false) }
func (w *walker) resolveQuoted(n *syntax.Word) word { return w.resolveWord(n, true) }

func (w *walker) resolveWord(n *syntax.Word, noSplit bool) word {
	r := resolver{w: w, cert: evidence.Explicit, noSplit: noSplit, resolved: true}
	for i, p := range n.Parts {
		r.part(p, i == 0, false)
		if l, ok := p.(*syntax.Lit); ok && i == 0 && l.Value == "~" && len(n.Parts) > 1 {
			if next, ok := n.Parts[1].(*syntax.Lit); !ok || !strings.HasPrefix(next.Value, "/") {
				r.resolved = false // ~$user and ~"name" are not the own home
			}
		}
		if r.b.Len() > maxValue {
			r.resolved = false
			break
		}
	}
	out := word{text: r.b.String(), cert: r.cert, node: n, tilde: r.tilde, multi: r.multi && !noSplit, glob: r.glob}
	if !r.resolved {
		out.clipped = len(out.text) > maxValue
		out.text, out.cert = sanitize.Clip(out.text, maxValue), evidence.Unresolved
	}
	w.spend(len(out.text))
	return out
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
		if first && strings.HasPrefix(v, "~") {
			if v != "~" && !strings.HasPrefix(v, "~/") {
				r.resolved = false // another user's home
			} else {
				r.home(p, false)
				v = v[1:]
			}
		}
		if !r.noSplit && globbed(v) {
			r.resolved, r.glob = false, true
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
	case *syntax.CmdSubst:
		r.multi = r.multi || !quoted
		r.fail(p)
	default:
		r.fail(p)
	}
}

func (r *resolver) param(p *syntax.ParamExp, quoted bool) {
	u := r.w.unit
	simple := p.Param != nil && !p.Excl && !p.Length && !p.Width && !p.IsSet && p.Index == nil && p.Slice == nil &&
		p.Repl == nil && p.Names == 0 && p.Exp == nil && p.Flags == nil && len(p.Modifiers) == 0
	if simple && p.Param.Value == "HOME" && !r.keepHome && r.b.Len() == 0 && r.home(p, true) {
		return
	}
	name := ""
	if p.Param != nil {
		name = p.Param.Value
	}
	all := name == "@" || p.Index != nil && strings.Contains(u.text(p.Pos(), p.End()), "[@]")
	if !quoted || all {
		r.multi = true
	}
	v, ok := variable{}, false
	if simple {
		v, ok = r.w.lookup(name, p.Pos().Offset())
	}
	unsplit := quoted || r.noSplit || !u.ifs && !strings.ContainsAny(v.value, " \t\n*?[")
	if !ok || !unsplit || v.tilde && r.b.Len() > 0 {
		r.fail(p)
		return
	}
	r.multi = r.multi && v.value == ""
	r.tilde = r.tilde || v.tilde
	r.b.WriteString(v.value)
	r.cert = weaker(r.cert, evidence.Inferred)
}

// lookup returns a variable whose value is certain at an offset.
func (w *walker) lookup(name string, at uint) (variable, bool) {
	u := w.unit
	if u.frozen || at >= u.poisonFrom || u.poisonFrom != noPoison && w.inFunc > 0 {
		return variable{}, false
	}
	v, ok := u.vars[name]
	return v, ok && at >= v.from
}

// home writes the home directory: symbolic and never expanded, unless the
// script sets HOME. It reports whether anything was written.
func (r *resolver) home(n syntax.Node, viaVariable bool) bool {
	u := r.w.unit
	if u.writes["HOME"] == 0 && !u.foreignHome {
		r.tilde = true
		r.b.WriteString("~")
		if viaVariable {
			r.cert = weaker(r.cert, evidence.Inferred)
		}
		return true
	}
	if v, ok := r.w.lookup("HOME", n.Pos().Offset()); ok && !u.foreignHome {
		r.tilde = v.tilde
		r.b.WriteString(v.value)
		r.cert = weaker(r.cert, evidence.Inferred)
		return true
	}
	if !viaVariable {
		r.resolved = false
		r.b.WriteString("~")
		return true
	}
	return false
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
