// Package analyzer derives predicted behaviour from shell source text.
//
// It parses and walks the syntax tree. It never runs, sources or fetches
// anything, and never evaluates shell expressions.
package analyzer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

// Default processing limits.
const (
	DefaultMaxBytes    = 1 << 20
	DefaultMaxEvidence = 20_000
	maxStringDepth     = 3  // nested sh -c / eval strings
	maxWrapperDepth    = 32 // sudo env nice ...
	maxValue           = 4096
	maxExcerpt         = 512
)

// Errors returned for input that is not analysable shell text.
var (
	ErrTooLarge = errors.New("script exceeds the size limit")
	ErrNotText  = errors.New("not a text script")
)

// SyntaxStatus says how much of the script was understood.
type SyntaxStatus string

// Syntax outcomes.
const (
	SyntaxOK          SyntaxStatus = "ok"
	SyntaxPartial     SyntaxStatus = "partial"
	SyntaxUnsupported SyntaxStatus = "unsupported"
)

// Options bounds the work done for one script. Zero values mean defaults.
type Options struct {
	MaxBytes    int
	MaxEvidence int
	Artifact    string // recorded as the evidence source, e.g. a package name
}

// Result is everything learned from one script.
type Result struct {
	Dialect     string              `json:"dialect"`
	Interpreter string              `json:"interpreter,omitempty"`
	Syntax      SyntaxStatus        `json:"syntax"`
	SyntaxError string              `json:"syntax_error,omitempty"`
	ErrorLine   int                 `json:"error_line,omitempty"`
	Lines       int                 `json:"lines"`
	Statements  int                 `json:"statements"`
	Truncated   bool                `json:"truncated"`
	Limitations []string            `json:"limitations"`
	Evidence    []evidence.Evidence `json:"evidence,omitempty"`
}

// Analyze inspects one script. Errors mean the input could not be analysed at
// all; syntax problems are reported in the result instead.
func Analyze(ctx context.Context, name string, src []byte, o Options) (Result, error) {
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	if o.MaxEvidence <= 0 {
		o.MaxEvidence = DefaultMaxEvidence
	}
	if len(src) > o.MaxBytes {
		return Result{}, fmt.Errorf("%w: %d bytes, limit %d", ErrTooLarge, len(src), o.MaxBytes)
	}
	if bytes.IndexByte(src[:min(len(src), 8192)], 0) >= 0 {
		return Result{}, ErrNotText
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	w := &walker{
		ctx: ctx, file: sanitize.Clip(sanitize.Redact(sanitize.EncodePath([]byte(name))), maxValue), opts: o,
		funcs: map[string]bool{}, env: map[string]int{},
	}
	r := Result{Lines: bytes.Count(src, []byte("\n")) + 1, Limitations: []string{
		"Static analysis predicts possible behaviour. It does not show what ran, and scripts can hide behaviour from it.",
		"Read-only text utilities and shell builtins are not reported individually.",
	}}
	if len(src) > 0 && src[len(src)-1] == '\n' {
		r.Lines--
	}
	var variant syntax.LangVariant
	r.Dialect, r.Interpreter, variant = dialect(src)
	if r.Interpreter == "" {
		r.Limitations = append(r.Limitations, "The script has no interpreter line; it was analysed as Bash.")
	}
	if r.Dialect == "" {
		r.Dialect, r.Syntax = "unsupported", SyntaxUnsupported
		w.add(evidence.Evidence{Class: evidence.Unknown, Category: "analysis.unsupported", Source: evidence.Source{Line: 1},
			Subject: evidence.Subject{Kind: "interpreter", Value: r.Interpreter}, Certainty: evidence.Unresolved, Confidence: evidence.High,
			Availability: evidence.Unsupported, Explanation: "Only POSIX shell and Bash scripts can be analysed. The behaviour of this script is unknown."})
		r.Evidence = w.finish()
		return r, nil
	}

	r.Syntax = SyntaxOK
	u := &unit{src: src, variant: variant}
	perr := u.parse(ctx)
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if perr != nil {
		r.Syntax = SyntaxPartial
		r.ErrorLine, r.SyntaxError = describe(perr)
		w.add(evidence.Evidence{Class: evidence.Unknown, Category: "analysis.syntax", Source: evidence.Source{Line: r.ErrorLine},
			Subject: evidence.Subject{Kind: "source", Value: fmt.Sprintf("line %d onwards", r.ErrorLine)}, Certainty: evidence.Unresolved,
			Confidence: evidence.High, Availability: evidence.Partial,
			Explanation: "The script could not be parsed from here (" + r.SyntaxError + "). Later behaviour is unknown."})
	}
	r.Statements = len(u.stmts)
	w.runUnit(u, scope{}, cwd{})
	if w.err != nil {
		return Result{}, w.err
	}
	w.reportEnv()
	r.Truncated = w.truncated
	r.Evidence = w.finish()
	return r, nil
}

func describe(err error) (int, string) {
	var pe syntax.ParseError
	if errors.As(err, &pe) {
		return max(1, int(pe.Pos.Line())), sanitize.Terminal(sanitize.Clip(pe.Text, 200))
	}
	var le syntax.LangError
	if errors.As(err, &le) {
		return max(1, int(le.Pos.Line())), sanitize.Terminal(sanitize.Clip(le.Feature, 160)) + " is not supported by this shell"
	}
	return 1, sanitize.Terminal(sanitize.Clip(err.Error(), 200))
}

func dialect(src []byte) (name, interpreter string, v syntax.LangVariant) {
	line, _, _ := bytes.Cut(src[:min(len(src), 512)], []byte("\n"))
	rest, ok := strings.CutPrefix(string(line), "#!")
	if !ok {
		return "bash", "", syntax.LangBash
	}
	f := strings.Fields(rest)
	if len(f) == 0 {
		return "bash", "", syntax.LangBash
	}
	interp := path.Base(f[0])
	if interp == "env" {
		i := 1
		for i < len(f) && (strings.HasPrefix(f[i], "-") || strings.Contains(f[i], "=")) {
			i++
		}
		if i < len(f) {
			interp = path.Base(f[i])
		}
	}
	interp = sanitize.Terminal(sanitize.Clip(interp, 64))
	switch interp {
	case "sh", "dash":
		return "posix", interp, syntax.LangPOSIX
	case "bash":
		return "bash", interp, syntax.LangBash
	}
	return "", interp, 0
}

// ctxReader lets a deadline interrupt the parser between its small reads.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// unit is one separately parsed piece of source: the file itself, or the
// literal string given to sh -c or eval.
type unit struct {
	src        []byte
	variant    syntax.LangVariant
	lineBase   int
	stmts      []*syntax.Stmt
	vars       map[string]variable
	cdNodes    map[syntax.Node]bool
	poisonFrom uint // offset from which no variable is certain
	firstWrite map[string]uint
	ifs        bool
	writes     map[string]int
}

func (u *unit) parse(ctx context.Context) error {
	p := syntax.NewParser(syntax.Variant(u.variant))
	for s, err := range p.StmtsSeq(ctxReader{ctx, bytes.NewReader(u.src)}) {
		if err != nil {
			return err
		}
		u.stmts = append(u.stmts, s)
	}
	return nil
}

func (u *unit) text(from, to syntax.Pos) string {
	a, b := int(from.Offset()), int(to.Offset())
	if a < 0 || b > len(u.src) || a >= b {
		return ""
	}
	return string(u.src[a:min(b, a+maxValue)])
}

// scope describes the circumstances under which a command would run.
type scope struct {
	tags       []string
	privileged bool
	background bool
	piped      bool // standard input comes from another command
	from, to   int  // evidence produced by that command
	hdoc       *syntax.Redirect
	strings    int // depth of nested command strings
	wrappers   int
	lowConf    string
}

func (s scope) tag(t string) scope {
	if len(s.tags) == 0 || s.tags[len(s.tags)-1] != t {
		s.tags = append(slices.Clip(s.tags), t)
	}
	return s
}

// cwd is the working directory, when it is certain.
type cwd struct {
	dir   string
	known bool
}

type walker struct {
	ctx       context.Context
	opts      Options
	file      string
	unit      *unit
	cur       syntax.Node
	excerpt   string
	endLine   int
	excerptOf syntax.Node // node that excerpt and endLine describe
	dir       cwd
	funcs     map[string]bool // value: the body may change directory
	env       map[string]int  // index into envUses
	envUses   []envUse
	ev        []evidence.Evidence
	links     [][2]int
	inFunc    int
	truncated bool
	steps     int
	err       error
}

type envUse struct {
	name string
	line int
	uses int
}

func (w *walker) stop() bool {
	if w.err == nil {
		if w.steps++; w.steps%64 == 0 {
			w.err = w.ctx.Err()
		}
	}
	return w.err != nil || w.truncated
}

// runUnit analyses a parsed unit and restores the walker's position after it.
func (w *walker) runUnit(u *unit, sc scope, dir cwd) {
	prevUnit, prevDir, prevCur := w.unit, w.dir, w.cur
	w.unit, w.dir = u, dir
	u.gather(w)
	if w.err == nil {
		w.stmts(u.stmts, sc)
	}
	w.unit, w.dir, w.cur = prevUnit, prevDir, prevCur
}

func (w *walker) stmts(list []*syntax.Stmt, sc scope) {
	for _, s := range list {
		if w.stop() {
			return
		}
		w.stmt(s, sc)
	}
}

// branch runs f, after which the directory is certain only if f kept it.
func (w *walker) branch(f func()) {
	before := w.dir
	f()
	if w.dir != before {
		w.dir = cwd{}
	}
}

// isolated runs f as a subshell would: its directory changes do not escape.
func (w *walker) isolated(f func()) {
	before := w.dir
	f()
	w.dir = before
}

func (w *walker) stmt(s *syntax.Stmt, sc scope) {
	if s.Background {
		sc.background = true
		before := w.dir
		defer func() { w.dir = before }()
	}
	w.cur = s
	sc.hdoc = nil
	for _, r := range s.Redirs {
		if w.stop() {
			return
		}
		if r.Hdoc != nil || r.Op == syntax.WordHdoc {
			sc.hdoc = r
		}
		w.redirect(r, sc)
	}
	w.cur = s
	switch c := s.Cmd.(type) {
	case nil:
	case *syntax.CallExpr:
		w.call(c, sc)
	case *syntax.Block:
		w.stmts(c.Stmts, sc)
	case *syntax.Subshell:
		w.isolated(func() { w.stmts(c.Stmts, sc) })
	case *syntax.IfClause:
		for n := c; n != nil && !w.stop(); n = n.Else {
			w.branch(func() { w.stmts(n.Cond, sc) })
			w.branch(func() { w.stmts(n.Then, sc.tag("conditional")) })
		}
	case *syntax.WhileClause:
		w.loop(c, func() {
			w.stmts(c.Cond, sc.tag("loop"))
			w.stmts(c.Do, sc.tag("loop"))
		})
	case *syntax.ForClause:
		w.scan(c.Loop, sc)
		w.loop(c, func() { w.stmts(c.Do, sc.tag("loop")) })
	case *syntax.CaseClause:
		w.scan(c.Word, sc)
		for _, it := range c.Items {
			for _, p := range it.Patterns {
				w.scan(p, sc)
			}
			w.branch(func() { w.stmts(it.Stmts, sc.tag("conditional")) })
		}
	case *syntax.BinaryCmd:
		w.binary(c, sc)
	case *syntax.FuncDecl:
		if c.Name != nil {
			w.funcs[c.Name.Value] = w.unit.cdNodes[c] || w.funcs[c.Name.Value]
			sc = sc.tag("function:" + sanitize.Clip(sanitize.Terminal(c.Name.Value), 80))
		}
		if w.unit.cdNodes[c] {
			w.dir = cwd{} // it may be called at any later point
		}
		w.isolated(func() {
			w.dir = cwd{}
			w.inFunc++
			w.stmt(c.Body, sc)
			w.inFunc--
		})
	case *syntax.TimeClause:
		if c.Stmt != nil {
			w.stmt(c.Stmt, sc)
		}
	case *syntax.CoprocClause:
		if c.Stmt != nil {
			sc.background = true
			w.isolated(func() { w.stmt(c.Stmt, sc) })
		}
	case *syntax.DeclClause:
		for _, a := range c.Args {
			w.scan(a, sc)
		}
	default:
		w.scan(c, sc)
	}
}

func (w *walker) loop(n syntax.Node, f func()) {
	if w.unit.cdNodes[n] {
		w.dir = cwd{}
	}
	w.branch(f)
}

func (w *walker) binary(c *syntax.BinaryCmd, sc scope) {
	switch c.Op {
	case syntax.Pipe, syntax.PipeAll:
		from := len(w.ev)
		w.isolated(func() { w.stmt(c.X, sc) })
		right := sc
		right.piped, right.from, right.to = true, from, len(w.ev)
		w.isolated(func() { w.stmt(c.Y, right) })
	case syntax.OrStmt:
		before := w.dir
		w.stmt(c.X, sc)
		after := w.dir
		w.dir = before
		if after != before {
			w.dir = cwd{}
		}
		w.stmt(c.Y, sc.tag("conditional"))
		switch {
		case leaves(c.Y):
			w.dir = after // reached only if the left side succeeded
		case after != before:
			w.dir = cwd{}
		}
	default: // &&
		before := w.dir
		w.stmt(c.X, sc)
		w.stmt(c.Y, sc.tag("conditional"))
		if w.dir != before {
			w.dir = cwd{}
		}
	}
}

// leaves reports whether a statement certainly ends the script or function.
func leaves(s *syntax.Stmt) bool {
	switch c := s.Cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) > 0 {
			name := c.Args[0].Lit()
			return !s.Background && (name == "exit" || name == "return")
		}
	case *syntax.Block:
		return len(c.Stmts) > 0 && leaves(c.Stmts[len(c.Stmts)-1])
	}
	return false
}

// scan visits commands nested inside words, arithmetic and tests.
func (w *walker) scan(n syntax.Node, sc scope) {
	if n == nil || w.stop() {
		return
	}
	sc.piped, sc.hdoc = false, nil
	syntax.Walk(n, func(n syntax.Node) bool {
		var list []*syntax.Stmt
		switch x := n.(type) {
		case *syntax.CmdSubst:
			list = x.Stmts
		case *syntax.ProcSubst:
			list = x.Stmts
		default:
			return !w.stop()
		}
		cur := w.cur
		w.isolated(func() { w.stmts(list, sc) })
		w.cur = cur
		return false
	})
}

func (w *walker) call(c *syntax.CallExpr, sc scope) {
	from := len(w.ev)
	for _, a := range c.Assigns {
		w.scan(a, sc)
	}
	args := make([]word, len(c.Args))
	for i, a := range c.Args {
		w.scan(a, sc)
		args[i] = w.resolve(a)
	}
	if len(args) == 0 || w.stop() {
		return
	}
	w.cur = c
	w.command(args, sc, from)
}

// line returns the 1-based line of the current command in the inspected file.
func (w *walker) line(n syntax.Node) int {
	return w.unit.lineBase + int(n.Pos().Line())
}

func (w *walker) currentExcerpt() string {
	if w.excerptOf != w.cur {
		// End walks every redirection of a statement, so compute it only once.
		end := w.cur.End()
		w.endLine = w.unit.lineBase + int(end.Line())
		raw := w.unit.text(w.cur.Pos(), end)
		if len(raw) > 2048 {
			raw = raw[:2048]
		}
		lines := strings.Split(sanitize.Redact(raw), "\n")
		for i := range lines {
			lines[i] = sanitize.Terminal(strings.ReplaceAll(lines[i], "\t", "    "))
		}
		w.excerpt, w.excerptOf = sanitize.Clip(strings.Join(lines, "\n"), maxExcerpt), w.cur
	}
	return w.excerpt
}

// add records evidence and returns its index, or -1 once the limit is reached.
func (w *walker) add(e evidence.Evidence) int {
	if len(w.ev) >= w.opts.MaxEvidence {
		w.truncated = true
		return -1
	}
	e.Source.Module, e.Source.Artifact, e.Source.File = "analyzer", w.opts.Artifact, w.file
	w.ev = append(w.ev, e)
	return len(w.ev) - 1
}

func (w *walker) link(a, b int) {
	if a >= 0 && b >= 0 && a != b && len(w.links) < 4*w.opts.MaxEvidence {
		w.links = append(w.links, [2]int{a, b})
	}
}

func (w *walker) finish() []evidence.Evidence {
	if w.truncated {
		w.ev = append(w.ev, evidence.Evidence{Class: evidence.Unknown, Category: "analysis.truncated",
			Source:  evidence.Source{Module: "analyzer", Artifact: w.opts.Artifact, File: w.file},
			Subject: evidence.Subject{Kind: "source", Value: "remaining operations"}, Certainty: evidence.Unresolved,
			Confidence: evidence.High, Availability: evidence.Partial,
			Explanation: fmt.Sprintf("Analysis stopped after %d results. Further operations are not listed.", w.opts.MaxEvidence)})
	}
	evidence.AssignIDs(w.ev)
	for _, l := range w.links {
		a, b := &w.ev[l[0]], &w.ev[l[1]]
		if !slices.Contains(a.Related, b.ID) {
			a.Related = append(a.Related, b.ID)
			b.Related = append(b.Related, a.ID)
		}
	}
	return w.ev
}

func (w *walker) reportEnv() {
	for _, u := range w.envUses {
		attrs := map[string]string{"uses": fmt.Sprint(u.uses)}
		rel := "The value comes from the environment, so behaviour can differ between users and runs."
		if sensitiveName(u.name) {
			attrs["sensitive"] = "true"
			rel = "The name suggests a credential. Check where the value is sent or stored."
		}
		w.add(evidence.Evidence{Class: evidence.Predicted, Category: "env.access", Source: evidence.Source{Line: u.line},
			Subject: evidence.Subject{Kind: "variable", Value: sanitize.Clip(u.name, 200)}, Certainty: evidence.Explicit, Confidence: evidence.High,
			Availability: evidence.Available, Attributes: attrs, Relevance: rel,
			Explanation: "Reads a variable that the script does not set itself."})
	}
}

func sensitiveName(n string) bool {
	n = strings.ToUpper(n)
	for _, s := range []string{"SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}
