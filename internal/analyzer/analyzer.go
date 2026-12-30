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
	"time"

	"mvdan.cc/sh/v3/syntax"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

// Default processing limits.
const (
	DefaultMaxBytes    = 1 << 20
	DefaultMaxEvidence = 20_000
	DefaultMaxCommands = 1_000_000
	DefaultMaxDuration = 10 * time.Second
	maxResolvedBytes   = 64 << 20 // argument text built from variables
	maxEvidenceBytes   = 48 << 20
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
	MaxCommands int           // simple commands, counting repeated analysis
	MaxDuration time.Duration // checked between steps; not a hard limit
	Artifact    string        // recorded as the evidence source, e.g. a package name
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
	Limit       string              `json:"limit,omitempty"` // the limit that ended the analysis early
	Coverage    Coverage            `json:"coverage"`
	Limitations []string            `json:"limitations"`
	Evidence    []evidence.Evidence `json:"evidence,omitempty"`
}

// Coverage says how much of the behaviour was understood. It is separate from
// the syntax status: a script can parse without errors and still run code that
// is not part of it.
type Coverage struct {
	Commands     int      `json:"commands"`     // simple commands examined
	Recognized   int      `json:"recognized"`   // operations with a known target
	Unresolved   int      `json:"unresolved"`   // operations with an unknown target
	External     int      `json:"external"`     // other programs that would run
	Unclassified int      `json:"unclassified"` // known tools used in a way that is not understood
	Dynamic      int      `json:"dynamic"`      // commands only known at run time
	Sourced      int      `json:"sourced"`      // other files that would run as shell code
	Complete     bool     `json:"complete"`
	Reasons      []string `json:"reasons,omitempty"`
}

// Recorded reports whether the assessment holds coverage. Those made before
// 1.0.0 was released do not.
func (c Coverage) Recorded() bool { return c.Complete || len(c.Reasons) > 0 }

// Summary describes the coverage in a few words.
func (c Coverage) Summary() string {
	switch {
	case !c.Recorded():
		return "not recorded"
	case c.Complete && c.Commands == 1:
		return "yes, the only command"
	case c.Complete:
		return fmt.Sprintf("yes, all %d commands", c.Commands)
	}
	return "only in part"
}

func (r *Result) cover(commands int) {
	c := Coverage{Commands: commands}
	for _, e := range r.Evidence {
		switch {
		case e.Class != evidence.Predicted || e.Category == "env.access":
		case e.Category == "dynamic.command":
			c.Dynamic++
		case e.Category == "script.source":
			c.Sourced++
		case e.Attr("unclassified") != "":
			c.Unclassified++
		case e.Category == "process.invoke":
			c.External++
		case e.Certainty == evidence.Unresolved:
			c.Unresolved++
		default:
			c.Recognized++
		}
	}
	add := func(n int, one, many string) {
		if n == 1 {
			c.Reasons = append(c.Reasons, "1 "+one)
		} else if n > 1 {
			c.Reasons = append(c.Reasons, fmt.Sprintf("%d %s", n, many))
		}
	}
	switch r.Syntax {
	case SyntaxUnsupported:
		c.Reasons = append(c.Reasons, "the script's language is not supported")
	case SyntaxPartial:
		c.Reasons = append(c.Reasons, "part of the script could not be parsed")
	}
	if r.Truncated {
		c.Reasons = append(c.Reasons, "an analysis limit was reached: "+r.Limit)
	}
	add(c.Dynamic, "command is only known at run time", "commands are only known at run time")
	add(c.Sourced, "other script would run and was not analysed", "other scripts would run and were not analysed")
	add(c.External, "program would run whose behaviour was not analysed", "programs would run whose behaviour was not analysed")
	add(c.Unclassified, "command was used in a way that is not understood", "commands were used in a way that is not understood")
	add(c.Unresolved, "operation has a target that is not known", "operations have a target that is not known")
	c.Complete = len(c.Reasons) == 0
	r.Coverage = c
}

// errBudget ends parsing when the time budget is used up.
var errBudget = errors.New("time budget used up")

// Analyze inspects one script. Errors mean the input could not be analysed at
// all; syntax problems are reported in the result instead.
func Analyze(ctx context.Context, name string, src []byte, o Options) (Result, error) {
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	if o.MaxEvidence <= 0 {
		o.MaxEvidence = DefaultMaxEvidence
	}
	if o.MaxCommands <= 0 {
		o.MaxCommands = DefaultMaxCommands
	}
	if o.MaxDuration <= 0 {
		o.MaxDuration = DefaultMaxDuration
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
		funcs: map[string]*function{}, env: map[string]int{}, secrets: map[string]bool{}, downloaded: map[string][]int{},
		deadline: time.Now().Add(o.MaxDuration),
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
		r.cover(0)
		return r, nil
	}

	r.Syntax = SyntaxOK
	u := &unit{src: src, variant: variant}
	perr := u.parse(ctx, w.deadline)
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if errors.Is(perr, errBudget) {
		w.outOfTime()
	} else if perr != nil {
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
	r.Truncated, r.Limit = w.truncated, w.why
	r.Evidence = w.finish()
	r.cover(w.commands)
	return r, nil
}

func describe(err error) (int, string) {
	var pe syntax.ParseError
	if errors.As(err, &pe) {
		return max(1, int(pe.Pos.Line())), sanitize.Terminal(sanitize.Clip(sanitize.Redact(pe.Text), 200))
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
	ctx      context.Context
	deadline time.Time
	r        io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if time.Now().After(c.deadline) {
		return 0, errBudget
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
	decls      []decl
	unset      map[string]bool           // names given to unset
	certain    map[*syntax.FuncDecl]bool // definitions that apply wherever they stand
	outer      *unit                     // text around this one that runs in the same shell
	secrets    []string
	assigns    []*syntax.Assign
	tainted    map[string]bool // variables that credentials are made of
	// frozen means that the outer shell already expanded every variable that
	// has a value here, as in an unquoted here-document.
	frozen      bool
	foreignHome bool // HOME may be another directory than for the script
}

func (u *unit) parse(ctx context.Context, deadline time.Time) error {
	p := syntax.NewParser(syntax.Variant(u.variant))
	for s, err := range p.StmtsSeq(ctxReader{ctx, deadline, bytes.NewReader(u.src)}) {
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
	in         *input
	strings    int // depth of nested command strings
	wrappers   int
	lowConf    string
	root       *target // commands act on another root directory or system
	otherHome  bool    // child shells may have another home directory
	noFuncs    bool    // functions of the script do not apply
	bash       bool    // command strings are read by Bash, whatever the script is
	sameShell  bool    // command strings run in the current shell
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
	funcs     map[string]*function
	aliases   int
	env       map[string]int // index into envUses
	envUses   []envUse
	ev        []evidence.Evidence
	links     [][2]int
	inFunc    int
	truncated bool
	why       string // the limit that was reached
	steps     int
	err       error

	deadline       time.Time
	commands       int
	resolvedBytes  int
	evidenceBytes  int
	known          bool // the current command is understood and changes nothing
	calls          []inputCall
	downloaded     map[string][]int // variables that hold downloaded text
	secrets        map[string]bool
	ordered        []string // the same, longest first
	tooManySecrets bool
}

type envUse struct {
	name string
	line int
	uses int
}

func (w *walker) stop() bool {
	if w.err == nil && !w.truncated {
		if w.steps++; w.steps%64 == 0 {
			if w.err = w.ctx.Err(); w.err == nil && time.Now().After(w.deadline) {
				w.outOfTime()
			}
		}
	}
	return w.err != nil || w.truncated
}

func (w *walker) limit(why string) {
	if !w.truncated {
		w.truncated, w.why = true, why
	}
}

func (w *walker) outOfTime() {
	w.limit(fmt.Sprintf("the time budget of %v for one script", w.opts.MaxDuration))
}

// spend accounts for n bytes of argument text and reports whether to stop.
func (w *walker) spend(n int) bool {
	if w.resolvedBytes += n; w.resolvedBytes > maxResolvedBytes {
		w.limit(fmt.Sprintf("%d MiB of argument text", maxResolvedBytes>>20))
	}
	return w.truncated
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
	in := sc.in
	for _, r := range s.Redirs {
		if w.stop() {
			return
		}
		from := len(w.ev)
		w.redirect(r, sc)
		in = w.inputOf(r, in, from)
	}
	sc.in = in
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
			fn := w.funcs[c.Name.Value]
			if fn == nil {
				fn = &function{owners: map[string]bool{}}
				w.funcs[c.Name.Value] = fn
			}
			fn.passed = true
			fn.defined = fn.defined || w.unit.certain[c]
			fn.cd = fn.cd || w.unit.cdNodes[c]
			sc.in = &input{kind: "input of the function", fn: fn}
			sc = sc.tag(functionTag(c.Name.Value))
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
			w.assign(a, sc)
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
		right.in = &input{kind: "pipeline", from: from, to: len(w.ev), node: c.X}
		w.isolated(func() { w.stmt(c.Y, right) })
	case syntax.OrStmt:
		before := w.dir
		w.stmt(c.X, sc)
		after := w.dir
		if after != before {
			w.dir = cwd{}
		}
		w.stmt(c.Y, sc.tag("conditional"))
		switch {
		case leaves(c.Y):
			w.dir = after // reached only if the left side succeeded
		case after != before || w.dir != before:
			w.dir = cwd{} // only one of the two sides decides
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
	sc.in = nil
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
		w.assign(a, sc)
	}
	args := make([]word, len(c.Args))
	for i, a := range c.Args {
		w.scan(a, sc)
		args[i] = w.resolve(a)
		if w.stop() {
			return
		}
	}
	// An unquoted variable that is empty disappears.
	args = slices.DeleteFunc(args, func(a word) bool { return a.text == "" && a.multi && a.resolved() })
	if len(args) == 0 || w.stop() {
		return
	}
	w.cur = c
	for _, a := range c.Assigns {
		if a.Name != nil && a.Name.Value == "HOME" {
			sc.otherHome = true
		}
	}
	w.noteSecrets(args)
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
		lines := strings.Split(w.scrub(sanitize.Redact(raw), false), "\n")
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
		w.limit(fmt.Sprintf("%d results", w.opts.MaxEvidence))
		return -1
	}
	if w.evidenceBytes += len(e.Subject.Value) + len(e.Excerpt) + 256; w.evidenceBytes > maxEvidenceBytes {
		w.limit(fmt.Sprintf("%d MiB of results", maxEvidenceBytes>>20))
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
	for _, c := range w.calls {
		for _, i := range c.fn.readers {
			w.linkDownloads(i, c.in.from, c.in.to)
			w.linkVariables(i, c.in.node)
		}
	}
	w.scrubAll()
	if w.truncated {
		w.ev = append(w.ev, evidence.Evidence{Class: evidence.Unknown, Category: "analysis.truncated",
			Source:  evidence.Source{Module: "analyzer", Artifact: w.opts.Artifact, File: w.file},
			Subject: evidence.Subject{Kind: "source", Value: "remaining operations"}, Certainty: evidence.Unresolved,
			Confidence: evidence.High, Availability: evidence.Partial,
			Explanation: "Analysis of this script stopped at a limit: " + w.why + ". Further operations are not listed."})
	}
	evidence.AssignIDs(w.ev)
	linked := make(map[[2]int]bool, len(w.links))
	for _, l := range w.links {
		if l[0] > l[1] {
			l[0], l[1] = l[1], l[0]
		}
		if a, b := &w.ev[l[0]], &w.ev[l[1]]; !linked[l] {
			linked[l] = true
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
