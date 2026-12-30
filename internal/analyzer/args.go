package analyzer

import (
	"strings"
	"sync"
	"unicode"

	"github.com/n0bra1nce11/instra/internal/evidence"
)

// flags holds parsed options, keyed by letter or long name.
type flags map[string][]word

func (f flags) has(names ...string) bool {
	for _, n := range names {
		if _, ok := f[n]; ok {
			return true
		}
	}
	return false
}

func (f flags) get(names ...string) (word, bool) {
	for _, n := range names {
		if v := f[n]; len(v) > 0 {
			return v[len(v)-1], true
		}
	}
	return word{}, false
}

// spec describes the options of one tool.
type spec struct {
	short    string // letters that take a value
	attached string // letters whose optional value must follow directly
	long     string // long options that take a value
	flags    string // long options without a value; empty means not listed
	plus     bool   // "+o value" is an option too, as shells accept
	dash     bool   // a lone "-" ends the options
	wrapper  bool   // stop at the first operand
}

var wordSets sync.Map // string -> map[string]bool

func fieldSet(s string) map[string]bool {
	if m, ok := wordSets.Load(s); ok {
		return m.(map[string]bool)
	}
	m := set(strings.Fields(s)...)
	wordSets.Store(s, m)
	return m
}

// longOption resolves a long option, including the unambiguous abbreviations
// that GNU tools accept. known is false for options that are not listed.
func (o spec) longOption(name string) (full string, takesValue, known bool) {
	values, plain := fieldSet(o.long), fieldSet(o.flags)
	if values[name] || plain[name] {
		return name, values[name], true
	}
	if o.flags == "" {
		return name, false, false // an abbreviation cannot be told from an unlisted option
	}
	n, count := 0, 0
	for v := range values {
		if strings.HasPrefix(v, name) {
			if full == "" || v < full {
				full = v
			}
			n, count = n+1, count+1
		}
	}
	for v := range plain {
		if strings.HasPrefix(v, name) {
			full, count = v, count+1
		}
	}
	switch {
	case count == 1:
		return full, n == 1, true
	case count > 1 && n == count:
		return full, true, true // whichever is meant, it takes a value
	}
	return name, false, false
}

// options splits args into flags and operands. short lists letters that take a
// value; long lists long options that take one. If wrapper is set, parsing
// stops at the first operand.
func options(args []word, short, long string, wrapper bool) (flags, []word) {
	return parse(args, spec{short: short, long: long, wrapper: wrapper})
}

func parse(args []word, o spec) (flags, []word) {
	f := flags{}
	var pos []word
	unsure := false // the previous option is not known and may take a value
	for i := 0; i < len(args); i++ {
		a := args[i]
		t := a.text
		wasUnsure := unsure
		unsure = false
		switch {
		case t == "--" || t == "-" && o.dash:
			return f, append(pos, args[i+1:]...)
		case strings.HasPrefix(t, "--"):
			name, val, ok := strings.Cut(t[2:], "=")
			full, takes, known := o.longOption(name)
			switch {
			case ok:
				f[full] = append(f[full], word{text: val, cert: a.cert, node: a.node})
			case takes && i+1 < len(args):
				i++
				f[full] = append(f[full], args[i])
			default:
				f[full] = append(f[full], word{cert: a.cert})
				unsure = !known && o.flags != ""
			}
		case len(t) > 1 && (t[0] == '-' || o.plus && t[0] == '+'):
			for j := 1; j < len(t); j++ {
				l := t[j : j+1]
				if strings.Contains(o.attached, l) {
					f[l] = append(f[l], word{text: t[j+1:], cert: a.cert, node: a.node})
					break
				}
				if strings.Contains(o.short, l) {
					if j+1 < len(t) {
						f[l] = append(f[l], word{text: t[j+1:], cert: a.cert, node: a.node})
					} else if i+1 < len(args) {
						i++
						f[l] = append(f[l], args[i])
					}
					break
				}
				if t[0] == '-' {
					f[l] = append(f[l], word{cert: a.cert})
				}
			}
		case o.wrapper:
			return f, args[i:]
		default:
			a.unsure = wasUnsure
			pos = append(pos, a)
		}
	}
	return f, pos
}

// fromVerb drops leading operands that may expand to options or to nothing, so
// that "apt-get $OPTS install x" is still understood.
func fromVerb(pos []word) []word {
	for i, a := range pos {
		if !a.multi {
			return pos[i:]
		}
	}
	return nil
}

func isAssignment(s string) bool {
	name, _, ok := strings.Cut(s, "=")
	if !ok || name == "" {
		return false
	}
	for _, r := range name {
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func skipAssignments(args []word) (rest []word, home bool) {
	for len(args) > 0 && isAssignment(args[0].text) {
		home = home || strings.HasPrefix(args[0].text, "HOME=")
		args = args[1:]
	}
	return args, home
}

func weaker(a, b evidence.Certainty) evidence.Certainty {
	if a == evidence.Unresolved || b == evidence.Unresolved {
		return evidence.Unresolved
	}
	if a == evidence.Inferred || b == evidence.Inferred {
		return evidence.Inferred
	}
	return evidence.Explicit
}
