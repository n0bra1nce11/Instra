package analyzer

import (
	"strings"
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

// options splits args into flags and positional words. short lists letters that
// take a value; long lists long options that take one. If wrapper is set,
// parsing stops at the first positional word.
func options(args []word, short, long string, wrapper bool) (flags, []word) {
	f := flags{}
	longs := set(strings.Fields(long)...)
	var pos []word
	for i := 0; i < len(args); i++ {
		a := args[i]
		t := a.text
		switch {
		case t == "--":
			return f, append(pos, args[i+1:]...)
		case strings.HasPrefix(t, "--"):
			name, val, ok := strings.Cut(t[2:], "=")
			switch {
			case ok:
				f[name] = append(f[name], word{text: val, cert: a.cert, node: a.node})
			case longs[name] && i+1 < len(args):
				i++
				f[name] = append(f[name], args[i])
			default:
				f[name] = append(f[name], word{cert: a.cert})
			}
		case len(t) > 1 && t[0] == '-':
			for j := 1; j < len(t); j++ {
				l := t[j : j+1]
				if strings.Contains(short, l) {
					if j+1 < len(t) {
						f[l] = append(f[l], word{text: t[j+1:], cert: a.cert, node: a.node})
					} else if i+1 < len(args) {
						i++
						f[l] = append(f[l], args[i])
					}
					break
				}
				f[l] = append(f[l], word{cert: a.cert})
			}
		case wrapper:
			return f, args[i:]
		default:
			pos = append(pos, a)
		}
	}
	return f, pos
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

func skipAssignments(args []word) []word {
	for len(args) > 0 && isAssignment(args[0].text) {
		args = args[1:]
	}
	return args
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
