package pathinfo

import (
	"strconv"
	"strings"
)

// NumericMode reports whether s is an octal mode such as 0755.
func NumericMode(s string) bool { _, ok := ParseMode(s); return ok }

// ParseMode reads an octal mode.
func ParseMode(s string) (uint32, bool) {
	v, err := strconv.ParseUint(s, 8, 32)
	return uint32(v), err == nil && v <= 0o7777
}

// clause is one part of a symbolic mode, such as "go+w".
type clause struct {
	who  uint32 // rwx, setuid and setgid bits that the clause can touch
	op   byte
	bits uint32
}

// symbolic parses a mode such as "u=rwx,go+x". It refuses forms whose effect
// depends on other bits, such as X or "g=u".
func symbolic(s string) ([]clause, bool) {
	var out []clause
	for _, part := range strings.Split(s, ",") {
		i, who := 0, uint32(0)
		for ; i < len(part); i++ {
			m, ok := map[byte]uint32{'u': 0o4700, 'g': 0o2070, 'o': 0o0007, 'a': 0o6777}[part[i]]
			if !ok {
				break
			}
			who |= m
		}
		implicit := who == 0 // the umask applies; the usual one keeps group and others from writing
		if implicit {
			who = 0o6777
		}
		if i == len(part) {
			return nil, false
		}
		for i < len(part) {
			c := clause{who: who, op: part[i]}
			if !strings.ContainsRune("+-=", rune(c.op)) {
				return nil, false
			}
			for i++; i < len(part) && !strings.ContainsRune("+-=", rune(part[i])); i++ {
				m, ok := map[byte]uint32{'r': 0o444, 'w': 0o222, 'x': 0o111, 's': 0o6000, 't': 0o1000}[part[i]]
				if !ok {
					return nil, false
				}
				if implicit && part[i] == 'w' {
					m = 0o200
				}
				c.bits |= m
			}
			c.bits &= who | 0o1000
			out = append(out, c)
		}
	}
	return out, true
}

// ApplyMode returns the mode that chmod would set on an object whose mode is
// before. It fails if the result is not certain.
func ApplyMode(mode, before string) (uint32, bool) {
	if v, ok := ParseMode(mode); ok {
		return v, true
	}
	v, ok := ParseMode(before)
	list, valid := symbolic(mode)
	if !ok || !valid {
		return 0, false
	}
	for _, c := range list {
		switch c.op {
		case '+':
			v |= c.bits
		case '-':
			v &^= c.bits
		case '=':
			v = v&^c.who | c.bits
		}
	}
	return v, true
}

// SpecialMode names the special or broad permissions that setting mode grants:
// setuid, setgid and world-writable.
func SpecialMode(mode string) []string {
	v, ok := ParseMode(mode)
	if !ok {
		list, _ := symbolic(mode)
		for _, c := range list {
			if c.op == '-' {
				v &^= c.bits
			} else {
				v |= c.bits
			}
		}
	}
	var out []string
	for _, x := range []struct {
		bit  uint32
		name string
	}{{0o4000, "setuid"}, {0o2000, "setgid"}, {0o002, "world-writable"}} {
		if v&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	return out
}
