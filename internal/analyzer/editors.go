package analyzer

import (
	"regexp"
	"strings"
)

// sedEffects finds files that a sed script writes and whether it runs
// commands. ok is false if the script was not understood.
func sedEffects(s string) (files []string, exec, ok bool) {
	i := 0
	// until moves past the closing delimiter d.
	until := func(d byte, regex bool) bool {
		for ; i < len(s); i++ {
			switch {
			case s[i] == '\\':
				i++
			case s[i] == d:
				i++
				return true
			case regex && s[i] == '[' && d != ']':
				j := i + 1
				if j < len(s) && s[j] == '^' {
					j++
				}
				if j < len(s) && s[j] == ']' {
					j++
				}
				if k := strings.IndexByte(s[min(j, len(s)):], ']'); k >= 0 {
					i = j + k
				}
			}
		}
		return false
	}
	line := func() string {
		start := i
		for i < len(s) && s[i] != '\n' {
			i++
		}
		return strings.TrimSpace(s[start:i])
	}
	for i < len(s) {
		c := s[i]
		i++
		switch {
		case strings.IndexByte(" \t\r\n;{}!,$~+0123456789dDgGhHnNpPxz=FqQlL", c) >= 0:
		case c == '/' || c == '\\' && i < len(s):
			if c == '\\' {
				c = s[i]
				i++
			}
			if !until(c, true) {
				return files, exec, false
			}
			for i < len(s) && (s[i] == 'I' || s[i] == 'M') {
				i++
			}
		case c == '#':
			line()
		case (c == 's' || c == 'y') && i < len(s):
			d := s[i]
			i++
			if !until(d, c == 's') || !until(d, false) {
				return files, exec, false
			}
			for c == 's' && i < len(s) && strings.IndexByte("gpiImMew0123456789", s[i]) >= 0 {
				i++
				switch s[i-1] {
				case 'e':
					exec = true
				case 'w':
					files = append(files, line())
				}
			}
		case c == 'w' || c == 'W':
			files = append(files, line())
		case c == 'e':
			exec = true
			line()
		case strings.IndexByte("aic", c) >= 0:
			for strings.HasSuffix(line(), `\`) && i < len(s) {
				i++
			}
		case strings.IndexByte("rR", c) >= 0:
			line()
		case strings.IndexByte("btT:", c) >= 0:
			for i < len(s) && s[i] != '\n' && s[i] != ';' {
				i++
			}
		default:
			return files, exec, false
		}
	}
	return files, exec, true
}

var (
	awkStrings = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	awkEffects = regexp.MustCompile(`\bsystem\s*\(|\bgetline\b|\|&|\|\s*""|\|\s*[A-Za-z_]\w*\s*(?:[;}\n]|$)|>>|\bprintf?\b[^;}\n]*>|@\s*\w+`)
)

// awkActs reports whether an awk program may write files or run commands.
func awkActs(program string) bool {
	return awkEffects.MatchString(strings.ReplaceAll(awkStrings.ReplaceAllString(program, `""`), "||", " "))
}
