// Package sanitize makes untrusted text safe to store and display.
package sanitize

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Marker replaces redacted text.
const Marker = "[redacted]"

// unsafeRune reports characters that can alter how surrounding text appears.
func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func escapeRune(b *strings.Builder, r rune) {
	switch {
	case r < 0x80:
		fmt.Fprintf(b, `\x%02x`, r)
	case r < 0x10000:
		fmt.Fprintf(b, `\u%04x`, r)
	default:
		fmt.Fprintf(b, `\U%08x`, r)
	}
}

func escape(s string, backslash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\\' && backslash:
			b.WriteString(`\\`)
		case unsafeRune(r):
			escapeRune(&b, r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// Terminal replaces control, bidirectional and invisible characters with
// visible escapes. It is for display and is not reversible.
func Terminal(s string) string { return escape(s, false) }

// EncodePath converts raw path bytes to display-safe text that DecodePath can
// reverse exactly.
func EncodePath(p []byte) string { return escape(string(p), true) }

// DecodePath reverses EncodePath.
func DecodePath(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			out = append(out, s[i])
			i++
			continue
		}
		if i+1 >= len(s) {
			return nil, errors.New("path ends in an incomplete escape")
		}
		digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[i+1]]
		if s[i+1] == '\\' {
			out = append(out, '\\')
			i += 2
			continue
		}
		if digits == 0 || i+2+digits > len(s) {
			return nil, fmt.Errorf("invalid escape at byte %d", i)
		}
		v, err := strconv.ParseUint(s[i+2:i+2+digits], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid escape at byte %d", i)
		}
		if digits == 2 {
			out = append(out, byte(v))
		} else {
			out = utf8.AppendRune(out, rune(v))
		}
		i += 2 + digits
	}
	return out, nil
}

const secretName = `(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credentials?)`

// quoted matches one value, quoted or not.
const quoted = `(?:"[^"]*"|'[^']*'|[^\s'";&|]+)`

var redactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)`), Marker},
	{regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s'"?#]+@`), "${1}" + Marker + "@"},
	{regexp.MustCompile(`(?i)(hooks\.slack\.com/(?:services|workflows)/|discord(?:app)?\.com/api/webhooks/)[^\s'"]+`), "${1}" + Marker},
	{regexp.MustCompile(`(?i)((?:proxy-)?authorization\s*:\s*)[^\r\n'"]+`), "${1}" + Marker},
	{regexp.MustCompile(`(?i)(\bx-[a-z0-9-]*(?:key|token|secret|auth)\s*:\s*)[^\s'"]+`), "${1}" + Marker},
	{regexp.MustCompile(`(?i)([?&][a-z0-9_-]*(?:` + secretName + `|sig|signature|auth|key)=)[^&\s'"#]+`), "${1}" + Marker},
	{regexp.MustCompile(`(?i)(--?[a-z0-9-]*(?:` + secretName + `|oauth2-bearer)(?:=|\s+))` + quoted), "${1}" + Marker},
	{regexp.MustCompile(`(?i)(\b[a-z0-9_]*` + secretName + `[a-z0-9_]*=)` + quoted), "${1}" + Marker},
	{regexp.MustCompile(`(?i)(\b[a-z0-9_]*_(?:key|pwd|pass|psk)=)("[^"/~$]*"|'[^'/~$]*'|[^\s'"/~$;&|][^\s'";&|]*)`), "${1}" + Marker},
	{regexp.MustCompile(`(?i)(\b[a-z0-9_-]*` + secretName + `\\?["']?\s*:\s*)(\\"[^"\\]+\\"|"[^"]+"|'[^']+'|[^\s'",;{}\\]+)`), "${1}" + Marker},
	{regexp.MustCompile(`((?:^|\s)(?:-u|-U|--user|--proxy-user)[ =]?['"]?[^\s:'"]+:)[^\s'"]+`), "${1}" + Marker},
	{regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|sshpass)\b[^\n;|&]*?\s-p)[^\s'"]+`), "${1}" + Marker},
	{regexp.MustCompile(`(\b(?:sshpass|useradd|usermod|(?:docker|podman|helm|oc|az)(?: registry)? login)\b[^\n;|&]*?\s-p[ =]?)` + quoted), "${1}" + Marker},
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)`), Marker},
}

// Redact removes recognisable secrets. It is best effort: it knows common
// formats, not every secret.
func Redact(s string) string {
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// Path returns the redacted, display-safe form of a raw path and whether
// redaction changed it.
func Path(raw string) (text string, redacted bool) {
	enc := EncodePath([]byte(raw))
	out := Redact(enc)
	return out, out != enc
}

// Clip shortens s to at most about limit bytes on a character boundary.
func Clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + "…"
}

var markdownEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`,
	"<", "&lt;", ">", "&gt;", "&", "&amp;", "#", `\#`, "|", `\|`, "!", `\!`, "~", `\~`, "://", `:\//`, "@", "&#64;", "www.", `www\.`)

// Markdown makes text inert inside a Markdown paragraph or table cell.
func Markdown(s string) string { return markdownEscaper.Replace(Terminal(s)) }
