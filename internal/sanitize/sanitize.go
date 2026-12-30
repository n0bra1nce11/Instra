// Package sanitize makes untrusted text safe to store and display.
package sanitize

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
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

const secretName = `(?:pass(?:word|wd|phrase)?|secret[_-]?key|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credentials?|auth[_-]?key|license[_-]?key|(?:app|master|encryption|signing|session)[_-]?key|jwt)`

// nameEnd matches what can follow such a word in the name of a setting that
// holds the credential itself, unlike "_file" or "_url".
const nameEnd = `(?:[_-](?:key|base|value|prod|production|staging|dev|development|test|v?[0-9]+))*`

// quoted matches one value, quoted or not.
const quoted = `(?:"[^"]*"|'[^']*'|[^\s'";&|]+)`

// secretWords holds a part of every alternative of secretName.
var secretWords = []string{"pass", "secret", "token", "key", "credential", "jwt"}

// Each pattern can match only if the text contains one entry of every list in
// needs, ignoring case. Checking that first avoids most of the regular
// expression work, which otherwise dominates large file lists.
var redactions = []struct {
	re    *regexp.Regexp
	repl  string
	needs [][]string
}{
	// 'NAME' => 'value', define('NAME', 'value') and ['NAME'] = 'value'.
	{regexp.MustCompile(`(?i)(["'][a-z0-9_. -]*` + secretName + `[a-z0-9_]*\\?["']\s*\]?\s*(?:=>|,|=)\s*)(\\?"[^"\n]+"|\\?'[^'\n]+')`), "${1}" + Marker, [][]string{{"'", `"`}, secretWords}},
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)`), Marker, [][]string{{"-----begin"}}},
	{regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s'"?#]+@`), "${1}" + Marker + "@", [][]string{{"://"}, {"@"}}},
	{regexp.MustCompile(`(?i)(hooks\.slack\.com/(?:services|workflows)/|discord(?:app)?\.com/api/webhooks/)[^\s'"]+`), "${1}" + Marker, [][]string{{".com/"}}},
	{regexp.MustCompile(`(?i)((?:proxy-)?authorization\s*:\s*)[^\r\n'"]+`), "${1}" + Marker, [][]string{{"authorization"}}},
	{regexp.MustCompile(`(?i)(\bx-[a-z0-9-]*(?:key|token|secret|auth)\s*:\s*)[^\s'"]+`), "${1}" + Marker, [][]string{{"x-"}, {":"}}},
	{regexp.MustCompile(`(?i)([?&][a-z0-9_-]*(?:` + secretName + `|sig|signature|auth|key)=)[^&\s'"#]+`), "${1}" + Marker, [][]string{{"="}, {"?", "&"}}},
	{regexp.MustCompile(`(?i)(--?[a-z0-9-]*(?:` + secretName + `|oauth2-bearer)(?:=|\s+))` + quoted), "${1}" + Marker, [][]string{{"-"}, append([]string{"bearer"}, secretWords...)}},
	{regexp.MustCompile(`(?i)(\b[a-z0-9_]*` + secretName + `[a-z0-9_]*=)` + quoted), "${1}" + Marker, [][]string{{"="}, secretWords}},
	{regexp.MustCompile(`(?i)(\b[a-z0-9]+pw=)` + quoted), "${1}" + Marker, [][]string{{"pw="}}},
	{regexp.MustCompile(`(?i)(\b[a-z0-9_]*_(?:key|pwd|pw|pass|psk|auth)=)("[^"/~$]*"|'[^'/~$]*'|[^\s'"/~$;&|][^\s'";&|]*)`), "${1}" + Marker, [][]string{{"="}, {"_"}}},
	{regexp.MustCompile(`(?i)(\b[a-z0-9_-]*` + secretName + nameEnd + `\\?["']?\s*:\s*)(\\"[^"\\]+\\"|"[^"]+"|'[^']+'|[^\s'",;{}\\]+)`), "${1}" + Marker, [][]string{{":"}, secretWords}},
	{regexp.MustCompile(`(?i)(\b[a-z0-9_]*_(?:pwd|psk)\\?["']?\s*:\s*)(\\"[^"\\]+\\"|"[^"]+"|'[^']+'|[^\s'",;{}\\]+)`), "${1}" + Marker, [][]string{{":"}, {"_pwd", "_psk"}}},
	{regexp.MustCompile(`((?:^|\s)(?:-u|-U|--user|--proxy-user)[ =]?['"]?[^\s:'"]+:)[^\s'"]+`), "${1}" + Marker, [][]string{{"-u"}, {":"}}},
	// Settings in files, databases and services.
	{regexp.MustCompile(`(?i)(\b[a-z0-9_.-]*` + secretName + `[a-z0-9_]*[ \t]+=[ \t]*|\b[a-z0-9_.-]*` + secretName + `[a-z0-9_]*[ \t]*=[ \t]+)` + quoted), "${1}" + Marker, [][]string{{"="}, secretWords}},
	{regexp.MustCompile(`(?i)(\bpsk[ \t]*=[ \t]*)` + quoted), "${1}" + Marker, [][]string{{"psk"}}},
	{regexp.MustCompile(`(?i)((?:set-)?cookie\s*:\s*)[^\r\n'"]+`), "${1}" + Marker, [][]string{{"cookie"}}},
	{regexp.MustCompile(`(?i)(/bot[0-9]+:)[A-Za-z0-9_-]{6,}`), "${1}" + Marker, [][]string{{"/bot"}}},
	{regexp.MustCompile(`(?i)(\bidentified\s+(?:with\s+\S+\s+)?(?:by|as)\s+(?:password\s+)?|\bpassword(?:\s+|\s*\(\s*))(\\?'[^']*'|\\?"[^"]*")`), "${1}" + Marker, [][]string{{"identified", "password"}}},
	{regexp.MustCompile(`(?i)(\b(?:requirepass|masterauth)\s+)[^\s'"]+`), "${1}" + Marker, [][]string{{"requirepass", "masterauth"}}},
	{regexp.MustCompile(`(?i)(<[a-z0-9_:-]*` + secretName + `>)[^<]+`), "${1}" + Marker, [][]string{{"<"}, secretWords}},
	{regexp.MustCompile(`(?i)(\bset\s+[a-z0-9_.-]*` + secretName + `[a-z0-9_]*\s+)` + quoted), "${1}" + Marker, [][]string{{"set"}, secretWords}},
	{regexp.MustCompile(`(?i)(\b(?:machine\s+\S+|default)\s+(?:(?:login|account)\s+\S+\s+)*(?:password|passwd)\s+)[^\s'"]+`), "${1}" + Marker, [][]string{{"passw"}, {"machine", "default"}}},
	{regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|sshpass)\b[^\n;|&]*?\s-p)[^\s'"]+`), "${1}" + Marker, [][]string{{"-p"}}},
	{regexp.MustCompile(`(\b(?:sshpass|useradd|usermod|(?:docker|podman|helm|oc|az)(?: registry)? login)\b[^\n;|&]*?\s-p[ =]?)` + quoted), "${1}" + Marker, [][]string{{"-p"}}},
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)`), Marker, [][]string{{"gh", "_pat_", "glpat-", "akia", "xox", "k_", "sk-", "eyj"}}},
}

// Redact removes recognisable secrets. It is best effort: it knows common
// formats, not every secret.
func Redact(s string) string {
	low, ascii := lower(s)
	if !ascii || hasAll(low, [][]string{secretWords}) {
		s = substitutions(s)
		low, ascii = lower(s)
	}
	for _, r := range redactions {
		// Outside ASCII, unusual letters can match as ordinary ones, for
		// example a long s, so everything is tried.
		if ascii && !hasAll(low, r.needs) {
			continue
		}
		if out := r.re.ReplaceAllString(s, r.repl); out != s {
			s = out
			low, ascii = lower(s)
		}
	}
	return s
}

// delimiters are the usual ones of "s/old/new/" in sed, Perl and ex.
const delimiters = "/|#,@~!%:"

var substitution = func() map[byte]*regexp.Regexp {
	m := map[byte]*regexp.Regexp{}
	for _, d := range []byte(delimiters) {
		c := regexp.QuoteMeta(string(d))
		part := `((?:[^\n\\` + c + `]|\\.)*)`
		m[d] = regexp.MustCompile(`((?:^|[^A-Za-z0-9\\])s` + c + `)` + part + c + part + c)
	}
	return m
}()

var (
	wholeName   = `[a-z0-9_.-]*` + secretName + nameEnd
	placeholder = regexp.MustCompile(`(?i)^[^a-z0-9]*[a-z0-9_.-]*` + secretName + `(?:[_-][a-z0-9_]*)?[^a-z0-9:=]*$`)
	setting     = regexp.MustCompile(`(?i)^((?:.*[^a-z0-9_.-])?` + wholeName + `\\?["']?(?:\s*[=:]\s*|\s+))(.+)$`)
)

// substitutions hides credentials in the new text of "s/old/new/". Without
// this, the name of a setting in the old text hides the value in the new one.
func substitutions(s string) string {
	for _, d := range []byte(delimiters) {
		if !strings.Contains(s, "s"+string(d)) || strings.Count(s, string(d)) < 3 {
			continue
		}
		s = substitution[d].ReplaceAllStringFunc(s, func(m string) string {
			p := substitution[d].FindStringSubmatch(m)
			switch {
			case p[3] == "" || strings.Contains(p[3], Marker):
				return m
			case placeholder.MatchString(p[2]):
				if d == '/' && (m[0] == '/' || m[0] == '$') {
					return m // a path such as /srv/s/token/x/
				}
				p[3] = Marker
			default:
				p[3] = setting.ReplaceAllString(p[3], "${1}"+Marker)
			}
			return p[1] + p[2] + string(d) + p[3] + string(d)
		})
	}
	return s
}

func lower(s string) (low string, ascii bool) {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return "", false
		}
	}
	return strings.ToLower(s), true
}

func hasAll(s string, needs [][]string) bool {
	return !slices.ContainsFunc(needs, func(any []string) bool {
		return !slices.ContainsFunc(any, func(w string) bool { return strings.Contains(s, w) })
	})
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
