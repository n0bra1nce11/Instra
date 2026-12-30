package analyzer

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

// Secrets are recognised by meaning first: the name of the variable or option
// that holds a value. Such a value is remembered and removed wherever else it
// appears. The patterns in package sanitize are a second layer.

const (
	minSecret  = 6
	maxSecrets = 256
)

var secretParts = []string{"SECRET", "TOKEN", "PASSWORD", "PASSWD", "PASSPHRASE", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL", "BEARER", "AUTHKEY", "LICENSE_KEY", "JWT"}

var secretEndings = []string{"PASS", "PW", "PWD", "PSK", "AUTH", "APIKEY", "AUTH_KEY", "SIGNING_KEY", "ENCRYPTION_KEY"}

func sensitiveName(n string) bool {
	n = strings.ToUpper(strings.ReplaceAll(n, "-", "_"))
	for _, s := range secretParts {
		if strings.Contains(n, s) {
			return true
		}
	}
	for _, s := range secretEndings {
		if n == s && s != "PWD" && s != "AUTH" || strings.HasSuffix(n, "_"+s) || s == "PW" && strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// locates reports whether a sensitive-looking name holds the place of a secret
// instead of the secret itself.
func locates(name, value string) bool {
	return systemPath.MatchString(value) || notSecret(name) || strings.HasSuffix(strings.ToUpper(name), "PWD") && plainPath.MatchString(value)
}

// systemPath matches paths in well-known directories. A random value can start
// with a slash too, so nothing less is taken for a path.
var systemPath = regexp.MustCompile(`^(?:~|/(?:etc|run|var|tmp|home|root|opt|usr|srv|dev|mnt|media|boot|proc|sys|lib))(?:/[A-Za-z0-9._@-]{1,64})+/?$`)

// plainPath matches any path of ordinary characters with two parts or more.
var plainPath = regexp.MustCompile(`^(?:/[A-Za-z0-9._@-]{1,64}){2,}/?$`)

// relativePart matches the rest of a path after a variable.
var relativePart = regexp.MustCompile(`^(?:/[A-Za-z0-9._@-]{1,64})+/?$`)

// notSecret reports option and variable names that mention a credential but do
// not carry one.
func notSecret(name string) bool {
	n := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	for _, p := range []string{"no-", "ask-", "use-", "disable", "without-", "skip-", "enable-", "allow-", "generate-"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	for _, s := range []string{"-file", "-path", "-dir", "-stdin", "-command", "-type", "-name", "-url", "-length", "-id", "-fd", "-env", "-helper"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

func (w *walker) secret(v string) {
	v = strings.TrimSpace(v)
	if len(v) < minSecret || strings.HasPrefix(v, "-") || w.secrets[v] {
		return
	}
	if len(w.secrets) >= maxSecrets {
		w.tooManySecrets = true
		return
	}
	w.secrets[v] = true
	w.excerptOf = nil // it may have been computed without this value
}

func (w *walker) userSecret(v string) {
	if _, pw, ok := strings.Cut(v, ":"); ok {
		w.secret(pw)
	}
}

// credentialLetters lists short options whose value is a credential.
//
// valueLetters lists all short options of these tools that take a value.
var valueLetters = map[string]string{"ssh-keygen": "bCDEFfGIJKmMNnOPRrstVWwYZz", "sshpass": "fdepP", "unzip": "dxP", "zip": "bniPt", "curl": curlSpec.short,
	"useradd": "bcdefgGkKpRPsuZ", "usermod": "cdefgGlpRPsuvVwWZ", "groupadd": "gKpRPU", "groupmod": "gnpRPU"}

var credentialLetters = map[string]string{"sshpass": "p", "useradd": "p", "usermod": "p", "groupadd": "p", "groupmod": "p", "ssh-keygen": "N", "unzip": "P", "zip": "P", "curl": "uUbEx"}

// cookies remembers the values in "name=value; name=value".
func (w *walker) cookies(v string) {
	for part := range strings.SplitSeq(v, ";") {
		if _, value, ok := strings.Cut(part, "="); ok {
			w.secret(value)
		}
	}
}

// userinfo remembers the password in "user:password@host", with or without a
// scheme.
func (w *walker) userinfo(v string) {
	if _, rest, ok := strings.Cut(v, "://"); ok {
		v = rest
	}
	v, _, _ = strings.Cut(v, "/")
	if i := strings.LastIndexByte(v, '@'); i > 0 {
		w.userSecret(v[:i])
	}
}

// credentialFormat matches the format of printf that writes a credential.
var credentialFormat = regexp.MustCompile(`(?i)(?:pass(?:word|wd)?|secret|token|key|pw)(?:[_-](?:key|base|value|prod|dev|test))*["']?\s*\]?\s*(?:=>|[=:, ])\s*["']?$`)

var formatVerb = regexp.MustCompile(`%[-+ 0#]*[0-9]*(?:\.[0-9]+)?[a-zA-Z%]`)

// ordinaryWord matches values that are more likely a host or a name.
var ordinaryWord = regexp.MustCompile(`^[a-z.-]*$`)

var substitution = regexp.MustCompile(`(?:^|[^A-Za-z\\])s([^\w\s\\])`)

// replacements looks at the parts of "s/old/new/" one by one. Read as a whole,
// the name of a setting in one part can hide the value in the other.
func (w *walker) replacements(program string) {
	if sanitize.Redact(program) == program {
		return
	}
	seen := map[string]bool{}
	for _, m := range substitution.FindAllStringSubmatch(program, 32) {
		d := m[1]
		if seen[d] || len(seen) == 4 {
			continue
		}
		seen[d] = true
		for i, part := range strings.Split(strings.ReplaceAll(program, `\`+d, "\x00"), d) {
			if i > 256 {
				break
			}
			w.notePatterns(strings.ReplaceAll(part, "\x00", `\`+d))
		}
	}
}

// noteLetters remembers credentials given with a short option.
func (w *walker) noteLetters(name string, args []word) {
	bundled := func(l string) bool {
		return slices.ContainsFunc(args, func(a word) bool {
			return len(a.text) > 1 && a.text[0] == '-' && a.text[1] != '-' && strings.Contains(a.text, l)
		})
	}
	switch {
	case len(args) < 2:
	case name == "wpa_passphrase", (name == "mosquitto_passwd" || name == "htpasswd") && bundled("b"):
		w.secret(args[len(args)-1].text)
	case name == "augtool":
		for i, a := range args[:len(args)-1] {
			if positional.MatchString(a.text[strings.LastIndexByte(a.text, '/')+1:]) {
				w.secret(args[i+1].text)
			}
		}
	case name == "printf":
		if args[0].text == "--" {
			args = args[1:]
		}
		format, from, next := args[0].text, 0, 1
		for _, m := range formatVerb.FindAllStringIndex(format, 1000) {
			if format[m[1]-1] == '%' { // "%%" takes no argument
				continue
			}
			if next == len(args) {
				break
			}
			if v := args[next].text; credentialFormat.MatchString(format[from:m[0]]) && !locates("", v) {
				w.secret(v)
			}
			from, next = m[1], next+1
		}
	case name == "sed" || name == "gsed" || name == "perl" || name == "awk":
		for _, a := range args {
			w.replacements(a.text)
		}
	}
	letters := credentialLetters[name]
	if letters == "" {
		return
	}
	for i, a := range args {
		t := a.text
		if len(t) < 2 || t[0] != '-' || t[1] == '-' {
			continue
		}
		for j := 1; j < len(t); j++ {
			if !strings.Contains(valueLetters[name], t[j:j+1]) {
				continue
			}
			v := t[j+1:]
			if v == "" && i+1 < len(args) {
				v = args[i+1].text
			}
			switch l := t[j : j+1]; {
			case !strings.Contains(letters, l):
			case l == "b":
				w.cookies(v)
			case l == "x":
				w.userinfo(v)
			case name == "curl":
				w.userSecret(v)
			default:
				w.secret(v)
			}
			break
		}
	}
}

// noteSecrets remembers the credentials among the arguments of a command.
func (w *walker) noteSecrets(args []word) {
	for i, a := range args {
		if !a.resolved() && !strings.Contains(a.text, "=") {
			continue
		}
		t := a.text
		opt, val, assigned := strings.Cut(strings.TrimLeft(t, "-"), "=")
		isOpt := strings.HasPrefix(t, "-") && len(t) > 1
		if !assigned && isOpt && i+1 < len(args) && args[i+1].resolved() {
			val = args[i+1].text
		}
		switch {
		case !isOpt && !(assigned && isAssignment(t)):
		case opt == "user" || opt == "proxy-user" || opt == "http-user" || opt == "cert" || opt == "proxy-cert":
			w.userSecret(val)
		case opt == "cookie":
			w.cookies(val)
		case opt == "header":
			if name, v, _ := strings.Cut(val, ":"); strings.EqualFold(name, "cookie") {
				w.cookies(v)
			}
		case strings.HasSuffix(opt, "proxy") || strings.HasPrefix(opt, "socks"):
			w.userinfo(val)
		case !a.resolved() && strings.HasPrefix(val, "$"): // a variable, not a value
		case (sensitiveName(opt) || opt == "pass" || opt == "password") && !locates(opt, val):
			w.secret(val)
		}
		if !isOpt && i+1 < len(args) && len(t) < 128 && args[i+1].resolved() && positional.MatchString(t) && !locates(t, args[i+1].text) {
			w.secret(args[i+1].text)
		}
		w.notePatterns(t)
	}
}

// positional matches the name of a setting whose value is the next argument.
var positional = regexp.MustCompile(`(?i)^(?:[a-z0-9_.-]*[_.-])?(?:password|psk)$`)

// notePatterns remembers what a pattern removes from t, because it must not
// appear anywhere else either.
func (w *walker) notePatterns(t string) {
	red := sanitize.Redact(t)
	if red == t || strings.Count(red, sanitize.Marker) != 1 {
		return
	}
	before, after, _ := strings.Cut(red, sanitize.Marker)
	if !strings.HasPrefix(t, before) || !strings.HasSuffix(t, after) || len(before)+len(after) >= len(t) {
		return
	}
	v := strings.Trim(t[len(before):len(t)-len(after)], `"'`)
	if systemPath.MatchString(v) || ordinaryWord.MatchString(v) {
		return // the place of a credential, or a word that also has other uses
	}
	w.secret(v)
	w.userSecret(v)
	if f := strings.Fields(v); len(f) == 2 { // Authorization: Basic value
		w.secret(f[1])
	}
}

// noteAssignment remembers the literal value of a variable that is named like
// a credential, wherever in the script it is set.
func (u *unit) noteAssignment(a *syntax.Assign) {
	if a.Name != nil && sensitiveName(a.Name.Value) {
		u.noteValues(a)
	}
}

func (u *unit) noteValues(a *syntax.Assign) {
	var words []*syntax.Word
	if a.Value != nil {
		words = append(words, a.Value)
	}
	if a.Array != nil {
		for _, e := range a.Array.Elems {
			if e.Value != nil {
				words = append(words, e.Value)
			}
		}
	}
	for _, x := range words {
		if v := plain(x); v != "" {
			if !locates(a.Name.Value, v) && (sensitiveName(a.Name.Value) || !ordinaryWord.MatchString(v)) {
				u.secrets = append(u.secrets, v)
			}
			continue
		}
		path := true
		var parts, names []string
		syntax.Walk(x, func(n syntax.Node) bool { // literal parts around variables
			switch n := n.(type) {
			case *syntax.Lit:
				parts = append(parts, n.Value)
			case *syntax.SglQuoted:
				parts = append(parts, n.Value)
			case *syntax.ParamExp:
				if n.Param != nil {
					names = append(names, n.Param.Value)
				}
				return false
			case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
				return false
			}
			return true
		})
		for _, p := range parts {
			path = path && (relativePart.MatchString(p) || p == "/")
		}
		if path && len(parts) > 0 {
			continue // "$DIR/token" is a place
		}
		u.secrets = append(u.secrets, parts...)
		for _, n := range names {
			u.tainted[n] = true
		}
	}
}

// followSecrets remembers the values of variables that credentials are made of.
func (u *unit) followSecrets() {
	for range 8 {
		before := len(u.tainted)
		if before == 0 {
			return
		}
		for _, a := range u.assigns {
			if a.Name != nil && u.tainted[a.Name.Value] {
				u.noteValues(a)
			}
		}
		if len(u.tainted) == before {
			return
		}
	}
}

// distinctive reports whether a value is unlikely to be an ordinary word. Only
// such values are removed from names, where a wrong match would hide a target.
func distinctive(v string) bool {
	return strings.ContainsFunc(v, func(r rune) bool { return (r < 'a' || r > 'z') && r != '-' && r != '_' })
}

func wordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// scrub removes remembered secrets from text. Ordinary words are removed only
// where they stand alone.
func (w *walker) scrub(s string, names bool) string {
	if w.ordered == nil || len(w.ordered) != len(w.secrets) {
		// Longer values first: a shorter one can be a part of them.
		w.ordered = slices.SortedFunc(maps.Keys(w.secrets), func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	}
	for _, v := range w.ordered {
		if !strings.Contains(s, v) {
			continue
		}
		if distinctive(v) {
			s = strings.ReplaceAll(s, v, sanitize.Marker)
			continue
		}
		if names {
			continue
		}
		var b strings.Builder
		for {
			i := strings.Index(s, v)
			if i < 0 {
				break
			}
			end := i + len(v)
			alone := (i == 0 || !wordByte(s[i-1])) && (end == len(s) || !wordByte(s[end]))
			b.WriteString(s[:i])
			if alone {
				b.WriteString(sanitize.Marker)
			} else {
				b.WriteString(v)
			}
			s = s[end:]
		}
		s = b.String() + s
	}
	return s
}

// scrubAll applies every secret found anywhere in the script to all evidence,
// because a value can be used before the place that reveals its meaning.
func (w *walker) scrubAll() {
	if len(w.secrets) == 0 && !w.tooManySecrets {
		return
	}
	for i := range w.ev {
		e := &w.ev[i]
		if v := w.scrub(e.Subject.Value, true); v != e.Subject.Value {
			e.Subject.Value = v
			if e.Certainty != evidence.Unresolved {
				e.Certainty, e.Confidence = evidence.Unresolved, evidence.Low
				e.Limitations = append(e.Limitations, "Part of the target looks like a credential and was removed.")
			}
		}
		e.Explanation = w.scrub(e.Explanation, true)
		if e.Excerpt = w.scrub(e.Excerpt, false); w.tooManySecrets && e.Excerpt != "" {
			e.Excerpt = sanitize.Marker // fail closed: not every value is known
		}
		var changed map[string]string
		for k, v := range e.Attributes {
			if s := w.scrub(v, true); s != v {
				if changed == nil {
					changed = maps.Clone(e.Attributes)
				}
				changed[k] = s
			}
		}
		if changed != nil {
			e.Attributes = changed
		}
	}
}
