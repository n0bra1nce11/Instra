package analyzer

import (
	"maps"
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

var secretParts = []string{"SECRET", "TOKEN", "PASSWORD", "PASSWD", "PASSPHRASE", "API_KEY", "APIKEY", "ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL", "BEARER"}

var secretEndings = []string{"PASS", "PWD", "PSK", "AUTH", "APIKEY", "AUTH_KEY", "SIGNING_KEY", "ENCRYPTION_KEY"}

func sensitiveName(n string) bool {
	n = strings.ToUpper(strings.ReplaceAll(n, "-", "_"))
	for _, s := range secretParts {
		if strings.Contains(n, s) {
			return true
		}
	}
	for _, s := range secretEndings {
		if n == s && s != "PWD" && s != "AUTH" || strings.HasSuffix(n, "_"+s) {
			return true
		}
	}
	return false
}

// locates reports whether a sensitive-looking name holds the place of a secret
// instead of the secret itself.
func locates(name, value string) bool {
	return strings.HasPrefix(value, "/") || strings.HasPrefix(value, "~") || strings.HasPrefix(value, "$") || notSecret(name)
}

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
var credentialLetters = map[string]string{"sshpass": "p", "useradd": "p", "usermod": "p", "groupadd": "p", "groupmod": "p", "unzip": "P", "zip": "P", "curl": "uU"}

// noteLetters remembers credentials given with a short option.
func (w *walker) noteLetters(name string, args []word) {
	letters := credentialLetters[name]
	if letters == "" {
		return
	}
	for i, a := range args {
		if t := a.text; len(t) > 1 && t[0] == '-' && strings.Contains(letters, t[1:2]) {
			v := t[2:]
			if v == "" && i+1 < len(args) {
				v = args[i+1].text
			}
			if name == "curl" {
				w.userSecret(v)
			} else {
				w.secret(v)
			}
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
		case opt == "user" || opt == "proxy-user" || opt == "http-user":
			w.userSecret(val)
		case (sensitiveName(opt) || opt == "pass" || opt == "password") && !locates(opt, val):
			w.secret(val)
		}
		// Whatever a pattern removes from this argument must not appear alone.
		if red := sanitize.Redact(t); red != t && strings.Count(red, sanitize.Marker) == 1 {
			before, after, _ := strings.Cut(red, sanitize.Marker)
			if strings.HasPrefix(t, before) && strings.HasSuffix(t, after) && len(before)+len(after) < len(t) {
				v := strings.Trim(t[len(before):len(t)-len(after)], `"'`)
				w.secret(v)
				w.userSecret(v)
				if f := strings.Fields(v); len(f) == 2 { // Authorization: Basic value
					w.secret(f[1])
				}
			}
		}
	}
}

// noteAssignment remembers the literal value of a variable that is named like
// a credential, wherever in the script it is set.
func (u *unit) noteAssignment(a *syntax.Assign) {
	if a.Name == nil || !sensitiveName(a.Name.Value) {
		return
	}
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
			if !locates(a.Name.Value, v) {
				u.secrets = append(u.secrets, v)
			}
			continue
		}
		syntax.Walk(x, func(n syntax.Node) bool { // literal parts around variables
			switch n := n.(type) {
			case *syntax.Lit:
				u.secrets = append(u.secrets, n.Value)
			case *syntax.SglQuoted:
				u.secrets = append(u.secrets, n.Value)
			case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
				return false
			}
			return true
		})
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
	for v := range w.secrets {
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
