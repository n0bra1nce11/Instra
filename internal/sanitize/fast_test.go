package sanitize

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// redactPlain applies every pattern without the literal check.
func redactPlain(s string) string {
	s = substitutions(s)
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

var fragments = strings.Split("-----BEGIN |RSA PRIVATE KEY-----|-----END PRIVATE KEY-----|PRIVATE KEY BLOCK|https://|user:pw@h|hooks.slack.com/services/|Discord.com/api/webhooks/|DISCORDAPP.COM/api/webhooks/|Authorization: |PROXY-Authorization:|X-Vault-Token: |x-a-auth:|?sig=|&key=|&auth=|?signature=|--password |--Token=|-passphrase |--oauth2-BEARER |PASSWORD=|my_token=|API_KEY=|apikey=|A_PWD=|b_psk=|c_pass=|\"credential\": |passwd: |access-key:|-u |-u|-U |--user |--proxy-user |--user=|a:b|mysql |mysqldump |sshpass |docker login |az login |useradd | -p| -p | -p=|ghp_|github_pat_|glpat-|AKIA|xoxb-|sk_live_|rk_test_|sk-|eyJ|abcdefghijklmnopqrstuvwxyz0123456789|ABCDEFGHIJKLMNOP|.|_|-| |\n|\"|'|\\|/|=|:|;|ſecret=|toKen=|é|/usr/share/x.txt|s/|s'NAME' => '|', '|[redacted]", "|")

func TestLiteralCheckChangesNothing(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	changed := 0
	for range 40_000 {
		var b strings.Builder
		for range 1 + r.IntN(7) {
			b.WriteString(fragments[r.IntN(len(fragments))])
		}
		in := b.String()
		want := redactPlain(in)
		if got := Redact(in); got != want {
			t.Fatalf("Redact(%q) = %q, without the check %q", in, got, want)
		}
		if want != in {
			changed++
		}
	}
	if changed < 10_000 {
		t.Fatalf("only %d inputs contained a secret; the test is too weak", changed)
	}
}

func FuzzRedact(f *testing.F) {
	for _, s := range fragments {
		f.Add(s + "secret1234")
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := Redact(s), redactPlain(s); got != want {
			t.Fatalf("Redact(%q) = %q, without the check %q", s, got, want)
		}
	})
}
