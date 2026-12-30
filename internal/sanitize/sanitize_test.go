package sanitize

import (
	"strings"
	"testing"
)

func TestTerminalRemovesControls(t *testing.T) {
	in := "a\x1b[31mred\rb\u009bc\u202Ed\u2066e\x00\u200Bf"
	out := Terminal(in)
	for _, bad := range []string{"\x1b", "\r", "\u009b", "\u202E", "\u2066", "\x00", "\u200B"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q survived in %q", bad, out)
		}
	}
	if !strings.Contains(out, `\x1b`) || !strings.Contains(out, `\u202e`) {
		t.Errorf("controls should be visible: %q", out)
	}
	if got := Terminal("naïve 日本 file.txt"); got != "naïve 日本 file.txt" {
		t.Errorf("ordinary text changed: %q", got)
	}
	if got := Terminal("bad\xffbyte"); got != `bad\xffbyte` {
		t.Errorf("invalid UTF-8: %q", got)
	}
}

func TestRedact(t *testing.T) {
	secret := "s3cr3tValue99"
	for _, in := range []string{
		"curl https://user:" + secret + "@example.test/x",
		"curl -H 'Authorization: Bearer " + secret + "' x",
		"mysql --password " + secret,
		"mysql --password=" + secret,
		"API_KEY=" + secret + " ./run",
		`export DB_PASSWORD="` + secret + `"`,
		"wget 'https://e.test/a?x=1&token=" + secret + "&y=2'",
		"-----BEGIN RSA PRIVATE KEY-----\n" + secret + "\n-----END RSA PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----\n" + secret,
		"curl -u admin:" + secret + " https://e.test",
		"x-api-key: " + secret,
		"echo ghp_" + strings.Repeat("a1B2", 9),
		"echo AKIAABCDEFGHIJKLMNOP",
	} {
		out := Redact(in)
		if strings.Contains(out, secret) || strings.Contains(out, "a1B2a1B2") || strings.Contains(out, "AKIAABCD") {
			t.Errorf("secret survived: %q", out)
		}
		if !strings.Contains(out, Marker) {
			t.Errorf("no marker: %q", out)
		}
	}
	for _, in := range []string{"PATH=/usr/bin:/bin", "cp a /etc/passwd", "apt-get install -y keyutils", "https://example.test/a?b=1", "install -m 0644 token.conf /etc/app"} {
		if out := Redact(in); out != in {
			t.Errorf("harmless text changed: %q -> %q", in, out)
		}
	}
}

func TestRedactFurtherFormats(t *testing.T) {
	const s = "hunter2abc"
	for _, in := range []string{
		`curl -d '{"user":"bob","password":"` + s + `"}' x`, `{\"token\": \"` + s + `\"}`, "password: " + s, "  api_key: '" + s + "'",
		"mysql -uroot -p" + s + " db", "mysqldump -p" + s, "sshpass -p " + s + " ssh h", "sshpass -p" + s + " ssh h", "docker login -u bob -p " + s, "useradd -m -p " + s + " bob", "usermod -p '" + s + "' bob",
		"curl --proxy-user bob:" + s + " x", "curl --oauth2-bearer " + s + " x", "wget --http-password " + s, "X-Vault-Token: " + s, "apikey: " + s, "X-Auth-Key: " + s,
		"MYSQL_PWD=" + s, "ENCRYPTION_KEY=" + s, "export AWS_SECRET_ACCESS_KEY=" + s, "https://hooks.slack.com/services/T000/B000/" + s, "sk_live_" + s + s, "rk_test_" + s + s,
		"-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + s + "\n-----END PGP PRIVATE KEY BLOCK-----", "Authorization: ApiKey " + s, "curl -H 'Authorization: Custom a=1, b=" + s + "' x", "https://bob:hun@" + s + "@x.test/a@b",
		"machine h.test login bob password " + s, "machine h.test\n  login bob\n  password " + s,
	} {
		if out := Redact(in); strings.Contains(out, s) || !strings.Contains(out, Marker) {
			t.Errorf("%q -> %q", in, out)
		}
	}
	for _, in := range []string{"mkdir -p /opt/app", "cp -p a b", "ssh -p 22 host", "docker run -p 80:80 x", "tar -xpf a", "KEYRING=/usr/share/keyrings/a.gpg", "gpg --keyserver hkps://keys.example.test", "https://e.test/@scope/pkg", "https://e.test/a@b", "bash setup.sh -p password",
		"echo 'enter password: '", "signed-by=/etc/apt/keyrings/a.gpg", "MONKEY=banana", "useradd --system -m demo", "echo change the password of demo", "password demo"} {
		if out := Redact(in); out != in {
			t.Errorf("harmless text changed: %q -> %q", in, out)
		}
	}
}

func TestRedactIsIdempotent(t *testing.T) {
	once := Redact("API_KEY=abcdefgh curl https://u:p4ss@h/")
	if Redact(once) != once {
		t.Fatalf("%q -> %q", once, Redact(once))
	}
}

func TestPathRoundTrip(t *testing.T) {
	for _, p := range []string{"/a/b", "/a\nb", `/a\b`, `/a\x41`, "/\xff\xfe", "/é", "/\u202Etxt", "/\x1b[2J", "/ space "} {
		enc := EncodePath([]byte(p))
		if enc != Terminal(enc) {
			t.Errorf("encoded path not display safe: %q", enc)
		}
		dec, err := DecodePath(enc)
		if err != nil || string(dec) != p {
			t.Errorf("%q -> %q -> %q (%v)", p, enc, dec, err)
		}
	}
	if _, err := DecodePath(`/a\q`); err == nil {
		t.Error("bad escape accepted")
	}
}

func TestMarkdownInert(t *testing.T) {
	out := Markdown("[x](http://e) <b> ![i](u) `c` | a\nb # *z* _q_")
	for _, bad := range []string{"](", "<b>", "![", "\n"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q survived in %q", bad, out)
		}
	}
}

func TestClip(t *testing.T) {
	if got := Clip(strings.Repeat("é", 400), 512); len(got) > 520 || !strings.HasSuffix(got, "…") {
		t.Fatalf("bad clip, %d bytes", len(got))
	}
}
