package pathinfo

import (
	"strings"
	"testing"
)

func TestSpecialMode(t *testing.T) {
	for mode, want := range map[string]string{"a=rwx": "world-writable", "ugo+rwx": "world-writable", "go+w": "world-writable", "o=rw": "world-writable", "777": "world-writable", "0666": "world-writable",
		"5755": "setuid", "3775": "setgid", "4755": "setuid", "2755": "setgid", "6755": "setuid, setgid", "u=rwxs": "setuid", "u+rwx,g+s": "setgid", "o-w,u+s": "setuid", "+s": "setuid, setgid", "1777": "world-writable",
		"755": "", "+x": "", "+w": "", "a+rx": "", "o-w": "", "u+w": "", "u-s": "", "g=u": "", "+X": "", "": "", "$M": "", "99": ""} {
		if got := strings.Join(SpecialMode(mode), ", "); got != want {
			t.Errorf("%q: %q, want %q", mode, got, want)
		}
	}
}

func TestApplyMode(t *testing.T) {
	for _, c := range []struct {
		mode, before string
		want         uint32
		ok           bool
	}{{"755", "", 0o755, true}, {"u+x", "0644", 0o744, true}, {"+x", "0644", 0o755, true}, {"go-rwx", "0755", 0o700, true}, {"a=r", "4755", 0o444, true}, {"u+x", "", 0, false}, {"g=u", "0644", 0, false}, {"a+X", "0644", 0, false}} {
		if got, ok := ApplyMode(c.mode, c.before); ok != c.ok || ok && got != c.want {
			t.Errorf("%s on %s: %o %v", c.mode, c.before, got, ok)
		}
	}
}
