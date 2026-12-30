package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Execute(context.Background(), args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersionCommand(t *testing.T) {
	code, out, _ := run(t, "version", "--json")
	var v struct{ Version, Commit, Go string }
	if err := json.Unmarshal([]byte(out), &v); err != nil || code != 0 {
		t.Fatalf("code %d, err %v, out %q", code, err, out)
	}
	if v.Version == "" || v.Commit == "" || !strings.HasPrefix(v.Go, "go") {
		t.Fatalf("incomplete: %+v", v)
	}
}

func TestUnknownCommandExit2(t *testing.T) {
	for _, args := range [][]string{{"nonsense"}, {"version", "--nope"}, {"version", "extra"}} {
		if code, out, errb := run(t, args...); code != ExitUsage || out != "" || errb == "" {
			t.Errorf("%v: code %d out %q err %q", args, code, out, errb)
		}
	}
}
