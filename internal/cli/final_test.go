package cli

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestNullDeviceIsNoTerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// A duplicate, because two files must never own the same descriptor: the
	// garbage collector would close it again when something else uses it.
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	in := os.NewFile(uintptr(fd), "/dev/stdin")
	defer in.Close()
	if isTerminal(in) {
		t.Error("/dev/null was taken for a terminal")
	}
}

func TestScopeJSONIsRedacted(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	code, out, errs := run(t, "snapshot", "scope", "--json", "--component", "filesystem", "--root", "/nonexistent/password=hunter2hunter2", "--state-dir", t.TempDir()+"/s")
	if code != 0 || strings.Contains(out, "hunter2") || !strings.Contains(out, "[redacted]") {
		t.Errorf("%d %s %s", code, out, errs)
	}
}
