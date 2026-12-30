package cli

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

// A file that appears while the report is written must survive.
func TestReportNeverReplacesAFileThatAppears(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.html")
	err := writePrivate(p, false, func(w io.Writer) error { return os.WriteFile(p, []byte("mine"), 0o600) })
	if b, _ := os.ReadFile(p); err == nil || string(b) != "mine" {
		t.Errorf("%v, %q", err, b)
	}
}
