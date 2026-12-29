// Package archtest enforces the dependency rules in docs/ARCHITECTURE.md §3.
package archtest

import (
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const mod = "github.com/n0bra1nce11/instra/"

// allowed lists the internal packages each analysis package may import.
var allowed = map[string][]string{
	"internal/evidence":    {},
	"internal/sanitize":    {},
	"internal/version":     {},
	"internal/pathinfo":    {},
	"internal/platform":    {"internal/sanitize"},
	"internal/analyzer":    {"internal/evidence", "internal/sanitize", "internal/pathinfo"},
	"internal/packages":    {"internal/evidence", "internal/sanitize", "internal/pathinfo", "internal/analyzer"},
	"internal/snapshot":    {"internal/sanitize", "internal/platform"},
	"internal/diff":        {"internal/evidence", "internal/sanitize", "internal/pathinfo", "internal/snapshot"},
	"internal/correlation": {"internal/evidence", "internal/sanitize", "internal/pathinfo", "internal/snapshot", "internal/diff"},
	"internal/auth":        {},
	"internal/webui":       {},
	"internal/config":      {},
	"internal/assessment":  {"internal/analyzer", "internal/evidence", "internal/packages", "internal/rules", "internal/snapshot"},
	"internal/storage":     {"internal/assessment", "internal/diff", "internal/evidence", "internal/rules", "internal/sanitize", "internal/snapshot"},
	"internal/report":      {"internal/assessment", "internal/correlation", "internal/diff", "internal/evidence", "internal/rules", "internal/sanitize", "internal/snapshot", "internal/version"},
	"internal/rules":       {"internal/evidence", "internal/sanitize", "internal/pathinfo", "rules"},
}

func TestImportBoundaries(t *testing.T) {
	out, err := exec.Command("go", "list", "-json=ImportPath,Imports", "../../...").Output()
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for {
		var p struct {
			ImportPath string
			Imports    []string
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(p.ImportPath, mod)
		for _, imp := range p.Imports {
			if strings.HasPrefix(imp, "mvdan.cc/sh/v3/") && imp != "mvdan.cc/sh/v3/syntax" {
				t.Errorf("%s imports %s: shell evaluation is forbidden", name, imp)
			}
			if imp == "os/exec" && name != "internal/platform" {
				t.Errorf("%s imports os/exec", name)
			}
			if imp == "net/http" && name != "internal/api" && name != "internal/cli" && name != "internal/webui" {
				t.Errorf("%s imports net/http", name)
			}
			if rules, ok := allowed[name]; ok && strings.HasPrefix(imp, mod) && !slices.Contains(rules, strings.TrimPrefix(imp, mod)) {
				t.Errorf("%s must not import %s", name, imp)
			}
		}
	}
}
