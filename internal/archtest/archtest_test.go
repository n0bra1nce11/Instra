// Package archtest enforces the dependency rules in docs/ARCHITECTURE.md §3.
package archtest

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// toolingPrefix marks development tools. They may start processes and use the
// network, and must never become part of the shipped program.
const toolingPrefix = "scripts/"

type pkg struct {
	ImportPath string
	Imports    []string
}

func list(t *testing.T, args ...string) []pkg {
	t.Helper()
	out, err := exec.Command("go", append([]string{"list", "-json=ImportPath,Imports"}, args...)...).Output()
	if err != nil {
		t.Fatal(err)
	}
	var all []pkg
	dec := json.NewDecoder(strings.NewReader(string(out)))
	for {
		var p pkg
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			return all
		} else if err != nil {
			t.Fatal(err)
		}
		all = append(all, p)
	}
}

func violations(p pkg) (out []string) {
	name := strings.TrimPrefix(p.ImportPath, mod)
	tooling := strings.HasPrefix(name, toolingPrefix)
	for _, imp := range p.Imports {
		internal, own := strings.CutPrefix(imp, mod)
		if strings.HasPrefix(imp, "mvdan.cc/sh/v3/") && imp != "mvdan.cc/sh/v3/syntax" {
			out = append(out, name+" imports "+imp+": shell evaluation is forbidden")
		}
		if own && strings.HasPrefix(internal, toolingPrefix) {
			out = append(out, name+" imports the development tool "+internal)
		}
		if (imp == "os/exec" || imp == "plugin") && name != "internal/platform" && !tooling {
			out = append(out, name+" imports "+imp)
		}
		if imp == "net/http" && name != "internal/api" && name != "internal/cli" && name != "internal/webui" && !tooling {
			out = append(out, name+" imports net/http")
		}
		if rules, ok := allowed[name]; ok && own && !slices.Contains(rules, internal) {
			out = append(out, name+" must not import "+internal)
		}
	}
	return out
}

func TestImportBoundaries(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range list(t, "../../cmd/...", "../../internal/...", "../../rules/...", "../../scripts/...") {
		seen[strings.TrimPrefix(p.ImportPath, mod)] = true
		for _, v := range violations(p) {
			t.Error(v)
		}
	}
	for name := range allowed {
		if !seen[name] {
			t.Errorf("rule for %s, which does not exist", name)
		}
	}
	// Whatever is linked into the program is held to the rules for products.
	for _, p := range list(t, "-deps", "../../cmd/instra") {
		if name, own := strings.CutPrefix(p.ImportPath, mod); own && strings.HasPrefix(name, toolingPrefix) {
			t.Errorf("the program contains the development tool %s", name)
		}
	}
}

// TestRulesDetectViolations shows that the exemption for tooling does not
// weaken the rules for the program.
func TestRulesDetectViolations(t *testing.T) {
	for _, c := range []struct {
		name, imp string
		bad       bool
	}{
		{"internal/analyzer", "os/exec", true},
		{"internal/analyzer", "net/http", true},
		{"internal/packages", "os/exec", true},
		{"cmd/instra", "os/exec", true},
		{"internal/app", "plugin", true},
		{"internal/app", "mvdan.cc/sh/v3/interp", true},
		{"scripts/bench", "mvdan.cc/sh/v3/interp", true},
		{"internal/correlation", mod + "internal/platform", true},
		{"internal/cli", mod + "scripts/bench", true},
		{"internal/platform", "os/exec", false},
		{"scripts/bench", "os/exec", false},
	} {
		if got := len(violations(pkg{mod + c.name, []string{c.imp}})) > 0; got != c.bad {
			t.Errorf("%s importing %s: violation %t, want %t", c.name, c.imp, got, c.bad)
		}
	}
}

// processCall finds ways to start a program that do not need os/exec.
var processCall = regexp.MustCompile(`\b(os\.StartProcess|syscall\.(Exec|ForkExec|StartProcess)|unix\.Exec)\b`)

// TestPipelineCannotHideFailures keeps caching, build tags, skipped tests and
// CI settings from hiding a failing test.
func TestPipelineCannotHideFailures(t *testing.T) {
	const root = "../.."
	tags := map[string]bool{ // files that need a build tag, with a reason
		"internal/platform/hostread_test.go":       true, // reads the real host; run by hand
		"internal/analyzer/audit_findings_test.go": true, // open findings; ends when they are fixed
		"internal/cli/root_isolated.go":            true, // test build of the program
		"internal/cli/root_release.go":             true,
	}
	skips := map[string]bool{ // tests that depend on the machine
		"internal/platform/platform_test.go": true, "internal/cli/commands_test.go": true,
		"internal/packages/packages_test.go": true, "internal/snapshot/snapshot_test.go": true,
	}
	for _, dir := range []string{"cmd", "internal", "rules", "scripts"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || !strings.HasSuffix(p, ".go") {
				return err
			}
			name, _ := filepath.Rel(root, p)
			raw, err := os.ReadFile(p)
			src := string(raw)
			if strings.HasPrefix(src, "//go:build") != tags[name] || strings.Contains(src, "\n//go:build") {
				t.Errorf("%s: unexpected build constraint", name)
			}
			if name == "internal/archtest/archtest_test.go" {
				return err
			}
			if strings.HasSuffix(p, "_test.go") && strings.Contains(src, ".Skip(") && !skips[name] {
				t.Errorf("%s skips a test", name)
			}
			if !strings.HasPrefix(name, toolingPrefix) && !strings.HasSuffix(p, "_test.go") && processCall.MatchString(src) {
				t.Errorf("%s starts a process", name)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	n := 0
	for _, name := range []string{"Makefile", "scripts/fuzz.sh", "scripts/bench.sh", "scripts/smoke.sh", "scripts/package.sh", ".github/workflows/ci.yml"} {
		for line := range strings.Lines(read(name)) {
			if strings.Contains(line, "go test") {
				n++
				if !strings.Contains(line, "-count=1") && !strings.Contains(line, "-fuzz ") { // fuzzing is never cached
					t.Errorf("%s uses cached results: %s", name, strings.TrimSpace(line))
				}
			}
			if t2 := strings.TrimSpace(line); strings.HasPrefix(t2, "-go ") || strings.HasPrefix(t2, "-$(MAKE)") || strings.Contains(t2, "|| true") && strings.Contains(t2, "test") {
				t.Errorf("%s ignores a failure: %s", name, t2)
			}
		}
	}
	if n < 3 {
		t.Errorf("found only %d test commands", n)
	}
	if !regexp.MustCompile(`(?m)-j4 --output-sync=target .*\btest race\b`).MatchString(read("Makefile")) {
		t.Error("make check does not run both test targets")
	}
	ci := read(".github/workflows/ci.yml")
	for _, step := range []string{"make check", "make audit", "make release", "make smoke", "npm run e2e"} {
		if !strings.Contains(ci, step) {
			t.Errorf("CI does not run %s", step)
		}
	}
	for _, bad := range []string{"continue-on-error", "paths-ignore", "if: false"} {
		if strings.Contains(ci, bad) {
			t.Errorf("CI contains %s", bad)
		}
	}
}
