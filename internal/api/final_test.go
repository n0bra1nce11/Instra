package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression tests for the findings of the final review.

func TestSecretInDirectoryNameStaysPrivate(t *testing.T) {
	c := newClient(t, nil)
	const secret = "hunter2hunter2"
	for _, d := range []string{"password=" + secret, "tree/token=" + secret} {
		if err := os.MkdirAll(filepath.Join(c.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	denied := filepath.Join(c.root, "password="+secret)
	if err := os.Chmod(denied, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(denied, 0o700) })
	scope := map[string]any{"roots": []string{c.root, "/nonexistent/api_key=" + secret}, "exclude": []string{c.root + "/tree/token=" + secret}}
	out := []string{c.do("POST", "/api/v1/snapshots/scope", scope).want(200, "").body}
	for _, n := range []string{"a", "b"} {
		scope["name"] = n
		if j := c.job("snapshots", scope); j["state"] != "succeeded" {
			t.Fatalf("%v", j)
		}
	}
	id := c.job("comparisons", map[string]any{"before": "a", "after": "b"})["result"].(map[string]any)["id"].(string)
	stored, err := c.app.Store.Assessment(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(stored)
	out = append(out, string(doc), c.do("GET", "/api/v1/snapshots/a", nil).body, c.do("GET", "/api/v1/snapshots/a/items?component=filesystem", nil).body, c.do("GET", "/api/v1/assessments/"+id, nil).body)
	for _, f := range []string{"json", "html", "markdown"} {
		out = append(out, c.do("GET", "/api/v1/reports/"+id+"?format="+f, nil).want(200, "").body)
	}
	for i, s := range out {
		if strings.Contains(s, secret) {
			t.Errorf("output %d contains the secret", i)
		}
	}
	if !strings.Contains(out[2], "password=[redacted]") {
		t.Error("the unread directory is no longer reported")
	}
	if n := stored.Comparison.Changes; len(n) != 0 {
		t.Errorf("redaction changed the comparison: %v", n)
	}
}

func TestComparisonAgainstComparisonIsAUserMistake(t *testing.T) {
	c := newClient(t, nil)
	for _, n := range []string{"a", "b"} {
		c.job("snapshots", map[string]any{"name": n})
	}
	id := c.job("comparisons", map[string]any{"before": "a", "after": "b"})["result"].(map[string]any)["id"]
	j := c.job("comparisons", map[string]any{"before": "a", "after": "b", "against": id})
	if e, _ := j["error"].(map[string]any); e["code"] != "invalid_request" {
		t.Errorf("%v", j)
	}
}
