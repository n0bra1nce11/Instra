package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Regression tests for the findings of review gate C.

func TestStalledBodyOfRefusedRequestEnds(t *testing.T) {
	old := bodyWait
	bodyWait = 100 * time.Millisecond
	defer func() { bodyWait = old }()
	c := newClient(t, nil)
	addr := strings.TrimPrefix(c.http.URL, "http://")
	for name, head := range map[string]string{
		"421": "POST /api/v1/session HTTP/1.1\r\nHost: evil.test\r\n",
		"403": "POST /api/v1/session HTTP/1.1\r\nHost: " + addr + "\r\nOrigin: http://evil.test\r\n",
		"401": "POST /api/v1/snapshots HTTP/1.1\r\nHost: " + addr + "\r\nOrigin: " + c.http.URL + "\r\n",
		"404": "POST /api/v1/none HTTP/1.1\r\nHost: " + addr + "\r\nOrigin: " + c.http.URL + "\r\n",
		"405": "POST /x HTTP/1.1\r\nHost: " + addr + "\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			fmt.Fprint(conn, head+"Content-Length: 1000\r\n\r\nx")
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			b, err := io.ReadAll(conn) // ends only when the server closes
			if err != nil || !strings.Contains(string(b), " "+name+" ") {
				t.Errorf("%v %q", err, b)
			}
		})
	}
}

func TestPanicEndsOnlyTheJob(t *testing.T) {
	var log strings.Builder
	j := newJobs(slog.New(slog.NewTextHandler(&log, nil)))
	release, err := j.reserve("comparison")
	if err != nil {
		t.Fatal(err)
	}
	v, err := j.start(httptest.NewRequest("POST", "/", nil), "comparison", "x", release, func(context.Context, func(string, int)) (map[string]any, error) {
		panic("ARTIFACT TEXT")
	})
	if err != nil {
		t.Fatal(err)
	}
	j.wg.Wait()
	if v, _ = j.get(v.ID, false); v.State != "failed" || v.Error.Code != "internal" {
		t.Errorf("%+v", v)
	}
	if _, err := j.reserve("comparison"); err != nil {
		t.Error("the slot was not released")
	}
	if strings.Contains(log.String(), "ARTIFACT TEXT") || !strings.Contains(log.String(), "gatec_test.go") {
		t.Errorf("log: %s", log.String())
	}
}

func TestHashTargetsCanBeDeclined(t *testing.T) {
	c := newClient(t, nil)
	c.app.Config.Snapshot.HashTargets = true
	for body, want := range map[string]bool{`{}`: true, `{"hash_targets":false}`: false, `{"hash_targets":true}`: true} {
		q := c.request("POST", "/api/v1/snapshots/scope", []byte(body))
		q.Header.Set("Content-Type", "application/json")
		got, _ := c.send(q).want(200, "").json()["scope"].(map[string]any)["hash_targets"].(bool)
		if got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

func TestEvidenceSearchCoversSourceAndExplanation(t *testing.T) {
	c := newClient(t, nil)
	id := c.inspect("find.me.sh", "true\nsudo cp a /etc/x\n")
	for q, some := range map[string]bool{"find.me.sh": true, "find.me.sh:2": true, "could": true, "/ETC/X": true, "find.me.sh:9": false, "nothing-like-this": false} {
		if n := c.get("assessments/" + id + "/evidence?q=" + q)["total"].(float64); (n > 0) != some {
			t.Errorf("%s: %v matches", q, n)
		}
	}
}

func TestClientChoosesJobID(t *testing.T) {
	c := newClient(t, make(chan struct{}))
	const id = "0123456789abcdef-tab"
	c.do("POST", "/api/v1/snapshots?job=short", map[string]any{"name": "a"}).want(400, "invalid_request")
	if got := c.do("POST", "/api/v1/snapshots?job="+id, map[string]any{"name": "a"}).want(202, "").json()["id"]; got != id {
		t.Errorf("%v", got)
	}
	c.do("DELETE", "/api/v1/jobs/"+id, nil).want(204, "")
	if j := c.wait(id); j["state"] != "cancelled" {
		t.Errorf("%v", j)
	}
	c.do("POST", "/api/v1/snapshots?job="+id, map[string]any{"name": "a"}).want(400, "invalid_request")
}

func TestDeletionIsLimitedToWhatWasShown(t *testing.T) {
	c := newClient(t, nil)
	for range 3 {
		c.inspect("a.sh", "true\n")
	}
	shown := c.do("POST", "/api/v1/assessments/prune", map[string]any{"keep_last": 2, "dry_run": true}).want(200, "").json()["deleted"]
	c.inspect("later.sh", "true\n") // pushes assessment-002 out of the newest two
	c.do("POST", "/api/v1/assessments/prune", map[string]any{"keep_last": 2, "confirm": true}).want(400, "confirmation_required")
	c.do("POST", "/api/v1/assessments/prune", map[string]any{"keep_last": 2, "confirm": true, "ids": shown}).want(200, "")
	c.get("assessments/assessment-002")
	c.do("GET", "/api/v1/assessments/assessment-001", nil).want(404, "not_found")
}

func TestCookieNameHasThePort(t *testing.T) {
	c := newClient(t, nil)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(c.http.URL, "http://"))
	if !strings.HasPrefix(c.cookie, "instra_session_"+port+"=") {
		t.Error(c.cookie)
	}
}

func TestArtifactKindLeavesOutComparisons(t *testing.T) {
	c := newClient(t, nil)
	c.inspect("a.sh", "true\n")
	for _, n := range []string{"x", "y"} {
		c.job("snapshots", map[string]any{"name": n})
	}
	c.job("comparisons", map[string]any{"before": "x", "after": "y"})
	if l := c.get("assessments?kind=artifact")["assessments"].([]any); len(l) != 1 || l[0].(map[string]any)["kind"] != "script" {
		t.Errorf("%v", l)
	}
}
