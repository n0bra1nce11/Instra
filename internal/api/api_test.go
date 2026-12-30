package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/n0bra1nce11/instra/internal/app"
	"github.com/n0bra1nce11/instra/internal/auth"
	"github.com/n0bra1nce11/instra/internal/config"
	"github.com/n0bra1nce11/instra/internal/packages/debtest"
	"github.com/n0bra1nce11/instra/internal/platform"
	"github.com/n0bra1nce11/instra/internal/storage"
)

type fixtureHost struct {
	home  string
	block chan struct{} // makes package collection wait
}

func (h fixtureHost) Identity() (platform.Identity, error) {
	return platform.Identity{HostID: "h", Hostname: "secret-host", OS: "Fixture Linux", UID: os.Geteuid(), Home: h.home}, nil
}
func (fixtureHost) RootAliases() map[string]string { return nil }
func (h fixtureHost) Packages(ctx context.Context) ([]platform.DpkgPackage, int, error) {
	if h.block != nil {
		select {
		case <-h.block:
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	return []platform.DpkgPackage{{Name: "p", Version: "1", Architecture: "all", Status: "install ok installed"}}, 0, nil
}
func (fixtureHost) Units(context.Context, bool) ([]platform.Unit, error) { return nil, nil }
func (fixtureHost) Sockets(context.Context) ([]platform.Socket, int, error) {
	return []platform.Socket{{Protocol: "tcp", Address: netip.MustParseAddr("127.0.0.1"), Port: 1}}, 0, nil
}
func (fixtureHost) EphemeralPorts() (int, int) { return 32768, 60999 }

type client struct {
	t           *testing.T
	srv         *Server
	http        *httptest.Server
	app         *app.App
	cookie, key string
	token       string
	root, state string
	log         *bytes.Buffer
}

func newClient(t *testing.T, block chan struct{}) *client {
	t.Helper()
	d := t.TempDir()
	c := &client{t: t, root: filepath.Join(d, "root"), state: filepath.Join(d, "state"), log: &bytes.Buffer{}}
	if err := os.Mkdir(c.root, 0o755); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(context.Background(), c.state, storage.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Snapshot.Roots, cfg.Snapshot.Components = []string{c.root}, []string{"filesystem", "packages"}
	log := slog.New(slog.NewTextHandler(c.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if c.app, err = app.New(cfg, store, fixtureHost{filepath.Join(d, "home"), block}, log); err != nil {
		t.Fatal(err)
	}
	m := auth.New(time.Hour)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{"index.html": {Data: []byte("<!doctype html>app")}, "assets/a.js": {Data: []byte("1")}}
	if c.srv, err = New(c.app, m, Options{Address: l.Addr().String(), Files: files, Log: log}); err != nil {
		t.Fatal(err)
	}
	c.http = httptest.NewUnstartedServer(c.srv.Handler())
	c.http.Listener.Close()
	c.http.Listener = l
	c.http.Start()
	t.Cleanup(func() { c.http.Close(); c.srv.Close(); store.Close() })
	c.token = m.Issue()
	r := c.do("POST", "/api/v1/session", map[string]string{"token": c.token})
	if r.code != 200 {
		t.Fatalf("sign-in: %d %s", r.code, r.body)
	}
	c.key = r.json()["key"].(string)
	c.cookie = r.header.Get("Set-Cookie")
	for _, want := range []string{"HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(c.cookie, want) {
			t.Errorf("cookie lacks %s: %s", want, c.cookie)
		}
	}
	c.cookie, _, _ = strings.Cut(c.cookie, ";")
	return c
}

type reply struct {
	t      *testing.T
	code   int
	header http.Header
	body   string
}

func (r reply) json() map[string]any {
	r.t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(r.body), &m); err != nil {
		r.t.Fatalf("%v: %s", err, r.body)
	}
	return m
}

func (r reply) want(code int, errCode string) reply {
	r.t.Helper()
	if r.code != code {
		r.t.Errorf("status %d, want %d: %s", r.code, code, r.body)
	} else if errCode != "" {
		e, _ := r.json()["error"].(map[string]any)
		if e["code"] != errCode || e["message"] == "" {
			r.t.Errorf("error %v, want %s", e, errCode)
		}
	}
	return r
}

func (c *client) request(method, path string, body any) *http.Request {
	c.t.Helper()
	var r io.Reader
	contentType := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		r, contentType = bytes.NewReader(b), "application/octet-stream"
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			c.t.Fatal(err)
		}
		r, contentType = bytes.NewReader(raw), "application/json"
	}
	q, err := http.NewRequest(method, c.http.URL+path, r)
	if err != nil {
		c.t.Fatal(err)
	}
	if contentType != "" {
		q.Header.Set("Content-Type", contentType)
	}
	if method != "GET" {
		q.Header.Set("Origin", c.http.URL)
	}
	if c.cookie != "" {
		q.Header.Set("Cookie", c.cookie)
		q.Header.Set(KeyHeader, c.key)
	}
	return q
}

func (c *client) send(q *http.Request) reply {
	c.t.Helper()
	res, err := http.DefaultTransport.RoundTrip(q)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return reply{c.t, res.StatusCode, res.Header, string(b)}
}

func (c *client) do(method, path string, body any) reply {
	c.t.Helper()
	return c.send(c.request(method, "/"+strings.TrimPrefix(path, "/"), body))
}

func (c *client) get(path string) map[string]any {
	c.t.Helper()
	return c.do("GET", "/api/v1/"+path, nil).want(200, "").json()
}

// job starts work and waits for its end.
func (c *client) job(path string, body any) map[string]any {
	c.t.Helper()
	id := c.do("POST", "/api/v1/"+path, body).want(202, "").json()["id"].(string)
	return c.wait(id)
}

func (c *client) wait(id string) map[string]any {
	c.t.Helper()
	for range 500 {
		if j := c.get("jobs/" + id); j["state"] != "running" {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.t.Fatal("job did not finish")
	return nil
}

func (c *client) inspect(name, body string) string {
	c.t.Helper()
	j := c.job("inspections?name="+name, []byte(body))
	if j["state"] != "succeeded" {
		c.t.Fatalf("%v", j)
	}
	return j["result"].(map[string]any)["id"].(string)
}

func uploadCount(t *testing.T, state string) (n int) {
	t.Helper()
	err := filepath.WalkDir(filepath.Join(state, "uploads"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() != "lock" {
			n++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEveryDataRouteRequiresSession(t *testing.T) {
	c := newClient(t, nil)
	n := 0
	for _, r := range c.srv.routes() {
		if r.public {
			continue
		}
		n++
		method, path, _ := strings.Cut(r.pattern, " ")
		path = strings.NewReplacer("{id}", "assessment-001").Replace(path)
		for name, strip := range map[string][]string{"nothing": {"Cookie", KeyHeader}, "cookie alone": {KeyHeader}, "key alone": {"Cookie"}} {
			q := c.request(method, path, map[string]string{})
			for _, h := range strip {
				q.Header.Del(h)
			}
			if r := c.send(q); r.code != 401 {
				t.Errorf("%s %s with %s: %d", method, path, name, r.code)
			}
		}
	}
	if n < 20 {
		t.Errorf("only %d routes checked", n)
	}
	public := 0
	for _, r := range c.srv.routes() {
		if r.public {
			public++
		}
	}
	if public != 1 {
		t.Errorf("%d public API routes; only the token exchange may be public", public)
	}
}

func TestHostAndOrigin(t *testing.T) {
	c := newClient(t, nil)
	port := c.http.URL[strings.LastIndex(c.http.URL, ":"):]
	for _, h := range []string{"evil.test", "127.0.0.1.evil.test" + port, "evil.test" + port, "127.0.0.1", "127.0.0.1:1", "localhost" + port, "[::1]" + port} {
		for _, path := range []string{"/", "/api/v1/overview"} {
			q := c.request("GET", path, nil)
			q.Host = h
			c.send(q).want(421, "")
		}
	}
	for _, o := range []string{"", "null", "http://evil.test", "https" + strings.TrimPrefix(c.http.URL, "http"), c.http.URL + ".evil.test", "http://127.0.0.1:1"} {
		q := c.request("POST", "/api/v1/snapshots/scope", map[string]any{})
		q.Header.Set("Origin", o)
		if o == "" {
			q.Header.Del("Origin")
		}
		c.send(q).want(403, "cross_site")
	}
	for _, site := range []string{"cross-site", "same-site", "none"} {
		q := c.request("GET", "/api/v1/overview", nil)
		q.Header.Set("Sec-Fetch-Site", site)
		c.send(q).want(403, "cross_site")
	}
	q := c.request("GET", "/api/v1/overview", nil)
	q.Header.Set("Sec-Fetch-Site", "same-origin")
	c.send(q).want(200, "")
	q = c.request("OPTIONS", "/api/v1/overview", nil)
	if r := c.send(q); r.header.Get("Access-Control-Allow-Origin") != "" {
		t.Error("CORS header")
	}
}

func TestSecurityHeaders(t *testing.T) {
	c := newClient(t, nil)
	for _, p := range []string{"/", "/assets/a.js", "/api/v1/overview", "/api/v1/none", "/missing.js"} {
		h := c.do("GET", p, nil).header
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Frame-Options") != "DENY" || h.Get("Cross-Origin-Resource-Policy") != "same-origin" {
			t.Errorf("%s: %v", p, h)
		}
		if strings.HasPrefix(p, "/api") && h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s may be cached", p)
		}
	}
}

func TestStaticFiles(t *testing.T) {
	c := newClient(t, nil)
	c.cookie = ""
	if r := c.do("GET", "/assessments/assessment-001", nil).want(200, ""); !strings.Contains(r.body, "app") {
		t.Error("deep links must load the application")
	}
	for _, p := range []string{"/assets/../../etc/passwd", "/..%2f..%2fetc/passwd", "/assets/none.js", "/assets/", "/%2e%2e/x.txt"} {
		if r := c.do("GET", p, nil); r.code == 200 && !strings.Contains(r.body, "app") || strings.Contains(r.body, "root:") {
			t.Errorf("%s: %d %s", p, r.code, r.body)
		}
	}
	c.do("POST", "/", nil).want(405, "")
}

func TestSessionLifecycle(t *testing.T) {
	c := newClient(t, nil)
	c.do("GET", "/api/v1/session", nil).want(200, "")
	c.do("DELETE", "/api/v1/session", nil).want(204, "")
	c.do("GET", "/api/v1/session", nil).want(401, "unauthenticated")
	c.do("POST", "/api/v1/session", map[string]string{"token": "guess"}).want(401, "invalid_token")
}

func TestNoSecretsInLogs(t *testing.T) {
	c := newClient(t, nil)
	c.get("overview")
	c.do("GET", "/api/v1/assessments?q=SENSITIVEQUERY", nil)
	_, cookie, _ := strings.Cut(c.cookie, "=")
	for _, s := range []string{c.token, cookie, c.key, "SENSITIVEQUERY"} {
		if strings.Contains(c.log.String(), s) {
			t.Errorf("log contains %q", s)
		}
	}
}

func TestBodyLimits(t *testing.T) {
	c := newClient(t, nil)
	c.do("POST", "/api/v1/snapshots/scope", map[string]string{"for": strings.Repeat("x", 2<<20)}).want(413, "too_large")
	c.do("POST", "/api/v1/snapshots/scope", map[string]string{"nonsense": "x"}).want(400, "invalid_request")
	q := c.request("POST", "/api/v1/snapshots/scope", map[string]string{})
	q.Header.Set("Content-Type", "text/plain")
	c.send(q).want(415, "invalid_request")
	c.app.Config.Inspect.MaxPackageMiB = 1
	c.do("POST", "/api/v1/inspections?name=x", make([]byte, 2<<20)).want(413, "too_large")
	q = c.request("POST", "/api/v1/inspections?name=x", []byte("abc"))
	q.ContentLength = -1
	q.Body = io.NopCloser(strings.NewReader("abc"))
	c.send(q).want(411, "invalid_request")
	if n := uploadCount(t, c.state); n != 0 {
		t.Errorf("%d files left", n)
	}
}

func TestUploadInspection(t *testing.T) {
	c := newClient(t, nil)
	id := c.inspect("..%2Finstall.sh", "#!/bin/sh\nsudo cp a /etc/a\n")
	a := c.get("assessments/" + id)
	x := a["assessment"].(map[string]any)
	if x["title"] != "install.sh" || x["kind"] != "script" || a["evidence_counts"].(map[string]any)["class"].(map[string]any)["PREDICTED"] == nil {
		t.Errorf("%v", x)
	}
	if j := c.job("inspections?name=x.deb", []byte("!<arch>\nbroken")); j["state"] != "failed" || j["error"].(map[string]any)["code"] != "cannot_inspect" {
		t.Errorf("%v", j)
	}
	c.do("POST", "/api/v1/inspections?name=x", []byte{}).want(400, "invalid_request")
	if n := uploadCount(t, c.state); n != 0 {
		t.Errorf("%d files left after finished inspections", n)
	}
}

func TestInterruptedUploadIsRemoved(t *testing.T) {
	c := newClient(t, nil)
	conn, err := net.Dial("tcp", strings.TrimPrefix(c.http.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /api/v1/inspections?name=x HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nCookie: %s\r\n%s: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: 100000\r\n\r\npartial", strings.TrimPrefix(c.http.URL, "http://"), c.http.URL, c.cookie, KeyHeader, c.key)
	for i := 0; uploadCount(t, c.state) != 1; i++ {
		if i > 300 {
			t.Fatal("upload never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	conn.Close()
	for i := 0; uploadCount(t, c.state) != 0; i++ {
		if i > 300 {
			t.Fatal("partial upload was left behind")
		}
		time.Sleep(5 * time.Millisecond)
	}
	for range 3 { // the slot was released
		c.inspect("ok", "true\n")
	}
}

func TestSlowUploadTimesOut(t *testing.T) {
	old := uploadIdle
	uploadIdle = 100 * time.Millisecond
	defer func() { uploadIdle = old }()
	c := newClient(t, nil)
	conn, err := net.Dial("tcp", strings.TrimPrefix(c.http.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /api/v1/inspections?name=x HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nCookie: %s\r\n%s: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: 100000\r\n\r\npartial", strings.TrimPrefix(c.http.URL, "http://"), c.http.URL, c.cookie, KeyHeader, c.key)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(conn)
	if !strings.Contains(string(b), "408") || uploadCount(t, c.state) != 0 {
		t.Errorf("%q", b)
	}
}

func TestJobCancelAndLimit(t *testing.T) {
	block := make(chan struct{})
	c := newClient(t, block)
	id := c.do("POST", "/api/v1/snapshots", map[string]any{"name": "a"}).want(202, "").json()["id"].(string)
	c.do("POST", "/api/v1/snapshots", map[string]any{"name": "b"}).want(429, "busy")
	c.do("DELETE", "/api/v1/jobs/"+id, nil).want(204, "")
	if j := c.wait(id); j["state"] != "cancelled" {
		t.Errorf("%v", j)
	}
	if l := c.get("snapshots")["snapshots"].([]any); len(l) != 0 {
		t.Error("a cancelled snapshot was stored")
	}
	close(block)
	if j := c.job("snapshots", map[string]any{"name": "b"}); j["state"] != "succeeded" {
		t.Errorf("%v", j)
	}
	c.do("GET", "/api/v1/jobs/none", nil).want(404, "not_found")
}

func TestShutdownCleansTempAndStopsJobs(t *testing.T) {
	c := newClient(t, make(chan struct{}))
	c.do("POST", "/api/v1/snapshots", map[string]any{"name": "a"}).want(202, "")
	done := make(chan struct{})
	go func() { c.srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown hangs")
	}
	if l, _ := os.ReadDir(filepath.Join(c.state, "uploads")); len(l) != 0 {
		t.Errorf("%v", l)
	}
}

func TestStaleUploadsRemovedButNotThoseInUse(t *testing.T) {
	c := newClient(t, nil)
	stale := filepath.Join(c.state, "uploads", "run-stale")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	other, err := New(c.app, auth.New(time.Hour), Options{Address: "127.0.0.1:1", Files: fstest.MapFS{}, Log: c.app.Log})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := os.Stat(stale); err == nil {
		t.Error("stale directory kept")
	}
	c.inspect("still-works", "true\n")
}

func TestSnapshotsAndComparison(t *testing.T) {
	c := newClient(t, nil)
	id := c.inspect("i.sh", "echo x > "+c.root+"/new\necho > /srv/x\n")
	s := c.do("POST", "/api/v1/snapshots/scope", map[string]any{"for": id}).want(200, "").json()
	counts := s["target_counts"].(map[string]any)
	if counts["accepted"] != 1.0 || counts["not_authorized"] != 1.0 {
		t.Errorf("%v", s)
	}
	if j := c.job("snapshots", map[string]any{"name": "a", "for": id}); j["result"].(map[string]any)["id"] != "snapshot-001" {
		t.Errorf("%v", j)
	}
	c.do("POST", "/api/v1/snapshots", map[string]any{"name": "a"}).want(409, "exists")
	c.do("POST", "/api/v1/snapshots", map[string]any{"name": "bad name"}).want(400, "invalid_request")
	c.do("POST", "/api/v1/snapshots", map[string]any{"name": "ok", "components": []string{"nope"}}).want(400, "invalid_request")
	if err := os.WriteFile(c.root+"/new", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c.job("snapshots", map[string]any{"name": "b", "for": id})
	j := c.job("comparisons", map[string]any{"before": "a", "after": "b", "against": id})
	cmp := j["result"].(map[string]any)["id"].(string)
	ev := c.get("assessments/" + cmp + "/evidence?category=correlation.consistent")
	if ev["total"] != 1.0 {
		t.Errorf("%v", ev)
	}
	first := ev["evidence"].([]any)[0].(map[string]any)
	if got := c.get("assessments/" + cmp + "/evidence?ids=" + first["related"].([]any)[0].(string)); got["total"] != 1.0 {
		t.Error("related evidence cannot be looked up")
	}
	if j := c.job("comparisons", map[string]any{"before": "a", "after": "none"}); j["error"].(map[string]any)["code"] != "not_found" {
		t.Errorf("%v", j)
	}
	x := c.get("snapshots/a")
	if x["snapshot"].(map[string]any)["name"] != "a" {
		t.Errorf("%v", x)
	}
	if items := c.get("snapshots/b/items?component=filesystem&limit=1"); items["total"] != 2.0 || items["next"] == "" {
		t.Errorf("%v", items)
	} else if more := c.get("snapshots/b/items?component=filesystem&limit=1&after=" + items["next"].(string)); len(more["items"].([]any)) != 1 || more["next"] != "" {
		t.Errorf("%v", more)
	}
	c.do("GET", "/api/v1/snapshots/none", nil).want(404, "not_found")
	c.do("GET", "/api/v1/snapshots/a/items?component=x", nil).want(400, "invalid_request")
	c.do("DELETE", "/api/v1/snapshots/a", map[string]any{"confirm": "snapshot-001"}).want(409, "referenced")
	c.do("DELETE", "/api/v1/snapshots/a", map[string]any{"confirm": "snapshot-001", "with_assessments": []string{"assessment-002"}}).want(200, "")
	c.do("GET", "/api/v1/assessments/"+cmp, nil).want(404, "not_found")
}

func TestDeleteNeedsConfirmation(t *testing.T) {
	c := newClient(t, nil)
	id := c.inspect("a", "true\n")
	c.do("DELETE", "/api/v1/assessments/"+id, map[string]any{}).want(400, "confirmation_required")
	c.do("DELETE", "/api/v1/assessments/"+id, map[string]any{"confirm": "assessment-999"}).want(400, "confirmation_required")
	c.do("POST", "/api/v1/assessments/prune", map[string]any{"keep_last": 1}).want(400, "confirmation_required")
	c.do("POST", "/api/v1/assessments/prune", map[string]any{}).want(400, "invalid_request")
	if r := c.do("POST", "/api/v1/assessments/prune", map[string]any{"keep_last": 1, "dry_run": true}).want(200, "").json(); len(r["deleted"].([]any)) != 0 {
		t.Errorf("%v", r)
	}
	c.do("DELETE", "/api/v1/assessments/"+id, map[string]any{"confirm": id}).want(200, "")
	c.do("GET", "/api/v1/assessments/"+id, nil).want(404, "not_found")
}

func TestPaginationAndFilters(t *testing.T) {
	c := newClient(t, nil)
	for range 5 {
		c.inspect("a.sh", "sudo x\n")
	}
	p := c.get("assessments?limit=2")
	if len(p["assessments"].([]any)) != 2 || p["next"] == 0.0 {
		t.Errorf("%v", p)
	}
	p = c.get(fmt.Sprintf("assessments?limit=200&cursor=%v", p["next"]))
	if len(p["assessments"].([]any)) != 3 || p["next"] != 0.0 {
		t.Errorf("%v", p)
	}
	if f := c.get("findings?q=INS-PRIV-001&limit=3"); len(f["findings"].([]any)) != 3 || f["next"] == 0.0 {
		t.Errorf("%v", f)
	}
	for _, bad := range []string{"assessments?limit=x", "assessments?cursor=-1", "assessments?kind=x", "findings?level=x", "assessments/assessment-001/evidence?class=x"} {
		c.do("GET", "/api/v1/"+bad, nil).want(400, "invalid_request")
	}
}

func TestPackageFilesAreaPaged(t *testing.T) {
	c := newClient(t, nil)
	id := c.inspect("d.deb", string(debtest.Build(debtest.Demo())))
	head := c.get("assessments/" + id)["assessment"].(map[string]any)["package"].(map[string]any)
	if head["files"] != nil {
		t.Error("the file list must not be sent with the summary")
	}
	f := c.get("assessments/" + id + "/files?q=demo&limit=1")
	if len(f["files"].([]any)) != 1 || f["total"].(float64) < 2 || f["next"] == 0.0 {
		t.Errorf("%v", f)
	}
}

func TestReports(t *testing.T) {
	c := newClient(t, nil)
	id := c.inspect("a.sh", "sudo x\n")
	r := c.do("GET", "/api/v1/reports/"+id+"?format=html", nil).want(200, "")
	if !strings.Contains(r.body, "Instra report") || strings.Contains(r.body, "secret-host") || !strings.HasPrefix(r.header.Get("Content-Disposition"), "attachment;") {
		t.Errorf("%v", r.header)
	}
	if r = c.do("GET", "/api/v1/reports/"+id+"?format=json&include_host=true", nil).want(200, ""); !strings.Contains(r.body, "secret-host") {
		t.Error("include_host ignored")
	}
	c.do("GET", "/api/v1/reports/"+id+"?format=pdf", nil).want(400, "invalid_request")
	c.do("GET", "/api/v1/reports/assessment-099?format=json", nil).want(404, "not_found")
}

func TestRulesSettingsDoctorOverview(t *testing.T) {
	c := newClient(t, nil)
	if l := c.get("rules")["rules"].([]any); len(l) < 20 {
		t.Errorf("%d rules", len(l))
	}
	if r := c.do("POST", "/api/v1/rules/validate", map[string]string{"yaml": "schema: 1\nrules:\n  - {id: X-1}\n"}).want(200, "").json(); r["valid"] != false || len(r["problems"].([]any)) == 0 {
		t.Errorf("%v", r)
	}
	c.inspect("a.sh", "sudo x\n")
	o := c.get("overview")
	if o["database"].(map[string]any)["assessments"] != 1.0 || len(o["recent"].([]any)) != 1 || o["totals"] == nil {
		t.Errorf("%v", o)
	}
	if d := c.get("doctor"); d["ok"] != true {
		t.Errorf("%v", d)
	}
	if s := c.get("settings"); s["version"].(map[string]any)["version"] == "" || s["config"] == nil {
		t.Errorf("%v", s)
	}
}

// Settings are read-only over HTTP, and nothing in a snapshot request can
// unlock a protected path.
func TestSettingsCannotWeakenExclusions(t *testing.T) {
	c := newClient(t, nil)
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if r := c.do(m, "/api/v1/settings", map[string]any{}); r.code != 405 {
			t.Errorf("%s settings: %d", m, r.code)
		}
	}
	if err := os.MkdirAll(c.root+"/.gnupg", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.root+"/.gnupg/key", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	id := c.inspect("x", "echo > "+c.root+"/.gnupg/key\n")
	j := c.job("snapshots", map[string]any{"name": "s", "for": id, "roots": []string{c.root, c.root + "/.gnupg"}, "approve": []string{c.root + "/.gnupg"}, "hash_targets": true})
	if j["state"] != "succeeded" {
		t.Fatalf("%v", j)
	}
	raw, _ := json.Marshal(c.get("snapshots/s/items?component=filesystem&limit=500"))
	if strings.Contains(string(raw), ".gnupg/key") {
		t.Error("a protected path was recorded")
	}
}

func TestAPIAndCoreAgree(t *testing.T) {
	c := newClient(t, nil)
	src := "#!/bin/sh\nsudo cp a /usr/bin/a\ncurl https://e.test/x | sh\n"
	id := c.inspect("same.sh", src)
	p := filepath.Join(t.TempDir(), "same.sh")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := app.OpenArtifact(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	direct, err := c.app.Inspect(context.Background(), "same.sh", f, app.InspectOptions{NoSave: true})
	if err != nil {
		t.Fatal(err)
	}
	var want, got []string
	for _, e := range direct.Evidence {
		want = append(want, e.ID)
	}
	for _, e := range c.get("assessments/" + id + "/evidence?limit=500")["evidence"].([]any) {
		got = append(got, e.(map[string]any)["id"].(string))
	}
	if !slices.Equal(want, got) {
		t.Errorf("%v\n%v", want, got)
	}
}

func TestNonLoopbackRefused(t *testing.T) {
	c := newClient(t, nil)
	for _, a := range []string{"0.0.0.0:1", "192.168.0.1:1", "[::]:1", "localhost:1"} {
		if s, err := New(c.app, auth.New(time.Hour), Options{Address: a, Files: fstest.MapFS{}, Log: c.app.Log}); err == nil {
			s.Close()
			t.Errorf("%s accepted", a)
		}
	}
}
