// Package api serves the local workspace and its JSON API on a loopback
// address.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/n0bra1nce11/instra/internal/app"
	"github.com/n0bra1nce11/instra/internal/auth"
	"github.com/n0bra1nce11/instra/internal/config"
	"github.com/n0bra1nce11/instra/internal/diff"
	"github.com/n0bra1nce11/instra/internal/report"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/storage"
)

// KeyHeader carries the second session secret. A cookie alone is never enough,
// because browsers share cookies between all ports of 127.0.0.1.
const KeyHeader = "X-Instra-Key"

const (
	maxJSON     = 1 << 20
	jsonTimeout = 15 * time.Second
)

// bodyWait limits how long an unread request body can hold a connection open.
// Handlers that read a body extend it. Tests shorten it.
var bodyWait = 5 * time.Second

// Options configures a server.
type Options struct {
	Address string // literal loopback address and port
	Files   fs.FS  // compiled frontend
	Log     *slog.Logger
}

// Server is the HTTP application.
type Server struct {
	app     *app.App
	auth    *auth.Manager
	host    string
	cookie  string // name; includes the port, because ports share cookies
	files   fs.FS
	log     *slog.Logger
	jobs    *jobs
	uploads *uploads
	csp     string
	once    sync.Once
}

type route struct {
	pattern string
	public  bool
	handle  func(http.ResponseWriter, *http.Request) error
}

// New builds a server. Close must be called when it is no longer needed.
func New(a *app.App, m *auth.Manager, o Options) (*Server, error) {
	if err := config.LoopbackAddress(o.Address); err != nil {
		return nil, err
	}
	_, port, err := net.SplitHostPort(o.Address)
	if err != nil {
		return nil, err
	}
	u, err := newUploads(a.Store.Dir())
	if err != nil {
		return nil, err
	}
	return &Server{app: a, auth: m, host: o.Address, cookie: "instra_session_" + port, files: o.Files, log: o.Log, jobs: newJobs(o.Log), uploads: u,
		csp: "default-src 'none'; script-src 'self'; style-src 'self' " + report.StyleHash() + "; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"}, nil
}

// Close cancels all work and removes temporary files.
func (s *Server) Close() {
	s.once.Do(func() {
		s.jobs.close()
		s.uploads.close()
	})
}

func (s *Server) routes() []route {
	const v = "/api/v1/"
	return []route{
		{"POST " + v + "session", true, s.signIn},
		{"GET " + v + "session", false, s.session},
		{"DELETE " + v + "session", false, s.signOut},
		{"GET " + v + "overview", false, s.overview},
		{"POST " + v + "inspections", false, s.inspect},
		{"GET " + v + "assessments", false, s.listAssessments},
		{"POST " + v + "assessments/prune", false, s.prune},
		{"GET " + v + "assessments/{id}", false, s.assessment},
		{"DELETE " + v + "assessments/{id}", false, s.deleteAssessment},
		{"GET " + v + "assessments/{id}/evidence", false, s.evidence},
		{"GET " + v + "assessments/{id}/files", false, s.packageFiles},
		{"GET " + v + "findings", false, s.findings},
		{"GET " + v + "snapshots", false, s.listSnapshots},
		{"POST " + v + "snapshots", false, s.createSnapshot},
		{"POST " + v + "snapshots/scope", false, s.scope},
		{"GET " + v + "snapshots/{id}", false, s.snapshot},
		{"DELETE " + v + "snapshots/{id}", false, s.deleteSnapshot},
		{"GET " + v + "snapshots/{id}/items", false, s.items},
		{"POST " + v + "comparisons", false, s.compare},
		{"GET " + v + "rules", false, s.rules},
		{"POST " + v + "rules/validate", false, s.validateRules},
		{"GET " + v + "reports/{id}", false, s.report},
		{"GET " + v + "settings", false, s.settings},
		{"GET " + v + "doctor", false, s.doctor},
		{"GET " + v + "jobs", false, s.listJobs},
		{"GET " + v + "jobs/{id}", false, s.job},
		{"DELETE " + v + "jobs/{id}", false, s.cancelJob},
	}
}

// Handler returns the complete HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, r := range s.routes() {
		mux.Handle(r.pattern, s.endpoint(r))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		for _, m := range []string{"GET", "POST", "DELETE"} { // tell a wrong method from an unknown path
			probe := r.Clone(r.Context())
			probe.Method = m
			if _, p := mux.Handler(probe); p != "/api/" {
				s.fail(w, &problem{http.StatusMethodNotAllowed, "method_not_allowed", "This address does not support " + r.Method + ".", nil})
				return
			}
		}
		s.fail(w, &problem{http.StatusNotFound, "not_found", "There is nothing at this address.", nil})
	})
	mux.HandleFunc("/", s.static)
	return s.guard(mux)
}

// guard applies to every request, static files included.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 { // net/http would wait for the body of a refused request
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyWait))
		}
		h := w.Header()
		h.Set("Content-Security-Policy", s.csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		api := strings.HasPrefix(r.URL.Path, "/api/")
		if api {
			h.Set("Cache-Control", "no-store")
		}
		if r.Host != s.host { // defeats DNS rebinding
			s.fail(w, &problem{http.StatusMisdirectedRequest, "wrong_host", "Open Instra at http://" + s.host + ".", nil})
			return
		}
		if api {
			site, origin := r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Origin")
			if site != "" && site != "same-origin" || origin != "" && origin != "http://"+s.host || origin == "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
				s.fail(w, &problem{http.StatusForbidden, "cross_site", "Requests from other sites are not allowed.", nil})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) endpoint(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if !rt.public {
			c, err := r.Cookie(s.cookie)
			if err != nil || !s.auth.Check(c.Value, r.Header.Get(KeyHeader)) {
				s.fail(w, &problem{http.StatusUnauthorized, "unauthenticated", "Your session has ended. Open the sign-in link that 'instra ui' prints.", nil})
				return
			}
		}
		err := rt.handle(w, r)
		if err != nil {
			s.fail(w, err)
		}
		s.log.Debug("request", "route", rt.pattern, "duration", time.Since(start).Round(time.Millisecond), "failed", err != nil) // never the URL: it can hold a search text
	})
}

// problem is an error with an HTTP status and a stable code.
type problem struct {
	status  int
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

func (p *problem) Error() string { return p.Message }

func invalid(format string, args ...any) error {
	return &problem{http.StatusBadRequest, "invalid_request", fmt.Sprintf(format, args...), nil}
}

func asProblem(err error) *problem {
	var p *problem
	var ref *storage.ReferencedError
	var tooBig *http.MaxBytesError
	mk := func(status int, code string) *problem {
		return &problem{status, code, sanitize.Terminal(sanitize.Redact(err.Error())), nil}
	}
	switch {
	case errors.As(err, &p):
		return p
	case errors.As(err, &ref):
		p = mk(http.StatusConflict, "referenced")
		p.Details = ref.Assessments
		return p
	case errors.As(err, &tooBig):
		return &problem{http.StatusRequestEntityTooLarge, "too_large", "The request is too large.", nil}
	case errors.Is(err, context.Canceled):
		return &problem{http.StatusConflict, "cancelled", "Cancelled.", nil}
	case errors.Is(err, storage.ErrNotFound):
		return mk(http.StatusNotFound, "not_found")
	case errors.Is(err, storage.ErrExists):
		return mk(http.StatusConflict, "exists")
	case errors.Is(err, storage.ErrFull):
		return mk(http.StatusInsufficientStorage, "storage_full")
	case errors.Is(err, diff.ErrIncompatible):
		return mk(http.StatusConflict, "incompatible_snapshots")
	case errors.Is(err, app.ErrNotArtifact):
		return mk(http.StatusBadRequest, "invalid_request")
	case errors.Is(err, app.ErrArtifact):
		return mk(http.StatusUnprocessableEntity, "cannot_inspect")
	}
	return mk(http.StatusInternalServerError, "internal")
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	p := asProblem(err)
	if p.Code == "internal" {
		s.log.Error("request failed", "error", err)
	}
	_ = respond(w, p.status, map[string]any{"error": p})
}

func respond(w http.ResponseWriter, status int, v any) error {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return nil // the client is gone; the status has already been sent
	}
	return nil
}

// read decodes a bounded JSON body and rejects unknown fields.
func read(w http.ResponseWriter, r *http.Request, v any) error {
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		return &problem{http.StatusUnsupportedMediaType, "invalid_request", "The request body must be JSON.", nil}
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(jsonTimeout))
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return invalid("The request body is not valid: %s", sanitize.Terminal(err.Error()))
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return invalid("The request body has extra content.")
	}
	return nil
}

func number(r *http.Request, key string) (int64, error) {
	v := r.URL.Query().Get(key)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, invalid("%s must be a positive whole number.", key)
	}
	return n, nil
}

// page reads the cursor and limit parameters.
func page(r *http.Request) (cursor int64, limit int, err error) {
	if cursor, err = number(r, "cursor"); err != nil {
		return 0, 0, err
	}
	n, err := number(r, "limit")
	return cursor, int(min(n, 500)), err
}

func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.fail(w, &problem{http.StatusMethodNotAllowed, "method_not_allowed", "This address does not support " + r.Method + ".", nil})
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if st, err := fs.Stat(s.files, name); err != nil || st.IsDir() {
		if path.Ext(name) != "" || strings.HasPrefix(name, "assets") {
			s.fail(w, &problem{http.StatusNotFound, "not_found", "There is nothing at this address.", nil})
			return
		}
		name = "index.html" // a page address inside the application
	}
	b, err := fs.ReadFile(s.files, name)
	if err != nil {
		http.Error(w, "This build of Instra does not contain the web workspace. Build it with 'make build'.", http.StatusServiceUnavailable)
		return
	}
	if strings.HasPrefix(name, "assets/") { // names contain a content hash
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		w.Header().Set("Content-Type", t)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(b)
	}
}
