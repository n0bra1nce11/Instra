// Package app implements Instra's use cases. The command line and the web API
// both call it, so an analysis behaves the same in either.
package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"syscall"
	"time"

	"github.com/n0bra1nce11/instra/internal/analyzer"
	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/config"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/packages"
	"github.com/n0bra1nce11/instra/internal/platform"
	"github.com/n0bra1nce11/instra/internal/rules"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/storage"
	"github.com/n0bra1nce11/instra/internal/version"
)

// ErrArtifact means that a file cannot be inspected.
var ErrArtifact = errors.New("cannot inspect this file")

// App holds the dependencies of every use case. Store may be nil when nothing
// needs to be saved or loaded.
type App struct {
	Config config.Config
	Store  *storage.Store
	Host   platform.Host
	Rules  rules.Set
	Log    *slog.Logger
}

// New builds an App and loads all rules.
func New(c config.Config, s *storage.Store, h platform.Host, log *slog.Logger) (*App, error) {
	set, err := LoadRules(c, h)
	if err != nil {
		return nil, err
	}
	return &App{Config: c, Store: s, Host: h, Rules: set, Log: log}, nil
}

// LoadRules returns the built-in rules and those from the configuration.
func LoadRules(c config.Config, h platform.Host) (rules.Set, error) {
	set, err := rules.Default()
	if err != nil {
		return set, err
	}
	for _, p := range c.Rules.Files {
		if id, err := h.Identity(); err == nil && p[0] == '~' {
			p = path.Join(id.Home, p[1:])
		}
		extra, problems, err := ReadRules(p)
		if err != nil {
			return set, err
		}
		if len(problems) > 0 {
			return set, fmt.Errorf("invalid rule file %s: %s", p, problems[0])
		}
		if set, err = set.Merge(extra.WithSource(path.Base(p))); err != nil {
			return set, err
		}
	}
	return set, nil
}

// ReadRules reads and validates one rule file.
func ReadRules(p string) (rules.Set, []rules.Problem, error) {
	f, err := openRegular(p)
	if err != nil {
		return rules.Set{}, nil, fmt.Errorf("cannot read the rule file: %w", err)
	}
	defer f.Close()
	set, problems := rules.Load(f)
	return set, problems, nil
}

func openRegular(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", p)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// OpenArtifact opens a file for inspection. It never blocks on special files.
func OpenArtifact(p string) (*os.File, error) {
	f, err := openRegular(p)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrArtifact, err)
	}
	return f, nil
}

// InspectOptions adjusts an inspection.
type InspectOptions struct{ NoSave bool }

func (a *App) system() (assessment.System, error) {
	id, err := a.Host.Identity()
	if err != nil {
		return assessment.System{}, err
	}
	return assessment.System{OS: sanitize.Terminal(id.OS), Kernel: sanitize.Terminal(id.Kernel), Hostname: sanitize.Terminal(id.Hostname), User: sanitize.Terminal(id.User), Home: sanitize.EncodePath([]byte(id.Home))}, nil
}

// Inspect analyses a shell script or Debian package without running it. The
// type is decided by content, not by name.
func (a *App) Inspect(ctx context.Context, name string, f *os.File, o InspectOptions) (assessment.Assessment, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, config.Seconds(a.Config.Inspect.MaxSeconds), errors.New("the inspection reached its time limit"))
	defer cancel()
	start := time.Now()
	r, err := a.inspect(ctx, name, f)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%w: %w", ErrArtifact, context.Cause(ctx))
		}
		return r, err
	}
	if err := a.finish(ctx, &r, o.NoSave); err != nil {
		return r, err
	}
	a.Log.Debug("inspection finished", "kind", r.Kind, "evidence", r.EvidenceTotal, "duration", time.Since(start).Round(time.Millisecond))
	return r, nil
}

func (a *App) inspect(ctx context.Context, name string, f *os.File) (assessment.Assessment, error) {
	sys, err := a.system()
	if err != nil {
		return assessment.Assessment{}, err
	}
	title := sanitize.Clip(sanitize.Terminal(sanitize.Redact(path.Base(path.Clean("/"+name)))), 200)
	r := assessment.Assessment{SchemaVersion: assessment.SchemaVersion, Title: title, CreatedAt: time.Now(), AppVersion: version.Version, System: sys}
	head := make([]byte, 8)
	n, err := f.ReadAt(head, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return r, fmt.Errorf("%w: %w", ErrArtifact, err)
	}
	switch magic := string(head[:n]); {
	case n == 0:
		return r, fmt.Errorf("%w: it is empty", ErrArtifact)
	case magic == "!<arch>\n":
		return r, a.debian(ctx, &r, f)
	case len(magic) >= 4 && magic[:4] == "\x7fELF":
		return r, fmt.Errorf("%w: it is a compiled program; Instra inspects shell scripts and .deb packages", ErrArtifact)
	}
	return r, a.script(ctx, &r, f)
}

func (a *App) debian(ctx context.Context, r *assessment.Assessment, f *os.File) error {
	c := a.Config.Inspect
	p, err := packages.Inspect(ctx, f, packages.Limits{PackageBytes: c.MaxPackageMiB << 20, DecompressedBytes: c.MaxUnpackedMiB << 20, Entries: c.MaxEntries})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %w", ErrArtifact, err)
	}
	r.Kind, r.Evidence, r.Limitations = assessment.Package, p.Evidence, p.Limitations
	for _, e := range p.Evidence {
		if e.Class == evidence.Unknown && e.Subject.Kind == "control_file" {
			r.Reasons = append(r.Reasons, "the control file "+e.Subject.Value+" could not be read")
		}
	}
	p.Evidence, p.Limitations = nil, nil
	r.Package, r.Artifact = &p, &assessment.Artifact{Name: r.Title, Kind: assessment.Package, SHA256: p.SHA256, Size: p.Size}
	for _, s := range p.Scripts {
		if s.Syntax != analyzer.SyntaxOK || s.Truncated {
			r.Reasons = append(r.Reasons, fmt.Sprintf("the maintainer script %s could not be analysed completely", s.Name))
		}
	}
	return nil
}

func (a *App) script(ctx context.Context, r *assessment.Assessment, f *os.File) error {
	src, err := io.ReadAll(bufio.NewReader(io.NewSectionReader(f, 0, analyzer.DefaultMaxBytes+1)))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrArtifact, err)
	}
	res, err := analyzer.Analyze(ctx, r.Title, src, analyzer.Options{Artifact: r.Title})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %w", ErrArtifact, err)
	}
	sum := sha256.Sum256(src)
	r.Kind, r.Evidence, r.Limitations = assessment.Script, res.Evidence, res.Limitations
	r.Artifact = &assessment.Artifact{Name: r.Title, Kind: assessment.Script, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(src))}
	switch {
	case res.Syntax == analyzer.SyntaxUnsupported:
		r.Reasons = append(r.Reasons, "the script's language is not supported")
	case res.Syntax != analyzer.SyntaxOK:
		r.Reasons = append(r.Reasons, "part of the script could not be parsed")
	}
	if res.Truncated {
		r.Reasons = append(r.Reasons, "an analysis limit was reached")
	}
	res.Evidence, res.Limitations = nil, nil
	r.Script = &res
	return nil
}

// maxStored bounds the evidence kept with one assessment.
const maxStored = 100_000

func (a *App) finish(ctx context.Context, r *assessment.Assessment, noSave bool) error {
	r.Findings = a.Rules.Evaluate(r.Evidence)
	var dropped int
	if r.Evidence, dropped = trim(r.Evidence, r.Findings, maxStored); dropped > 0 {
		r.Reasons = append(r.Reasons, fmt.Sprintf("%d evidence items are counted in findings but not listed", dropped))
	}
	r.Reasons = assessment.SortReasons(r.Reasons)
	r.Incomplete = len(r.Reasons) > 0
	r.EvidenceTotal = len(r.Evidence)
	r.Summarize()
	if noSave {
		return nil
	}
	if a.Store == nil {
		return ErrNoStore
	}
	return a.Store.SaveAssessment(ctx, r)
}
