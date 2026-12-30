package cli

import (
	"golang.org/x/sys/unix"

	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/n0bra1nce11/instra/internal/app"
	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/config"
	"github.com/n0bra1nce11/instra/internal/rules"
	"github.com/n0bra1nce11/instra/internal/storage"
)

// logger writes diagnostics to standard error. Every value is redacted and
// stripped of control characters.
func (c *command) logger() *slog.Logger {
	level := slog.LevelWarn
	if c.verbose {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(c.err, &slog.HandlerOptions{Level: level, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		switch a.Value.Kind() {
		case slog.KindString, slog.KindAny:
			return slog.String(a.Key, safe(a.Value.String()))
		}
		return a
	}}))
}

func (c *command) statePath() (string, error) {
	if c.stateDir != "" {
		return filepath.Abs(c.stateDir)
	}
	return config.StateDir()
}

// open prepares the application. Without a store, nothing is written to disk.
func (c *command) open(ctx context.Context, needStore bool) (*app.App, error) {
	cfg, err := config.Load(c.configPath)
	if err != nil {
		return nil, err
	}
	if needStore {
		dir, err := c.statePath()
		if err != nil {
			return nil, err
		}
		if c.store, err = storage.Open(ctx, dir, storage.Limits{MaxBytes: cfg.Storage.MaxMiB << 20}); err != nil {
			return nil, err
		}
	}
	return app.New(cfg, c.store, newHost(), c.logger())
}

func (c *command) close() {
	if c.store != nil {
		c.store.Close() //nolint:errcheck // every write was already committed
	}
}

func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS) // /dev/null is a character device too
	return err == nil
}

// confirm asks before a deletion. Without a terminal, --yes is required.
func (c *command) confirm(yes bool, question string) error {
	if yes {
		return nil
	}
	if !isTerminal(c.stdin) {
		return usageError("this deletes data; repeat the command with --yes to confirm")
	}
	fmt.Fprintf(c.err, "%s [y/N] ", safe(question))
	line, err := bufio.NewReader(io.LimitReader(c.stdin, 100)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return errors.New("nothing was deleted")
	}
	return nil
}

// verdictFlags are the options that turn a result into an exit code.
type verdictFlags struct {
	failOn string
	strict bool
}

func (f verdictFlags) check() error {
	if f.failOn == "" {
		return nil
	}
	if _, err := rules.ParseLevel(f.failOn); err != nil {
		return usageError("--fail-on: %w", err)
	}
	return nil
}

func (c *command) verdict(a assessment.Assessment, f verdictFlags) error {
	if f.failOn != "" && a.Highest() != "" && a.Highest().AtLeast(rules.Level(f.failOn)) {
		return c.exit(ExitFindings, "findings at level %s or above", f.failOn)
	}
	if f.strict && a.Incomplete {
		return c.exit(ExitIncomplete, "evidence is incomplete: %s", strings.Join(a.Reasons, "; "))
	}
	return nil
}

func (c *command) exit(code int, format string, args ...any) error {
	if c.quiet {
		return &exitError{code, nil}
	}
	return &exitError{code, fmt.Errorf(format, args...)}
}
