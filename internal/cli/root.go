// Package cli implements the instra command line.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/instra/internal/platform"
	"github.com/n0bra1nce11/instra/internal/storage"
	"github.com/n0bra1nce11/instra/internal/version"
)

// Exit codes are part of the CLI contract; see docs/CLI.md.
const (
	ExitOK         = 0
	ExitError      = 1
	ExitUsage      = 2
	ExitFindings   = 3
	ExitIncomplete = 4
	ExitNotFound   = 5
	ExitCancelled  = 130
)

// exitError carries a specific exit code. A nil err means the reason has
// already been explained to the user.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}
func (e *exitError) Unwrap() error { return e.err }

func usageError(format string, args ...any) error {
	return &exitError{ExitUsage, fmt.Errorf(format, args...)}
}

type command struct {
	json, quiet, verbose, noColor bool
	configPath, stateDir          string
	stdin                         io.Reader
	out, err                      io.Writer
	store                         *storage.Store
}

var (
	geteuid = os.Geteuid
	newHost = func() platform.Host { return platform.Linux{} }
)

// Execute runs one command and returns the process exit code.
func Execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if geteuid() == 0 && !(isolatedTest && os.Getenv("INSTRA_ISOLATED_TEST") == "1") {
		fmt.Fprintln(stderr, "instra: refusing to run as root. Instra only reads, and it needs no special rights. Run it as your normal user.")
		return ExitError
	}
	c := &command{stdin: stdin, out: stdout, err: stderr}
	defer c.close()
	root := c.root()
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := root.ExecuteContext(ctx)
	return c.finish(ctx, err)
}

func (c *command) finish(ctx context.Context, err error) int {
	if err == nil {
		return ExitOK
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		fmt.Fprintln(c.err, "instra: cancelled")
		return ExitCancelled
	}
	code := classify(err)
	var ee *exitError
	if !errors.As(err, &ee) || ee.err != nil {
		fmt.Fprintf(c.err, "instra: %s\n", safe(err.Error()))
	}
	if code == ExitUsage {
		fmt.Fprintln(c.err, "Run 'instra --help' for usage.")
	}
	return code
}

func (c *command) root() *cobra.Command {
	root := &cobra.Command{
		Use:   "instra",
		Short: "See what Linux software declares, could do, and changed",
		Long: `Instra inspects shell installers and Debian packages without running them,
records read-only system snapshots, and compares them.

Results are evidence, not a verdict: finding nothing does not mean software is safe.`,
		SilenceUsage: true, SilenceErrors: true,
		CompletionOptions: cobra.CompletionOptions{HiddenDefaultCmd: true},
		Args:              noArgs,
		RunE:              func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &exitError{ExitUsage, err} })
	f := root.PersistentFlags()
	f.BoolVar(&c.json, "json", false, "write machine-readable JSON to standard output")
	f.BoolVarP(&c.quiet, "quiet", "q", false, "print only essential results")
	f.BoolVarP(&c.verbose, "verbose", "v", false, "print more detail and diagnostic logs")
	f.BoolVar(&c.noColor, "no-color", false, "disable colour")
	f.StringVar(&c.configPath, "config", "", "configuration file")
	f.StringVar(&c.stateDir, "state-dir", "", "state directory")
	root.AddCommand(c.inspectCmd(), c.snapshotCmd(), c.diffCmd(), c.historyCmd(), c.assessmentCmd(), c.rulesCmd(), c.reportCmd(), c.uiCmd(), c.doctorCmd(), c.configCmd(), c.versionCmd())
	return root
}

func noArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageError("unexpected argument %q for %q", args[0], cmd.CommandPath())
	}
	return nil
}

func (c *command) versionCmd() *cobra.Command {
	return &cobra.Command{Use: "version", Short: "Show build information", Args: noArgs,
		RunE: func(*cobra.Command, []string) error {
			v := version.Get()
			if c.json {
				return c.writeJSON(v)
			}
			_, err := fmt.Fprintf(c.out, "instra %s (%s, %s, %s)\n", v.Version, v.Commit, v.Go, v.Target)
			return err
		}}
}

func (c *command) writeJSON(v any) error {
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
