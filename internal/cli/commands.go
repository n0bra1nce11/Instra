package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/n0bra1nce11/instra/internal/app"
	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/config"
	"github.com/n0bra1nce11/instra/internal/report"
	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/snapshot"
	"github.com/n0bra1nce11/instra/internal/storage"
)

func exactArgs(n int, what string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) != n {
			return usageError("%q needs %s", cmd.CommandPath(), what)
		}
		return nil
	}
}

func group(use, short string, sub ...*cobra.Command) *cobra.Command {
	g := &cobra.Command{Use: use, Short: short, Args: noArgs, RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
	g.AddCommand(sub...)
	return g
}

func addVerdict(cmd *cobra.Command, f *verdictFlags) {
	cmd.Flags().StringVar(&f.failOn, "fail-on", "", "exit with status 3 if a finding has this level or higher: info, review or issue")
	cmd.Flags().BoolVar(&f.strict, "strict", false, "exit with status 4 if evidence is incomplete")
}

func (c *command) inspectFile(ctx context.Context, a *app.App, path string, save bool) (assessment.Assessment, error) {
	f, err := app.OpenArtifact(path)
	if errors.Is(err, os.ErrNotExist) {
		return assessment.Assessment{}, &exitError{ExitNotFound, err}
	}
	if err != nil {
		return assessment.Assessment{}, err
	}
	defer f.Close()
	return a.Inspect(ctx, filepath.Base(path), f, app.InspectOptions{NoSave: !save})
}

func (c *command) inspectCmd() *cobra.Command {
	var noSave bool
	var v verdictFlags
	cmd := &cobra.Command{Use: "inspect FILE", Short: "Analyse a shell script or .deb package without running it", Args: exactArgs(1, "one file"),
		Long: `Reads a shell script or Debian package and reports what it declares and what it
could do. The file is never run, sourced, installed or unpacked to disk, and
nothing it refers to is downloaded.`,
		Example: "  instra inspect install.sh\n  instra inspect app_1.2_amd64.deb --json\n  instra inspect install.sh --no-save --fail-on review",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := v.check(); err != nil {
				return err
			}
			a, err := c.open(cmd.Context(), !noSave)
			if err != nil {
				return err
			}
			r, err := c.inspectFile(cmd.Context(), a, args[0], !noSave)
			if err != nil {
				return err
			}
			if err := c.showAssessment(r, 25); err != nil {
				return err
			}
			return c.verdict(r, v)
		}}
	cmd.Flags().BoolVar(&noSave, "no-save", false, "do not store the assessment")
	addVerdict(cmd, &v)
	return cmd
}

var assessmentID = regexp.MustCompile(`^assessment-[0-9]+$`)

func (c *command) snapshotFlags(cmd *cobra.Command, o *app.SnapshotOptions, artifact *string) {
	f := cmd.Flags()
	f.StringVar(artifact, "for", "", "also record the paths named by this assessment ID, script or package")
	f.StringSliceVar(&o.Components, "component", nil, "component to record: filesystem, packages, services, sockets, config (default all)")
	f.StringArrayVar(&o.Roots, "root", nil, "directory to record instead of the default ones; repeatable")
	f.StringArrayVar(&o.Exclude, "exclude", nil, "directory to leave out; repeatable")
	f.StringArrayVar(&o.Approve, "approve-target", nil, "additional location in which paths named by the artifact may be recorded; repeatable")
	f.BoolFunc("hash-targets", "also compute checksums of files named by the artifact; \"=false\" overrides the configuration", func(v string) error {
		b, err := strconv.ParseBool(v)
		o.HashTargets = &b
		return err
	})
}

// target resolves --for, which accepts an assessment ID or a file.
func (c *command) target(ctx context.Context, a *app.App, o *app.SnapshotOptions, ref string) error {
	if ref == "" || assessmentID.MatchString(ref) {
		o.For = ref
		return nil
	}
	x, err := c.inspectFile(ctx, a, ref, false)
	o.ForArtifact = &x
	return err
}

func (c *command) checkComponents(o app.SnapshotOptions) error {
	if _, err := snapshot.ParseComponents(o.Components); err != nil {
		return usageError("--component: %w", err)
	}
	return nil
}

func (c *command) snapshotCmd() *cobra.Command {
	return group("snapshot", "Record and manage read-only system snapshots", c.snapshotCreate(), c.snapshotScope(), c.snapshotList(), c.snapshotShow(), c.snapshotDelete())
}

func (c *command) snapshotCreate() *cobra.Command {
	var o app.SnapshotOptions
	var ref string
	var strict bool
	cmd := &cobra.Command{Use: "create --name NAME", Short: "Record selected system state", Args: noArgs,
		Long: `Records file metadata and checksums, installed packages, services, local sockets
and configuration files. Nothing on the system is changed. File contents are
never stored. Snapshots list file names, so treat them as private data.`,
		Example: "  instra snapshot create --name before --for app.deb\n  instra snapshot create --name etc-only --component filesystem --root /etc",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := storage.ValidName(o.Name); err != nil {
				return usageError("--name: %w", err)
			}
			if err := c.checkComponents(o); err != nil {
				return err
			}
			a, err := c.open(cmd.Context(), true)
			if err != nil {
				return err
			}
			if err := c.target(cmd.Context(), a, &o, ref); err != nil {
				return err
			}
			m, err := a.CreateSnapshot(cmd.Context(), o, c.progress())
			if err != nil {
				return err
			}
			if err := c.showSnapshot(m, nil, 0); err != nil {
				return err
			}
			if why := app.SnapshotIncomplete(m); strict && len(why) > 0 {
				return c.exit(ExitIncomplete, "the snapshot is incomplete: %s", strings.Join(why, "; "))
			}
			return nil
		}}
	cmd.Flags().StringVar(&o.Name, "name", "", "name of the snapshot (required)")
	cmd.Flags().BoolVar(&o.KeepPartial, "keep-partial", false, "store what was collected if you cancel")
	cmd.Flags().BoolVar(&strict, "strict", false, "exit with status 4 if a component is unavailable or a limit was reached")
	c.snapshotFlags(cmd, &o, &ref)
	return cmd
}

func (c *command) progress() func(snapshot.Progress) {
	if c.quiet || c.json || !isTerminal(c.err) {
		return nil
	}
	var last time.Time
	return func(p snapshot.Progress) {
		if time.Since(last) > 100*time.Millisecond {
			last = time.Now()
			fmt.Fprintf(c.err, "\r%-12s %d entries \r", p.Component, p.Done)
		}
	}
}

func (c *command) snapshotScope() *cobra.Command {
	var o app.SnapshotOptions
	var ref string
	cmd := &cobra.Command{Use: "scope", Short: "Preview what a snapshot would record", Args: noArgs,
		Long: "Shows the roots, limits and artifact-derived paths a snapshot would use, and why\npaths are left out. It does not look at any of the files.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := c.checkComponents(o); err != nil {
				return err
			}
			a, err := c.open(cmd.Context(), ref == "" || assessmentID.MatchString(ref))
			if err != nil {
				return err
			}
			if err := c.target(cmd.Context(), a, &o, ref); err != nil {
				return err
			}
			s, err := a.Scope(cmd.Context(), o)
			if err != nil {
				return err
			}
			return c.showScope(s)
		}}
	c.snapshotFlags(cmd, &o, &ref)
	return cmd
}

func (c *command) snapshotList() *cobra.Command {
	limit := 50
	cmd := &cobra.Command{Use: "list", Short: "List snapshots", Args: noArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		a, err := c.open(cmd.Context(), true)
		if err != nil {
			return err
		}
		l, next, err := a.Store.ListSnapshots(cmd.Context(), 0, limit)
		if err != nil {
			return err
		}
		return c.showSnapshots(l, next)
	}}
	cmd.Flags().IntVar(&limit, "limit", limit, "number of snapshots to show, at most 500")
	return cmd
}

func (c *command) snapshotShow() *cobra.Command {
	var component string
	limit := 200
	cmd := &cobra.Command{Use: "show NAME|ID", Short: "Show a snapshot's scope and availability", Args: exactArgs(1, "a snapshot name or ID"), RunE: func(cmd *cobra.Command, args []string) error {
		if component != "" {
			if _, err := snapshot.ParseComponents([]string{component}); err != nil {
				return usageError("--items: %w", err)
			}
		}
		a, err := c.open(cmd.Context(), true)
		if err != nil {
			return err
		}
		m, err := a.Store.Snapshot(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if component == "" {
			return c.showSnapshot(m, nil, 0)
		}
		items, _, total, err := a.Store.Items(cmd.Context(), m.ID, storage.ItemQuery{Component: snapshot.Component(component), Limit: limit})
		if err != nil {
			return err
		}
		return c.showSnapshot(m, app.ViewItems(items), total)
	}}
	cmd.Flags().StringVar(&component, "items", "", "also list the recorded items of this component")
	cmd.Flags().IntVar(&limit, "limit", limit, "number of items to list, at most 500")
	return cmd
}

func (c *command) snapshotDelete() *cobra.Command {
	var yes, with bool
	cmd := &cobra.Command{Use: "delete NAME|ID", Short: "Delete a snapshot", Args: exactArgs(1, "a snapshot name or ID"), RunE: func(cmd *cobra.Command, args []string) error {
		a, err := c.open(cmd.Context(), true)
		if err != nil {
			return err
		}
		m, err := a.Store.Snapshot(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if err := c.confirm(yes, "Delete snapshot "+m.Name+" ("+m.ID+")?"); err != nil {
			return err
		}
		gone, err := a.Store.DeleteSnapshot(cmd.Context(), m.ID)
		var ref *storage.ReferencedError
		if errors.As(err, &ref) && with {
			gone, err = a.Store.DeleteSnapshot(cmd.Context(), m.ID, ref.Assessments...)
		}
		if errors.As(err, &ref) {
			return fmt.Errorf("%w; add --with-assessments to delete these too", err)
		}
		if err != nil {
			return err
		}
		return c.deleted(append([]string{m.ID}, gone...), false)
	}}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().BoolVar(&with, "with-assessments", false, "also delete the comparisons that use this snapshot")
	return cmd
}

func (c *command) diffCmd() *cobra.Command {
	var o app.CompareOptions
	var v verdictFlags
	cmd := &cobra.Command{Use: "diff BEFORE AFTER", Short: "Compare two snapshots", Args: exactArgs(2, "two snapshot names or IDs"),
		Long: `Compares two snapshots. With --against, the differences are also related to what
an inspected script or package declares or could do. Agreement is not proof that
the software made a change.`,
		Example: "  instra diff before after\n  instra diff before after --against assessment-001",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := v.check(); err != nil {
				return err
			}
			a, err := c.open(cmd.Context(), true)
			if err != nil {
				return err
			}
			r, err := a.Compare(cmd.Context(), args[0], args[1], o)
			if err != nil {
				return err
			}
			if err := c.showAssessment(r, 40); err != nil {
				return err
			}
			return c.verdict(r, v)
		}}
	cmd.Flags().StringVar(&o.Against, "against", "", "ID of a script or package assessment to correlate with")
	cmd.Flags().BoolVar(&o.AllowIncompatible, "allow-incompatible", false, "compare snapshots of different computers or users")
	cmd.Flags().BoolVar(&o.NoSave, "no-save", false, "do not store the assessment")
	addVerdict(cmd, &v)
	return cmd
}

func (c *command) historyCmd() *cobra.Command {
	var q storage.AssessmentQuery
	cmd := &cobra.Command{Use: "history", Short: "List stored assessments, newest first", Args: noArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		switch assessment.Kind(q.Kind) {
		case "", assessment.Script, assessment.Package, assessment.Comparison:
		default:
			return usageError("--kind must be script, package or comparison")
		}
		a, err := c.open(cmd.Context(), true)
		if err != nil {
			return err
		}
		l, next, err := a.Store.ListAssessments(cmd.Context(), q)
		if err != nil {
			return err
		}
		return c.showHistory(l, next)
	}}
	cmd.Flags().StringVar(&q.Kind, "kind", "", "show only this kind: script, package or comparison")
	cmd.Flags().StringVar(&q.Text, "search", "", "show only titles with this text, or this SHA-256")
	cmd.Flags().IntVar(&q.Limit, "limit", 50, "number of assessments to show, at most 500")
	cmd.AddCommand(c.pruneCmd())
	return cmd
}

func (c *command) pruneCmd() *cobra.Command {
	var keep, days int
	var yes, dry bool
	cmd := &cobra.Command{Use: "prune", Short: "Delete old assessments", Args: noArgs,
		Long: "Deletes assessments beyond the newest --keep-last that are also older than\n--older-than-days. Without options, the [storage] configuration applies.\nSnapshots are never deleted by this command.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := c.open(cmd.Context(), true)
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("keep-last") && !cmd.Flags().Changed("older-than-days") {
				keep, days = a.Config.Storage.KeepLast, a.Config.Storage.MaxAgeDays
			}
			if keep < 0 || days < 0 || keep == 0 && days == 0 {
				return usageError("choose --keep-last, --older-than-days or both")
			}
			p := storage.Policy{KeepLast: keep, MaxAge: time.Duration(days) * 24 * time.Hour}
			ids, err := a.Store.Prune(cmd.Context(), p, true)
			if err != nil || dry || len(ids) == 0 {
				return errors.Join(err, c.deleted(ids, true))
			}
			if err := c.confirm(yes, fmt.Sprintf("Delete %d assessments (%s to %s)?", len(ids), ids[0], ids[len(ids)-1])); err != nil {
				return err
			}
			p.Only = ids
			if ids, err = a.Store.Prune(cmd.Context(), p, false); err != nil {
				return err
			}
			return c.deleted(ids, false)
		}}
	cmd.Flags().IntVar(&keep, "keep-last", 0, "always keep this many of the newest assessments")
	cmd.Flags().IntVar(&days, "older-than-days", 0, "delete only assessments older than this")
	cmd.Flags().BoolVar(&dry, "dry-run", false, "list what would be deleted")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func (c *command) assessmentCmd() *cobra.Command {
	var full bool
	show := &cobra.Command{Use: "show ID", Short: "Show a stored assessment", Args: exactArgs(1, "an assessment ID"), RunE: func(cmd *cobra.Command, args []string) error {
		a, err := c.open(cmd.Context(), true)
		if err != nil {
			return err
		}
		r, err := a.Store.Assessment(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		n := 40
		if full {
			n = -1
		}
		return c.showAssessment(r, n)
	}}
	show.Flags().BoolVar(&full, "evidence", false, "list all evidence with its explanation")
	var yes bool
	del := &cobra.Command{Use: "delete ID", Short: "Delete an assessment", Args: exactArgs(1, "an assessment ID"), RunE: func(cmd *cobra.Command, args []string) error {
		a, err := c.open(cmd.Context(), true)
		if err != nil {
			return err
		}
		h, err := a.Store.AssessmentHead(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if err := c.confirm(yes, "Delete "+h.ID+" ("+h.Title+")?"); err != nil {
			return err
		}
		if err := a.Store.DeleteAssessment(cmd.Context(), h.ID); err != nil {
			return err
		}
		return c.deleted([]string{h.ID}, false)
	}}
	del.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return group("assessment", "Show or delete stored assessments", show, del)
}

func (c *command) rulesCmd() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: "List the active rules", Args: noArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		a, err := c.open(cmd.Context(), false)
		if err != nil {
			return err
		}
		return c.showRules(a.Rules)
	}}
	validate := &cobra.Command{Use: "validate FILE", Short: "Check a custom rule file", Args: exactArgs(1, "one rule file"), RunE: func(_ *cobra.Command, args []string) error {
		set, problems, err := app.ReadRules(args[0])
		if errors.Is(err, os.ErrNotExist) {
			return &exitError{ExitNotFound, err}
		}
		if err != nil {
			return err
		}
		return c.showValidation(set, problems)
	}}
	return group("rules", "List rules and check custom rule files", list, validate)
}

func (c *command) reportCmd() *cobra.Command {
	var format, output string
	var force, host bool
	cmd := &cobra.Command{Use: "export ID --format FORMAT", Short: "Export an assessment as json, html or markdown", Args: exactArgs(1, "an assessment ID"),
		Long: "Writes a report to standard output, or to a new private file with --output.\nHost name, user name and home directory are left out unless --include-host is set.",
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := report.ParseFormat(format)
			if err != nil {
				return usageError("--format: %w", err)
			}
			a, err := c.open(cmd.Context(), true)
			if err != nil {
				return err
			}
			r, err := a.Store.Assessment(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			o := report.Options{IncludeHost: host}
			if output == "" || output == "-" {
				return report.Render(c.out, f, r, o)
			}
			if err := writePrivate(output, force, func(w io.Writer) error { return report.Render(w, f, r, o) }); err != nil {
				return err
			}
			if !c.quiet {
				fmt.Fprintf(c.err, "Report written to %s. Read it before you share it.\n", safe(output))
			}
			return nil
		}}
	cmd.Flags().StringVar(&format, "format", "", "json, html or markdown (required)")
	cmd.Flags().StringVarP(&output, "output", "o", "", "file to create")
	cmd.Flags().BoolVar(&force, "force", false, "replace an existing file")
	cmd.Flags().BoolVar(&host, "include-host", false, "include host name, user name and home directory")
	return group("report", "Export reports", cmd)
}

// writePrivate writes a complete file with mode 0600 or none at all. Replacing
// a symbolic link replaces the link, not the file it points to.
func writePrivate(path string, force bool, write func(io.Writer) error) error {
	if st, err := os.Lstat(path); err == nil {
		if !force {
			return fmt.Errorf("%s already exists; use --force to replace it", path)
		}
		if st.IsDir() {
			return fmt.Errorf("%s is a directory", path)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".instra-report-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after the rename
	err = errors.Join(write(tmp), tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	if force {
		return os.Rename(tmp.Name(), path)
	}
	if err := os.Link(tmp.Name(), path); err != nil { // unlike rename, this never replaces
		return fmt.Errorf("cannot create %s: %w", path, err)
	}
	return nil
}

func (c *command) doctorCmd() *cobra.Command {
	return &cobra.Command{Use: "doctor", Short: "Check Instra's state and what it can read", Args: noArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		d := c.diagnose(cmd.Context())
		if err := c.showDiagnosis(d); err != nil {
			return err
		}
		if !d.OK {
			return &exitError{ExitError, nil}
		}
		return nil
	}}
}

func (c *command) diagnose(ctx context.Context) app.Diagnosis {
	d := app.Diagnosis{OK: true}
	cfg, err := config.Load(c.configPath)
	if err != nil {
		d.Add("configuration", "failed", "%v", err)
		cfg = config.Default()
	}
	a := &app.App{Config: cfg, Host: newHost(), Log: c.logger()}
	if a.Rules, err = app.LoadRules(cfg, a.Host); err != nil {
		d.Add("rules", "failed", "%v", err)
	}
	dir, err := c.statePath()
	if err == nil {
		if _, e := os.Lstat(filepath.Join(dir, "instra.db")); errors.Is(e, os.ErrNotExist) {
			d.Add("database", "ok", "not created yet; it will be stored in %s", dir)
		} else if a.Store, err = storage.Open(ctx, dir, storage.Limits{MaxBytes: cfg.Storage.MaxMiB << 20}); err == nil {
			c.store = a.Store
		} else {
			err = fmt.Errorf("%w. %s", err, app.RecoveryHint(dir))
		}
	}
	if err != nil {
		d.Add("database", "failed", "%v", err)
	}
	rest := a.Doctor(ctx)
	if !d.OK { // do not list a failed item again as fine
		rest.Checks = slices.DeleteFunc(rest.Checks, func(x app.Check) bool {
			return slices.ContainsFunc(d.Checks, func(y app.Check) bool { return y.Name == x.Name && y.Status == "failed" })
		})
	}
	return app.Diagnosis{OK: d.OK && rest.OK, Checks: append(d.Checks, rest.Checks...)}
}

func (c *command) configCmd() *cobra.Command {
	show := &cobra.Command{Use: "show", Short: "Show the effective configuration", Args: noArgs, RunE: func(*cobra.Command, []string) error {
		cfg, err := config.Load(c.configPath)
		if err != nil {
			return err
		}
		dir, err := c.statePath()
		if err != nil {
			return err
		}
		return c.showConfig(cfg, sanitize.Terminal(dir))
	}}
	return group("config", "Show the configuration", show)
}
