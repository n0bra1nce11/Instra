package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/n0bra1nce11/instra/internal/platform"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

// Check is one diagnostic result.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warning or failed
	Detail string `json:"detail"`
}

// Diagnosis is the outcome of all checks.
type Diagnosis struct {
	OK     bool    `json:"ok"` // no check failed
	Checks []Check `json:"checks"`
}

// Add records a check.
func (d *Diagnosis) Add(name, status, format string, args ...any) {
	d.Checks = append(d.Checks, Check{name, status, sanitize.Terminal(fmt.Sprintf(format, args...))})
	d.OK = d.OK && status != "failed"
}

// Doctor checks Instra's own state and which parts of the system it can read.
// It changes nothing.
func (a *App) Doctor(ctx context.Context) Diagnosis {
	d := Diagnosis{OK: true}
	if id, err := a.Host.Identity(); err != nil {
		d.Add("system", "failed", "cannot identify this system: %v", err)
	} else {
		d.Add("system", "ok", "%s, kernel %s", id.OS, id.Kernel)
	}
	if a.Config.Path != "" {
		d.Add("configuration", "ok", "%s", a.Config.Path)
	} else {
		d.Add("configuration", "ok", "defaults; no configuration file")
	}
	d.Add("rules", "ok", "%d rules loaded", len(a.Rules.Rules))
	if a.Store != nil {
		a.checkStore(ctx, &d)
	}
	part := func(name string, n int, err error, consequence string) {
		if err != nil {
			d.Add(name, "warning", "unavailable (%s): %s", platform.Reason(err), consequence)
		} else {
			d.Add(name, "ok", "%d entries readable", n)
		}
	}
	pkgs, _, err := a.Host.Packages(ctx)
	part("package database", len(pkgs), err, "snapshots cannot show package changes")
	for _, user := range []bool{false, true} {
		u, err := a.Host.Units(ctx, user)
		part(map[bool]string{false: "system services", true: "user services"}[user], len(u), err, "snapshots cannot show these services")
	}
	s, _, err := a.Host.Sockets(ctx)
	part("sockets", len(s), err, "snapshots cannot show listening sockets")
	return d
}

// RecoveryHint explains how to recover from a damaged database.
func RecoveryHint(dir string) string {
	s := "To recover, stop Instra and move instra.db, instra.db-wal and instra.db-shm out of " + dir + ". "
	if _, err := os.Stat(filepath.Join(dir, "backup.db")); err == nil {
		return s + "Then rename backup.db to instra.db; it dates from the last upgrade."
	}
	return s + "Instra then starts with an empty database."
}

func (a *App) checkStore(ctx context.Context, d *Diagnosis) {
	dir := a.Store.Dir()
	hint := RecoveryHint(dir)
	if err := a.Store.Check(ctx); err != nil {
		d.Add("database", "failed", "%v. %s", err, hint)
		return
	}
	st, err := a.Store.Stats(ctx)
	if err != nil {
		d.Add("database", "failed", "%v. %s", err, hint)
		return
	}
	status, note := "ok", ""
	if st.Bytes > st.MaxBytes/10*9 {
		status, note = "warning", "; nearly full, so delete old results or raise storage.max_mib"
	}
	d.Add("database", status, "intact; %d assessments, %d snapshots, %s of %s used%s", st.Assessments, st.Snapshots, Size(st.Bytes), Size(st.MaxBytes), note)
	d.Add("state directory", "ok", "%s is private to you", dir)
}

// Size formats a number of bytes.
func Size(n int64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	v, i := float64(n), 0
	for v >= 1024 && i < len(units)-1 {
		v, i = v/1024, i+1
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", v), ".0") + " " + units[i]
}
