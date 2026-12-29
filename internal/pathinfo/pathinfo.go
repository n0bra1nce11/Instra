// Package pathinfo knows what well-known Linux paths are used for, so that
// scripts, packages and snapshots describe the same path the same way.
package pathinfo

import (
	"path"
	"slices"
	"strings"
)

var startupNames = []string{".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".kshrc", ".cshrc", ".xprofile", ".xsessionrc", "config.fish"}

// IsStartupFile reports whether shells or sessions read p when they start.
func IsStartupFile(p string) bool {
	return slices.Contains(startupNames, path.Base(p)) || p == "/etc/profile" || p == "/etc/bash.bashrc" || p == "/etc/environment" ||
		strings.HasPrefix(p, "/etc/profile.d/") || strings.HasPrefix(p, "/etc/zsh/") || strings.Contains(p, "/.config/fish/conf.d/")
}

// IsRepoFile reports whether p configures package sources or their keys.
func IsRepoFile(p string) bool {
	return strings.HasPrefix(p, "/etc/apt/") || strings.HasPrefix(p, "/usr/share/keyrings/") || strings.HasPrefix(p, "/etc/yum.repos.d/")
}

// HasUnitSuffix reports whether a name looks like a systemd unit.
func HasUnitSuffix(s string) bool {
	return slices.Contains([]string{".service", ".timer", ".socket", ".path", ".target", ".mount", ".slice"}, path.Ext(s))
}

// UnitName returns the systemd unit that a file defines, or "".
func UnitName(p string) string {
	base, dir := path.Base(p), path.Base(path.Dir(p))
	if strings.Contains(p, "/systemd/") && (dir == "system" || dir == "user") && HasUnitSuffix(base) {
		return base
	}
	return ""
}

// UnitManager tells whether a unit file belongs to user sessions or the system.
func UnitManager(p string) string {
	if strings.Contains(p, "/systemd/user/") {
		return "user"
	}
	return "system"
}

// Categories lists what creating or changing an absolute path implies besides
// the file operation itself.
func Categories(p string) []string {
	var out []string
	if IsStartupFile(p) {
		out = append(out, "shell.startup")
	}
	if IsRepoFile(p) {
		out = append(out, "repo.change")
	}
	unit := UnitName(p)
	if strings.HasPrefix(p, "/etc/cron") || strings.HasPrefix(p, "/var/spool/cron") || strings.HasSuffix(unit, ".timer") {
		out = append(out, "schedule.register")
	}
	if unit != "" {
		out = append(out, "service.register")
	}
	return out
}

var usualExecutableDirs = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/games/", "/usr/lib/", "/usr/libexec/", "/lib/", "/usr/share/", "/etc/init.d/", "/etc/cron", "/etc/kernel/", "/etc/network/"}

// UsualExecutable reports whether Debian packages normally install programs or
// scripts at p.
func UsualExecutable(p string) bool {
	return slices.ContainsFunc(usualExecutableDirs, func(d string) bool { return strings.HasPrefix(p, d) })
}
