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
	return slices.Contains([]string{".service", ".timer", ".socket", ".path", ".target", ".mount", ".slice", ".automount", ".swap", ".scope", ".device"}, path.Ext(s))
}

// UnitName returns the systemd unit that a file defines, or "".
func UnitName(p string) string {
	name, _ := unitFile(p)
	return name
}

// UnitEffect tells what adding the file p does to the unit it belongs to.
func UnitEffect(p string) string {
	_, effect := unitFile(p)
	return effect
}

func unitFile(p string) (name, effect string) {
	base, dir, parent := path.Base(p), path.Base(path.Dir(p)), path.Base(path.Dir(path.Dir(p)))
	unitDir := func(d string) bool { return d == "system" || d == "user" }
	switch {
	case !strings.Contains(p, "/systemd/"):
	case unitDir(dir) && HasUnitSuffix(base):
		return base, "create"
	case unitDir(parent) && HasUnitSuffix(base) && (strings.HasSuffix(dir, ".wants") || strings.HasSuffix(dir, ".requires")):
		return base, "enable"
	case unitDir(parent) && strings.HasSuffix(base, ".conf") && HasUnitSuffix(strings.TrimSuffix(dir, ".d")) && strings.HasSuffix(dir, ".d"):
		return strings.TrimSuffix(dir, ".d"), "modify"
	}
	return "", ""
}

// decidesAccess reports whether p controls who may log in or act as
// administrator.
func decidesAccess(p string) bool {
	return p == "/etc/sudoers" || p == "/etc/pam.conf" || p == "/etc/ssh/sshd_config" || strings.HasSuffix(p, "/.ssh/authorized_keys") || strings.HasSuffix(p, "/.ssh/authorized_keys2") || slices.ContainsFunc([]string{"/etc/sudoers.d/", "/etc/ssh/sshd_config.d/", "/etc/pam.d/", "/etc/polkit-1/", "/usr/share/polkit-1/", "/usr/lib/polkit-1/", "/usr/local/share/polkit-1/"}, func(d string) bool { return strings.HasPrefix(p, d) })
}

// isHook reports whether the system loads or runs p by itself, outside of
// services and schedules.
func isHook(p string) bool {
	return p == "/etc/ld.so.preload" || p == "/etc/ld.so.conf" || p == "/etc/rc.local" || strings.HasPrefix(p, "/etc/ld.so.conf.d/") || strings.Contains(p, "/systemd/system-generators/") ||
		strings.Contains(p, "/systemd/user-generators/") || strings.Contains(p, "/udev/rules.d/") || strings.HasPrefix(p, "/etc/update-motd.d/") || strings.HasPrefix(p, "/etc/xdg/autostart/") || strings.Contains(p, "/.config/autostart/")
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
	if decidesAccess(p) {
		out = append(out, "access.rules")
	}
	if isHook(p) {
		out = append(out, "system.hook")
	}
	return out
}

var usualExecutableDirs = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/games/", "/usr/lib/", "/usr/libexec/", "/lib/", "/usr/share/", "/etc/init.d/", "/etc/cron", "/etc/kernel/", "/etc/network/"}

// UsualExecutable reports whether Debian packages normally install programs or
// scripts at p.
func UsualExecutable(p string) bool {
	return slices.ContainsFunc(usualExecutableDirs, func(d string) bool { return strings.HasPrefix(p, d) })
}
