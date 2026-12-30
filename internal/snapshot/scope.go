package snapshot

import (
	"errors"
	"fmt"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"
)

// DefaultLimits are documented in docs/ARCHITECTURE.md §7.
var DefaultLimits = Limits{Entries: 250_000, Depth: 32, FileHashBytes: 256 << 20, TotalHashBytes: 12 << 30, Duration: 5 * time.Minute, Workers: min(4, runtime.NumCPU())}

var maxLimits = Limits{Entries: 2_000_000, Depth: 128, FileHashBytes: 16 << 30, TotalHashBytes: 1 << 40, Duration: time.Hour, Workers: 16}

// MaxTargets bounds the artifact-derived paths added to one snapshot.
const MaxTargets = 20_000

const maxPathBytes = 4096

var startupFiles = []string{".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".xprofile", ".xsessionrc", ".config/fish/config.fish"}

func homePaths(home string, names ...string) []Path {
	if home == "" || home == "/" {
		return nil
	}
	out := make([]Path, len(names))
	for i, n := range names {
		out[i] = Path(path.Join(home, n))
	}
	return out
}

// DefaultRoots returns the documented default filesystem scope.
func DefaultRoots(home string) []Path {
	r := []Path{"/etc", "/opt", "/usr/local", "/usr/bin", "/usr/sbin", "/usr/lib/systemd"}
	r = append(r, homePaths(home, ".local/bin", ".config/systemd/user", ".config/autostart")...)
	return append(r, homePaths(home, startupFiles...)...)
}

func configRoots(home string) []Path {
	r := []Path{"/etc/apt", "/etc/bash.bashrc", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.monthly", "/etc/cron.weekly", "/etc/crontab",
		"/etc/environment", "/etc/profile", "/etc/profile.d", "/etc/systemd/system", "/etc/zsh", "/usr/share/keyrings", "/var/spool/cron/crontabs"}
	r = append(r, homePaths(home, ".config/systemd/user", ".config/autostart")...)
	return append(r, homePaths(home, startupFiles...)...)
}

// Under reports whether p is dir or lies beneath it.
func Under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir) && (dir == "/" || p[len(dir):][0] == '/')
}

// Canonical applies the known root aliases ("/bin/x" becomes "/usr/bin/x").
func Canonical(p string, aliases map[string]string) string {
	rest := strings.TrimPrefix(p, "/")
	first, tail, _ := strings.Cut(rest, "/")
	if to, ok := aliases["/"+first]; ok && strings.HasPrefix(p, "/") {
		return path.Join(to, tail)
	}
	return p
}

var refusedTrees = []string{"/proc", "/sys", "/dev", "/run"}

func refused(p string) bool {
	return p == "/" || slices.ContainsFunc(refusedTrees, func(t string) bool { return Under(p, t) })
}

func checkPath(p, home string) (string, error) {
	if home != "" && (p == "~" || strings.HasPrefix(p, "~/")) {
		p = home + p[1:]
	}
	switch {
	case strings.IndexByte(p, 0) >= 0:
		return "", errors.New("the path contains a NUL byte")
	case len(p) > maxPathBytes:
		return "", errors.New("the path is too long")
	case !strings.HasPrefix(p, "/"):
		return "", errors.New("the path is not absolute")
	}
	return path.Clean(p), nil
}

// Normalize validates a scope and fills in defaults.
func (s Scope) Normalize(home string, aliases map[string]string) (Scope, error) {
	if len(s.Components) == 0 {
		s.Components = AllComponents
	}
	for _, c := range s.Components {
		if !slices.Contains(AllComponents, c) {
			return s, fmt.Errorf("unknown component %q", c)
		}
	}
	if len(s.Roots) == 0 {
		s.Roots = DefaultRoots(home)
	}
	if len(s.Roots) > 256 || len(s.Exclude) > 1024 {
		return s, errors.New("too many roots or exclusions")
	}
	clean := func(in []Path, isRoot bool) ([]Path, error) {
		var out []Path
		for _, r := range in {
			p, err := checkPath(string(r), home)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", r, err)
			}
			p = Canonical(p, aliases)
			if isRoot && refused(p) {
				return nil, fmt.Errorf("%s: this location cannot be a snapshot root", r)
			}
			out = append(out, Path(p))
		}
		slices.Sort(out)
		var kept []Path
		for _, p := range out {
			if !slices.ContainsFunc(kept, func(k Path) bool { return Under(string(p), string(k)) }) {
				kept = append(kept, p)
			}
		}
		return kept, nil
	}
	var err error
	if s.Roots, err = clean(s.Roots, true); err != nil {
		return s, err
	}
	if s.Exclude, err = clean(s.Exclude, false); err != nil {
		return s, err
	}
	s.Limits, err = s.Limits.normalize()
	return s, err
}

func (l Limits) normalize() (Limits, error) {
	bad := false
	pick := func(v, def, limit int64) int64 {
		if v < 0 || v > limit {
			bad = true
		}
		if v == 0 {
			return def
		}
		return v
	}
	d, m := DefaultLimits, maxLimits
	l.Entries = int(pick(int64(l.Entries), int64(d.Entries), int64(m.Entries)))
	l.Depth = int(pick(int64(l.Depth), int64(d.Depth), int64(m.Depth)))
	l.FileHashBytes = pick(l.FileHashBytes, d.FileHashBytes, m.FileHashBytes)
	l.TotalHashBytes = pick(l.TotalHashBytes, d.TotalHashBytes, m.TotalHashBytes)
	l.Duration = time.Duration(pick(int64(l.Duration), int64(d.Duration), int64(m.Duration)))
	l.Workers = int(pick(int64(l.Workers), int64(d.Workers), int64(m.Workers)))
	if bad {
		return l, errors.New("a snapshot limit is out of range")
	}
	return l, nil
}

// Protection is the fixed handling of sensitive paths. It recognises names,
// not contents.
type Protection int

// Protection levels.
const (
	Open         Protection = iota
	MetadataOnly            // recorded but never opened
	Excluded                // not recorded at all
)

var (
	excludedNames = map[string]bool{".gnupg": true, ".mozilla": true, ".thunderbird": true, ".password-store": true, ".aws": true, ".azure": true, ".kube": true,
		".netrc": true, ".git-credentials": true, ".pgpass": true, ".pypirc": true, ".bash_history": true, ".zsh_history": true, ".python_history": true, ".mysql_history": true,
		".psql_history": true, ".node_repl_history": true, ".sqlite_history": true, ".lesshst": true, ".viminfo": true, ".wget-hsts": true, ".electrum": true, ".bitcoin": true, ".vault-token": true}
	excludedParts = []string{"/.config/google-chrome", "/.config/chromium", "/.config/BraveSoftware", "/.config/microsoft-edge", "/.config/vivaldi", "/.config/opera", "/.config/gcloud",
		"/.config/gh/", "/.config/op/", "/.config/rclone", "/.config/Bitwarden", "/.config/1Password", "/.config/keepassxc", "/.docker/config.json", "/.local/share/keyrings", "/.local/share/kwalletd",
		"/.local/share/fish/fish_history", "/.local/state/instra", "/snap/firefox", "/snap/chromium", "/.var/app/"}
	metadataPaths = []string{"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh", "/etc/ssl/private", "/etc/security/opasswd",
		"/etc/NetworkManager/system-connections", "/etc/wireguard", "/etc/openvpn", "/etc/letsencrypt", "/etc/krb5.keytab", "/etc/ppp/chap-secrets", "/etc/ppp/pap-secrets", "/etc/credstore", "/etc/credstore.encrypted"}
	metadataExt = map[string]bool{".key": true, ".pem": true, ".p12": true, ".pfx": true, ".jks": true, ".keytab": true, ".ovpn": true}
)

// Protect classifies an absolute, clean path.
func Protect(p string) Protection {
	for part := range strings.SplitSeq(p, "/") {
		if excludedNames[part] {
			return Excluded
		}
	}
	for _, x := range excludedParts {
		if strings.Contains(p+"/", x) {
			return Excluded
		}
	}
	ext := strings.ToLower(path.Ext(p))
	if ext == ".kdbx" {
		return Excluded
	}
	if strings.Contains(p+"/", "/.ssh/") || metadataExt[ext] && !Under(p, "/etc/ssl/certs") ||
		slices.ContainsFunc(metadataPaths, func(m string) bool { return Under(p, m) }) {
		return MetadataOnly
	}
	return Open
}

// TargetStatus is the authorisation decision for one suggested path.
type TargetStatus string

// Target decisions.
const (
	TargetAccepted   TargetStatus = "accepted"
	TargetUnapproved TargetStatus = "not_authorized"
	TargetProtected  TargetStatus = "protected"
	TargetRejected   TargetStatus = "rejected"
)

// Target is a path suggested by an inspected artifact.
type Target struct {
	Path   Path         `json:"path"`
	Status TargetStatus `json:"status"`
	Hash   bool         `json:"hash,omitempty"`
	Reason string       `json:"reason,omitempty"`
}

// TargetPolicy holds what the user has authorised.
type TargetPolicy struct {
	Home        string
	Aliases     map[string]string
	Roots       []Path // approved snapshot roots
	Approved    []Path // locations approved by option or configuration
	HashTargets bool
}

// boundary lists system locations where software is normally installed.
var boundary = []string{"/usr", "/opt", "/etc", "/var/lib/systemd"}

// AuthorizeTargets decides which artifact-derived paths may be looked at. It
// works on text only and never touches the filesystem.
func AuthorizeTargets(raw []string, p TargetPolicy) []Target {
	seen := map[string]bool{}
	var out []Target
	in := func(x string, list []Path) bool {
		return slices.ContainsFunc(list, func(r Path) bool { return Under(x, string(r)) })
	}
	for _, r := range raw {
		c, err := checkPath(r, p.Home)
		if err == nil && slices.Contains(strings.Split(r, "/"), "..") {
			err = errors.New("the path contains '..'")
		}
		if err == nil && refused(c) {
			err = errors.New("virtual filesystems are never read")
		}
		if err != nil {
			if key := "bad:" + r; !seen[key] {
				seen[key] = true
				out = append(out, Target{Path: Path(r[:min(len(r), maxPathBytes)]), Status: TargetRejected, Reason: err.Error()})
			}
			continue
		}
		direct := Protect(c)
		c = Canonical(c, p.Aliases)
		if seen[c] {
			continue
		}
		seen[c] = true
		t := Target{Path: Path(c), Status: TargetAccepted}
		level := max(direct, Protect(c))
		inRoots := in(c, p.Roots)
		switch {
		case level == Excluded:
			t.Status, t.Reason = TargetProtected, "the location is always excluded"
		case !inRoots && !in(c, p.Approved) && !slices.ContainsFunc(boundary, func(b string) bool { return Under(c, b) }):
			t.Status, t.Reason = TargetUnapproved, "outside the approved locations; approve it explicitly to include it"
		default:
			t.Hash = level == Open && (inRoots || p.HashTargets)
		}
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b Target) int { return strings.Compare(string(a.Path), string(b.Path)) })
	return out
}

// ApprovedLocations validates s.Roots as locations approved for targets.
func (s Scope) ApprovedLocations(home string, aliases map[string]string) ([]Path, error) {
	if len(s.Roots) == 0 {
		return nil, nil
	}
	n, err := Scope{Roots: s.Roots}.Normalize(home, aliases)
	return n.Roots, err
}
