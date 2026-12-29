// Package config loads Instra's optional TOML configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
)

// Config holds every setting. Zero limits mean the documented default.
type Config struct {
	Path     string   `toml:"-" json:"path,omitempty"`
	Storage  Storage  `toml:"storage" json:"storage"`
	Snapshot Snapshot `toml:"snapshot" json:"snapshot"`
	Inspect  Inspect  `toml:"inspect" json:"inspect"`
	Rules    Rules    `toml:"rules" json:"rules"`
	UI       UI       `toml:"ui" json:"ui"`
}

// Storage bounds the database. Retention applies only to "history prune".
type Storage struct {
	MaxMiB     int64 `toml:"max_mib" json:"max_mib"`
	KeepLast   int   `toml:"keep_last" json:"keep_last"`
	MaxAgeDays int   `toml:"max_age_days" json:"max_age_days"`
}

// Snapshot sets the default scope.
type Snapshot struct {
	Components      []string `toml:"components" json:"components"`
	Roots           []string `toml:"roots" json:"roots"`
	Exclude         []string `toml:"exclude" json:"exclude"`
	ApprovedTargets []string `toml:"approved_targets" json:"approved_targets"`
	HashTargets     bool     `toml:"hash_targets" json:"hash_targets"`
	MaxEntries      int      `toml:"max_entries" json:"max_entries"`
	MaxDepth        int      `toml:"max_depth" json:"max_depth"`
	MaxFileHashMiB  int64    `toml:"max_file_hash_mib" json:"max_file_hash_mib"`
	MaxTotalHashMiB int64    `toml:"max_total_hash_mib" json:"max_total_hash_mib"`
	MaxSeconds      int      `toml:"max_seconds" json:"max_seconds"`
}

// Inspect bounds artifact inspection.
type Inspect struct {
	MaxPackageMiB  int64 `toml:"max_package_mib" json:"max_package_mib"`
	MaxUnpackedMiB int64 `toml:"max_unpacked_mib" json:"max_unpacked_mib"`
	MaxEntries     int   `toml:"max_entries" json:"max_entries"`
	MaxSeconds     int   `toml:"max_seconds" json:"max_seconds"`
}

// Rules lists additional rule files.
type Rules struct {
	Files []string `toml:"files" json:"files"`
}

// UI configures the local workspace.
type UI struct {
	Address     string `toml:"address" json:"address"`
	IdleMinutes int    `toml:"idle_minutes" json:"idle_minutes"`
}

const maxFile = 64 << 10

// Default returns the built-in configuration.
func Default() Config {
	return Config{Storage: Storage{MaxMiB: 2048}, UI: UI{Address: "127.0.0.1:9877", IdleMinutes: 60}, Inspect: Inspect{MaxPackageMiB: 512, MaxUnpackedMiB: 4096, MaxEntries: 200_000, MaxSeconds: 120}}
}

func xdg(variable, fallback string) (string, error) {
	if v := os.Getenv(variable); filepath.IsAbs(v) {
		return filepath.Join(v, "instra"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.New("cannot find the home directory; set HOME or use --state-dir and --config")
	}
	return filepath.Join(home, fallback, "instra"), nil
}

// StateDir returns the default state directory.
func StateDir() (string, error) { return xdg("XDG_STATE_HOME", ".local/state") }

// Load reads a configuration file. An empty path means the default location,
// where the file is optional.
func Load(path string) (Config, error) {
	c := Default()
	optional := path == ""
	if optional {
		dir, err := xdg("XDG_CONFIG_HOME", ".config")
		if err != nil {
			return c, err
		}
		path = filepath.Join(dir, "config.toml")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if optional && errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("cannot open the configuration file: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return c, err
	}
	owner, _ := st.Sys().(*syscall.Stat_t)
	switch {
	case !st.Mode().IsRegular():
		return c, fmt.Errorf("the configuration %s is not a regular file", path)
	case st.Mode().Perm()&0o002 != 0 || st.Mode().Perm()&0o020 != 0 && (owner == nil || owner.Gid != owner.Uid): // a user-private group is fine
		return c, fmt.Errorf("other users can write to the configuration file %s; run: chmod go-w on it", path)
	case owner != nil && owner.Uid != 0 && int(owner.Uid) != os.Geteuid():
		return c, fmt.Errorf("the configuration file %s belongs to another user", path)
	case st.Size() > maxFile:
		return c, fmt.Errorf("the configuration file %s is too large", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return c, err
	}
	if tooDeep(raw) {
		return c, fmt.Errorf("invalid configuration %s: the settings are nested too deeply", path)
	}
	md, err := toml.Decode(string(raw), &c)
	if err != nil {
		return c, fmt.Errorf("invalid configuration %s: %w", path, err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return c, fmt.Errorf("invalid configuration %s: unknown setting %q", path, u[0].String())
	}
	c.Path = path
	if err := c.Validate(); err != nil {
		return c, fmt.Errorf("invalid configuration %s: %w", path, err)
	}
	return c, nil
}

// tooDeep refuses nesting that no real configuration has, because the decoder
// needs time and memory that grow with the square of the depth.
func tooDeep(raw []byte) bool {
	const most = 16
	depth := 0
	for line := range strings.Lines(string(raw)) {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "#") {
			continue
		}
		key, _, _ := strings.Cut(line, "=")
		if strings.Count(key, ".") > most {
			return true
		}
		for _, r := range line {
			switch r {
			case '{', '[':
				if depth++; depth > most {
					return true
				}
			case '}', ']':
				depth = max(depth-1, 0)
			}
		}
	}
	return false
}

// Validate checks every value.
func (c Config) Validate() error {
	for _, l := range []struct {
		name        string
		v, min, max int64
	}{
		{"storage.max_mib", c.Storage.MaxMiB, 16, 1 << 20}, {"storage.keep_last", int64(c.Storage.KeepLast), 0, 1e6}, {"storage.max_age_days", int64(c.Storage.MaxAgeDays), 0, 36500},
		{"snapshot.max_entries", int64(c.Snapshot.MaxEntries), 0, 2_000_000}, {"snapshot.max_depth", int64(c.Snapshot.MaxDepth), 0, 128}, {"snapshot.max_file_hash_mib", c.Snapshot.MaxFileHashMiB, 0, 16 << 10},
		{"snapshot.max_total_hash_mib", c.Snapshot.MaxTotalHashMiB, 0, 1 << 20}, {"snapshot.max_seconds", int64(c.Snapshot.MaxSeconds), 0, 3600},
		{"inspect.max_package_mib", c.Inspect.MaxPackageMiB, 1, 16 << 10}, {"inspect.max_unpacked_mib", c.Inspect.MaxUnpackedMiB, 1, 64 << 10}, {"inspect.max_entries", int64(c.Inspect.MaxEntries), 1, 2_000_000},
		{"inspect.max_seconds", int64(c.Inspect.MaxSeconds), 1, 3600}, {"ui.idle_minutes", int64(c.UI.IdleMinutes), 1, 1440},
	} {
		if l.v < l.min || l.v > l.max {
			return fmt.Errorf("%s must be between %d and %d", l.name, l.min, l.max)
		}
	}
	for name, list := range map[string][]string{"snapshot.roots": c.Snapshot.Roots, "snapshot.exclude": c.Snapshot.Exclude, "snapshot.approved_targets": c.Snapshot.ApprovedTargets, "rules.files": c.Rules.Files} {
		for _, p := range list {
			if !filepath.IsAbs(p) && (len(p) < 2 || p[:2] != "~/") {
				return fmt.Errorf("%s: %q is not an absolute path", name, p)
			}
		}
	}
	return LoopbackAddress(c.UI.Address)
}

// LoopbackAddress accepts only a literal loopback IP address with a port.
func LoopbackAddress(s string) error {
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return fmt.Errorf("ui.address must look like 127.0.0.1:9877, not %q", s)
	}
	if !a.Addr().IsLoopback() || a.Addr().Zone() != "" || a.Addr().Is4In6() {
		return fmt.Errorf("ui.address must be a loopback address such as 127.0.0.1, not %s", a.Addr())
	}
	return nil
}

// Seconds converts a configured number of seconds.
func Seconds(n int) time.Duration { return time.Duration(n) * time.Second }
