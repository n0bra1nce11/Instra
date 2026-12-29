package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, body string, mode os.FileMode) (Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestDefaults(t *testing.T) {
	c, err := load(t, "", 0o600)
	if err != nil || c.UI.Address != "127.0.0.1:9877" || c.Storage.MaxMiB != 2048 || c.UI.IdleMinutes != 60 {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestValues(t *testing.T) {
	c, err := load(t, "[ui]\naddress = \"127.0.0.1:0\"\n[snapshot]\nroots = [\"/etc\"]\napproved_targets = [\"/srv/app\"]\nmax_seconds = 60\n[inspect]\nmax_package_mib = 10\n[rules]\nfiles = [\"/x/r.yaml\"]\n[storage]\nmax_mib = 100\nkeep_last = 5\n", 0o600)
	if err != nil || c.Snapshot.Roots[0] != "/etc" || c.Snapshot.ApprovedTargets[0] != "/srv/app" || c.Rules.Files[0] != "/x/r.yaml" || c.Storage.KeepLast != 5 || c.UI.Address != "127.0.0.1:0" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestConfigRejectsUnknownKeysAndNonLoopback(t *testing.T) {
	for name, body := range map[string]string{"unknown": "[ui]\nadress = \"x\"\n", "syntax": "[ui", "any address": "[ui]\naddress = \"0.0.0.0:9877\"\n", "all v6": "[ui]\naddress = \"[::]:1\"\n",
		"lan": "[ui]\naddress = \"192.168.1.2:1\"\n", "name": "[ui]\naddress = \"localhost:1\"\n", "no port": "[ui]\naddress = \"127.0.0.1\"\n", "port": "[ui]\naddress = \"127.0.0.1:99999\"\n",
		"negative": "[storage]\nmax_mib = -1\n", "tiny": "[storage]\nmax_mib = 1\n", "idle": "[ui]\nidle_minutes = 100000\n", "relative root": "[snapshot]\nroots = [\"etc\"]\n", "relative rule": "[rules]\nfiles = [\"r.yaml\"]\n"} {
		if _, err := load(t, body, 0o600); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNestedConfigIsRefusedQuickly(t *testing.T) {
	for name, body := range map[string]string{"tables": strings.Repeat("{a=", 12_000), "arrays": "x=" + strings.Repeat("[", 20_000), "keys": strings.Repeat("a.", 20_000) + "a=1", "size": "# " + strings.Repeat("x", 100<<10)} {
		start := time.Now()
		if _, err := load(t, body, 0o600); err == nil || time.Since(start) > 200*time.Millisecond {
			t.Errorf("%s: %v after %s", name, err, time.Since(start))
		}
	}
}

func TestUntrustedConfigFileRefused(t *testing.T) {
	if _, err := load(t, "", 0o666); err == nil || !strings.Contains(err.Error(), "write") {
		t.Errorf("a file that others can write must be refused: %v", err)
	}
	_, err := load(t, "", 0o664)
	if private := os.Getgid() == os.Getuid(); private != (err == nil) {
		t.Errorf("group write is fine only for a user-private group: %v", err)
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("directory accepted")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a named file must exist")
	}
}

func TestDefaultLocations(t *testing.T) {
	d := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("XDG_STATE_HOME", d)
	if c, err := Load(""); err != nil || c.UI.Address == "" {
		t.Errorf("a missing default file is fine: %v", err)
	}
	if s, err := StateDir(); err != nil || s != d+"/instra" {
		t.Errorf("%q %v", s, err)
	}
	t.Setenv("XDG_STATE_HOME", "relative")
	t.Setenv("HOME", d)
	if s, _ := StateDir(); s != d+"/.local/state/instra" {
		t.Errorf("a relative XDG path must be ignored: %q", s)
	}
}
