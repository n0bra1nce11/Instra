package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestOpenDirRefusesSymlinks(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "real/sub"), 0o755)
	os.Symlink("real", filepath.Join(d, "link"))
	if f, err := OpenDir(filepath.Join(d, "real/sub")); err != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}
	for _, p := range []string{"link", "link/sub"} {
		if f, err := OpenDir(filepath.Join(d, p)); err == nil {
			f.Close()
			t.Errorf("%s: followed a symbolic link", p)
		} else if Reason(err) != "symlink" {
			t.Errorf("%s: reason %q (%v)", p, Reason(err), err)
		}
	}
	if _, err := OpenDir(filepath.Join(d, "none/x")); Reason(err) != "missing" {
		t.Errorf("reason %q", Reason(err))
	}
}

func TestOpenFileRefusesSpecialFiles(t *testing.T) {
	d := t.TempDir()
	syscall.Mkfifo(filepath.Join(d, "fifo"), 0o600)
	os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o600)
	os.Symlink("f", filepath.Join(d, "l"))
	dir, err := OpenDir(d)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if f, _, err := OpenFileAt(dir, "f"); err != nil {
		t.Error(err)
	} else {
		f.Close()
	}
	for _, n := range []string{"fifo", "l"} { // must return at once, not block
		if f, _, err := OpenFileAt(dir, n); err == nil {
			f.Close()
			t.Errorf("opened %s", n)
		}
	}
	st, err := StatAt(dir, "l")
	if err != nil || st.Type != "symlink" {
		t.Errorf("%+v %v", st, err)
	}
	if st, _ := StatAt(dir, "fifo"); st.Type != "fifo" {
		t.Errorf("%+v", st)
	}
}

func TestFilesystemInfo(t *testing.T) {
	d, err := OpenDir("/proc")
	if err != nil {
		t.Skip(err)
	}
	defer d.Close()
	if fs, err := Filesystem(d); err != nil || fs.Type != "proc" || !fs.Refused {
		t.Errorf("%+v %v", fs, err)
	}
}

const status = `Package: demo
Status: install ok installed
Architecture: amd64
Version: 1.2-1
Description: x
 Package: not-a-field

Package: old
Status: deinstall ok config-files
Architecture: all
Version: 1

Package: broken
Status: install ok half-installed
Version: 2
Architecture: amd64
Conffiles:
 /etc/x 0123
`

func TestDpkgStatusParse(t *testing.T) {
	pkgs, bad, err := ParseDpkgStatus(context.Background(), strings.NewReader(status+"\nVersion: 3\n\nPackage: arm\nArchitecture: arm64\nVersion: 4\nStatus: install ok installed"))
	if err != nil || bad != 1 || len(pkgs) != 4 {
		t.Fatalf("%v bad=%d %+v", err, bad, pkgs)
	}
	if pkgs[0] != (DpkgPackage{"demo", "1.2-1", "amd64", "install ok installed"}) || pkgs[2].Status != "install ok half-installed" || pkgs[3].Name != "arm" {
		t.Errorf("%+v", pkgs)
	}
}

func TestProcNetParse(t *testing.T) {
	const tcp = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:223D 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 118210662 1 0 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 42 1 0 100 0 0 10 0
   2: 0100007F:9000 0100007F:1234 01 00000000:00000000 00:00000000 00000000     0        0 43 1 0 100 0 0 10 0
   garbage line
`
	got, bad, err := ParseProcNet(strings.NewReader(tcp), "tcp")
	if err != nil || bad != 1 || len(got) != 2 {
		t.Fatalf("%v %d %+v", err, bad, got)
	}
	if got[0].Address.String() != "127.0.0.1" || got[0].Port != 8765 || got[0].UID != 1000 || got[0].Inode != "118210662" || got[1].Address.String() != "0.0.0.0" {
		t.Errorf("%+v", got)
	}
	const tcp6 = "h\n 0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 7\n" +
		" 1: 000080FE00000000FF005450B6010002:1F90 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 8\n"
	got, _, err = ParseProcNet(strings.NewReader(tcp6), "tcp6")
	if err != nil || len(got) != 2 || got[0].Address.String() != "::1" || got[1].Address.String() != "fe80::5054:ff:200:1b6" {
		t.Errorf("%v %+v", err, got)
	}
	const udp = "h\n 0: 3500007F:0035 00000000:0000 07 0:0 0:0 0 101 0 9\n 1: 0100007F:0036 0100007F:0035 01 0:0 0:0 0 101 0 10\n"
	if got, _, _ = ParseProcNet(strings.NewReader(udp), "udp"); len(got) != 1 || got[0].Address.String() != "127.0.0.53" {
		t.Errorf("connected UDP sockets are not bindings: %+v", got)
	}
}

func TestParseUnits(t *testing.T) {
	units, err := ParseUnits([]byte(`[{"unit":"a.service","load":"loaded","active":"active","sub":"running","description":"A"},{"unit":"ghost.service","load":"not-found","active":"inactive","sub":"dead"}]`),
		[]byte(`[{"unit_file":"a.service","state":"enabled","preset":null},{"unit_file":"b.timer","state":"disabled","preset":"enabled"}]`))
	if err != nil || len(units) != 2 || units[0].Active != "active" || units[0].Enabled != "enabled" || units[1].Name != "b.timer" || units[1].Active != "" {
		t.Fatalf("%v %+v", err, units)
	}
	if _, err := ParseUnits([]byte("Failed to connect"), []byte("[]")); err == nil {
		t.Error("bad output accepted")
	}
}

func TestRunBounded(t *testing.T) {
	if _, err := run(context.Background(), "/bin/sh", nil, 100, "-c", "yes"); err == nil {
		t.Error("oversized output accepted")
	}
	if out, err := run(context.Background(), "/usr/bin/env", []string{"A=b"}, 1000); err != nil || strings.TrimSpace(string(out)) != "A=b" {
		t.Errorf("environment leaked: %q %v", out, err)
	}
	if _, err := run(context.Background(), "/nonexistent/systemctl", nil, 100); Reason(err) != "missing" {
		t.Errorf("%v", err)
	}
}

func TestSafeRuntimeDir(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0o700)
	t.Setenv("XDG_RUNTIME_DIR", d)
	if safeRuntimeDir() != d {
		t.Error("valid directory rejected")
	}
	os.Chmod(d, 0o777)
	if safeRuntimeDir() == d {
		t.Error("world-writable runtime directory accepted")
	}
	t.Setenv("XDG_RUNTIME_DIR", "relative")
	if safeRuntimeDir() == "relative" {
		t.Error("relative runtime directory accepted")
	}
}
