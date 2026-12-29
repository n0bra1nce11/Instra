package platform

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Identity is the context a snapshot belongs to.
type Identity struct {
	HostID   string // hash derived from the machine ID, never the ID itself
	Hostname string
	OS       string
	Kernel   string
	UID      int
	User     string
	Home     string
}

// Host supplies system state. Tests use a fixture.
type Host interface {
	Identity() (Identity, error)
	RootAliases() map[string]string // e.g. "/bin" -> "/usr/bin"
	Packages(ctx context.Context) (pkgs []DpkgPackage, malformed int, err error)
	Units(ctx context.Context, userManager bool) ([]Unit, error)
	Sockets(ctx context.Context) (sockets []Socket, malformed int, err error)
	EphemeralPorts() (low, high int)
}

// Linux reads the running system.
type Linux struct{}

// Identity implements Host.
func (Linux) Identity() (Identity, error) {
	id := Identity{UID: os.Geteuid(), OS: "Linux"}
	u, err := user.Current()
	if err != nil {
		return id, fmt.Errorf("cannot identify the current user: %w", err)
	}
	id.User, id.Home = u.Username, filepath.Clean(u.HomeDir)
	if raw, err := os.ReadFile("/etc/machine-id"); err == nil {
		sum := sha256.Sum256(append([]byte("instra-host-v1:"), bytes.TrimSpace(raw)...))
		id.HostID = hex.EncodeToString(sum[:8])
	}
	id.Hostname, _ = os.Hostname()
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		for line := range strings.Lines(string(raw)) {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PRETTY_NAME="); ok {
				id.OS = strings.Trim(v, `"'`)
			}
		}
	}
	var un unix.Utsname
	if unix.Uname(&un) == nil {
		id.Kernel = unix.ByteSliceToString(un.Release[:])
	}
	return id, nil
}

// RootAliases implements Host for the fixed set of merged-/usr links.
func (Linux) RootAliases() map[string]string {
	out := map[string]string{}
	for _, n := range []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"} {
		if t, err := os.Readlink("/" + n); err == nil && strings.TrimPrefix(t, "/") == "usr/"+n {
			out["/"+n] = "/usr/" + n
		}
	}
	return out
}

// DpkgPackage is one entry of the package database.
type DpkgPackage struct{ Name, Version, Architecture, Status string }

// Packages implements Host.
func (Linux) Packages(ctx context.Context) ([]DpkgPackage, int, error) {
	f, err := os.Open("/var/lib/dpkg/status")
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	return ParseDpkgStatus(ctx, io.LimitReader(f, 256<<20))
}

// ParseDpkgStatus parses the dpkg status format and counts malformed entries.
func ParseDpkgStatus(ctx context.Context, r io.Reader) (out []DpkgPackage, malformed int, err error) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 64<<10), 4<<20)
	var p DpkgPackage
	started := false
	flush := func() {
		if started {
			if p.Name == "" || p.Version == "" && !strings.Contains(p.Status, "not-installed") || p.Status == "" {
				malformed++
			} else {
				out = append(out, p)
			}
		}
		p, started = DpkgPackage{}, false
	}
	for n := 0; s.Scan(); n++ {
		if n%4096 == 0 && ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		line := s.Text()
		if line == "" {
			flush()
			continue
		}
		started = true
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		name, v, _ := strings.Cut(line, ":")
		v = strings.TrimSpace(v)
		switch name {
		case "Package":
			p.Name = v
		case "Version":
			p.Version = v
		case "Architecture":
			p.Architecture = v
		case "Status":
			p.Status = v
		}
	}
	flush()
	return out, malformed, s.Err()
}

// Unit is one systemd unit.
type Unit struct{ Name, Load, Active, Sub, Enabled string }

const systemctl = "/usr/bin/systemctl"

// UnitTypes are the unit types that Units lists.
var UnitTypes = []string{"service", "socket", "timer", "path"}

// Units implements Host using fixed systemctl queries.
func (Linux) Units(ctx context.Context, userManager bool) ([]Unit, error) {
	manager, env := "--system", []string{"LC_ALL=C"}
	if userManager {
		dir := safeRuntimeDir()
		if dir == "" {
			return nil, fmt.Errorf("user service manager: %w", fs.ErrNotExist)
		}
		manager, env = "--user", append(env, "XDG_RUNTIME_DIR="+dir)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	types := "--type=" + strings.Join(UnitTypes, ",")
	list, err := run(ctx, systemctl, env, 32<<20, manager, "list-units", "--all", types, "--no-pager", "--output=json")
	if err != nil {
		return nil, err
	}
	files, err := run(ctx, systemctl, env, 32<<20, manager, "list-unit-files", types, "--no-pager", "--output=json")
	if err != nil {
		return nil, err
	}
	return ParseUnits(list, files)
}

// ParseUnits joins the output of list-units and list-unit-files.
func ParseUnits(list, files []byte) ([]Unit, error) {
	var units []struct{ Unit, Load, Active, Sub string }
	var unitFiles []struct {
		UnitFile string `json:"unit_file"`
		State    string `json:"state"`
	}
	if err := json.Unmarshal(list, &units); err != nil {
		return nil, fmt.Errorf("unexpected output from systemctl list-units: %w", err)
	}
	if err := json.Unmarshal(files, &unitFiles); err != nil {
		return nil, fmt.Errorf("unexpected output from systemctl list-unit-files: %w", err)
	}
	m := map[string]*Unit{}
	for _, u := range units {
		if u.Load == "not-found" {
			continue // only mentioned by another unit; it does not exist
		}
		m[u.Unit] = &Unit{Name: u.Unit, Load: u.Load, Active: u.Active, Sub: u.Sub}
	}
	for _, f := range unitFiles {
		if m[f.UnitFile] == nil {
			m[f.UnitFile] = &Unit{Name: f.UnitFile}
		}
		m[f.UnitFile].Enabled = f.State
	}
	out := make([]Unit, 0, len(m))
	for _, u := range m {
		out = append(out, *u)
	}
	slices.SortFunc(out, func(a, b Unit) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// safeRuntimeDir returns XDG_RUNTIME_DIR if it is a private directory owned by
// the current user.
func safeRuntimeDir() string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = "/run/user/" + strconv.Itoa(os.Geteuid())
	}
	var s unix.Stat_t
	if !filepath.IsAbs(dir) || unix.Lstat(dir, &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFDIR || int(s.Uid) != os.Geteuid() || s.Mode&0o077 != 0 {
		return ""
	}
	return dir
}

// limitedBuffer refuses output beyond a limit. The buffer is deliberately not
// embedded: that would expose ReadFrom, which io.Copy uses to bypass Write.
type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	truncate bool // drop the excess instead of failing
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		if b.truncate {
			return len(p), nil
		}
		return 0, errors.New("output is too large")
	}
	return b.buf.Write(p)
}

// run executes a fixed program with a fixed environment, no input, and bounded
// output. Callers must never pass text that comes from an inspected artifact.
func run(ctx context.Context, program string, env []string, limit int, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, program, args...)
	out, errOut := &limitedBuffer{limit: limit}, &limitedBuffer{limit: 4096, truncate: true}
	c.Env, c.Dir, c.Stdout, c.Stderr, c.WaitDelay = env, "/", out, errOut, 2*time.Second
	if env == nil {
		c.Env = []string{}
	}
	if err := c.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if msg := strings.TrimSpace(errOut.buf.String()); msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return out.buf.Bytes(), nil
}

// Socket is one local TCP listener or UDP binding.
type Socket struct {
	Protocol string
	Address  netip.Addr
	Port     int
	UID      int
	Inode    string
	Process  string // empty when it could not be determined
}

// Sockets implements Host.
func (Linux) Sockets(ctx context.Context) ([]Socket, int, error) {
	var out []Socket
	bad, opened := 0, 0
	var firstErr error
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open("/proc/self/net/" + proto)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) || !strings.HasSuffix(proto, "6") { // IPv6 may be disabled
				firstErr = cmp.Or(firstErr, err)
			}
			continue
		}
		s, n, err := ParseProcNet(io.LimitReader(f, 64<<20), proto)
		f.Close()
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		opened++
		bad += n
		out = append(out, s...)
	}
	if firstErr != nil {
		return nil, 0, firstErr
	}
	if opened == 0 {
		return nil, 0, fs.ErrNotExist
	}
	owners := socketOwners(ctx)
	for i := range out {
		out[i].Process = owners[out[i].Inode]
	}
	return out, bad, ctx.Err()
}

// ParseProcNet parses /proc/net/{tcp,udp}[6]. TCP sockets are kept only when
// listening, and UDP sockets only when not connected.
func ParseProcNet(r io.Reader, proto string) (out []Socket, malformed int, err error) {
	s := bufio.NewScanner(r)
	want := "0A"
	if strings.HasPrefix(proto, "udp") {
		want = "07"
	}
	for first := true; s.Scan(); first = false {
		if first {
			continue
		}
		f := strings.Fields(s.Text())
		if len(f) < 10 {
			malformed++
			continue
		}
		if f[3] != want {
			continue
		}
		host, port, ok := strings.Cut(f[1], ":")
		addr, e1 := kernelAddress(host)
		p, e2 := strconv.ParseUint(port, 16, 16)
		uid, e3 := strconv.Atoi(f[7])
		if !ok || e1 != nil || e2 != nil || e3 != nil {
			malformed++
			continue
		}
		out = append(out, Socket{Protocol: strings.TrimSuffix(proto, "6"), Address: addr, Port: int(p), UID: uid, Inode: f[9]})
	}
	return out, malformed, s.Err()
}

// kernelAddress decodes the kernel's host-order 32-bit groups.
func kernelAddress(s string) (netip.Addr, error) {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 4 && len(raw) != 16 {
		return netip.Addr{}, errors.New("invalid address")
	}
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	a, _ := netip.AddrFromSlice(raw)
	return a, nil
}

// socketOwners maps socket inodes to process names where permitted.
func socketOwners(ctx context.Context) map[string]string {
	out := map[string]string{}
	procs, _ := filepath.Glob("/proc/[0-9]*")
	for _, p := range procs {
		if ctx.Err() != nil {
			return out
		}
		fds, err := os.ReadDir(p + "/fd")
		if err != nil {
			continue
		}
		name := ""
		for _, fd := range fds {
			t, err := os.Readlink(p + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(t, "socket:[") {
				continue
			}
			if name == "" {
				raw, _ := os.ReadFile(p + "/comm")
				name = cmp.Or(strings.TrimSpace(string(raw)), "unknown")
			}
			out[strings.TrimSuffix(strings.TrimPrefix(t, "socket:["), "]")] = name
		}
	}
	return out
}

// EphemeralPorts implements Host.
func (Linux) EphemeralPorts() (low, high int) {
	low, high = 32768, 60999
	if raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		_, _ = fmt.Sscan(string(raw), &low, &high)
	}
	return low, high
}
