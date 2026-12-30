// Command bench measures the real instra binary with generated datasets and
// prints Markdown. It works only inside its own temporary directory.
// Usage: go run ./scripts/bench BINARY WORKDIR
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/n0bra1nce11/instra/internal/packages/debtest"
)

type bench struct{ bin, dir string }

func main() {
	if len(os.Args) == 3 && os.Args[1] == "generate" {
		(&bench{"", os.Args[2]}).generate()
		return
	}
	if len(os.Args) != 3 {
		fail(fmt.Errorf("usage: bench BINARY WORKDIR"))
	}
	bin, err := filepath.Abs(os.Args[1])
	fail(err)
	parent, err := filepath.Abs(os.Args[2])
	fail(err)
	workdir, err = os.MkdirTemp(parent, "bench-")
	fail(err)
	defer os.RemoveAll(workdir)
	// A separate process creates the data. Linux counts the size of the parent
	// at fork as peak memory of the child, so this one has to stay small.
	self, err := os.Executable()
	fail(err)
	out, err := exec.Command(self, "generate", workdir).CombinedOutput()
	if err != nil {
		fail(fmt.Errorf("generate: %w: %s", err, out))
	}
	(&bench{bin, workdir}).run()
}

var workdir string

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		if workdir != "" {
			os.RemoveAll(workdir)
		}
		os.Exit(1)
	}
}

func (b *bench) p(s string) string { return filepath.Join(b.dir, s) }

func (b *bench) cmd(args ...string) *exec.Cmd {
	c := exec.Command(b.bin, args...)
	c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + b.p("home"), "XDG_STATE_HOME=" + b.p("state"), "XDG_CONFIG_HOME=" + b.p("config"), "XDG_RUNTIME_DIR=" + b.p("run")}
	return c
}

// measure runs the command n times and prints one table row. "%d" in an
// argument becomes the number of the run.
func (b *bench) measure(what string, n int, args ...string) {
	var times []time.Duration
	var rss int64
	for i := range n {
		now := slices.Clone(args)
		for k := range now {
			now[k] = strings.ReplaceAll(now[k], "%d", strconv.Itoa(i))
		}
		c := b.cmd(now...)
		var stderr bytes.Buffer
		c.Stderr = &stderr
		start := time.Now()
		if err := c.Run(); err != nil {
			fail(fmt.Errorf("%s: %w: %s", what, err, stderr.String()))
		}
		times = append(times, time.Since(start))
		rss = max(rss, c.ProcessState.SysUsage().(*syscall.Rusage).Maxrss)
	}
	slices.Sort(times)
	fmt.Printf("| %s | %d | %s | %s | %s | %d MiB |\n", what, n, ms(times[n/2]), ms(times[0]), ms(times[n-1]), rss/1024)
}

func ms(d time.Duration) string { return fmt.Sprintf("%.0f ms", float64(d)/1e6) }

func (b *bench) write(name string, data []byte) {
	fail(os.MkdirAll(filepath.Dir(b.p(name)), 0o700))
	fail(os.WriteFile(b.p(name), data, 0o600))
}

func script(size int) []byte {
	const block = `
PREFIX=/opt/demo%d
sudo mkdir -p "$PREFIX/bin"
if [ -d /etc/systemd/system ]; then
  sudo install -m 0755 demo "$PREFIX/bin/demo"
  sudo systemctl enable demo%d.service
fi
curl -fsSL https://downloads.example.test/%d -o /tmp/demo%d
echo "$PREFIX" >> ~/.profile
`
	b := bytes.NewBufferString("#!/bin/bash\n")
	for i := 0; b.Len() < size-len(block)-40; i++ {
		fmt.Fprintf(b, block, i, i, i, i)
	}
	return b.Bytes()
}

func deb(files int, payload int) []byte {
	s := debtest.Spec{Control: debtest.Control, Scripts: map[string]string{"postinst": "#!/bin/sh\nset -e\nsystemctl enable demo.service\n"}}
	for i := range files {
		s.Files = append(s.Files, debtest.Entry{Name: fmt.Sprintf("./usr/share/demo/%03d/item-%06d.txt", i%500, i), Body: fmt.Sprint("harmless ", i)})
	}
	if payload > 0 {
		raw := make([]byte, payload)
		r := rand.NewChaCha8([32]byte{1})
		_, _ = r.Read(raw)
		s.Files = append(s.Files, debtest.Entry{Name: "./usr/lib/demo/payload.bin", Body: string(raw)})
	}
	return debtest.Build(s)
}

func (b *bench) tree(name string, n int) {
	for i := range n {
		b.write(fmt.Sprintf("%s/%03d/file-%06d", name, i%500, i), []byte("x"))
	}
}

func (b *bench) size() int64 {
	var n int64
	all, _ := filepath.Glob(b.p("state/instra/*"))
	for _, f := range all {
		if st, err := os.Stat(f); err == nil && st.Mode().IsRegular() {
			n += st.Size()
		}
	}
	return n
}

func (b *bench) generate() {
	for _, d := range []string{"home", "state", "config", "run"} {
		fail(os.MkdirAll(b.p(d), 0o700))
	}
	b.write("small.sh", script(4<<10))
	b.write("large.sh", script(1<<20))
	b.write("small.deb", deb(150, 0))
	b.write("many.deb", deb(100_000, 0))
	b.write("big.deb", deb(10, 256<<20))
	b.tree("t10", 10_000)
	b.tree("t100", 100_000)
}

func (b *bench) run() {
	fmt.Println("| Operation | Runs | Median | Fastest | Slowest | Peak memory |\n|---|---:|---:|---:|---:|---:|")
	b.measure("Start and print the version", 20, "version")
	b.measure("Inspect a 4 KiB script", 20, "inspect", b.p("small.sh"), "--no-save", "--quiet")
	b.measure("Inspect a 1 MiB script (size limit)", 5, "inspect", b.p("large.sh"), "--no-save", "--quiet")
	b.measure("Inspect a package with 150 files", 20, "inspect", b.p("small.deb"), "--no-save", "--quiet")
	b.measure("Inspect a package with 100,000 files", 5, "inspect", b.p("many.deb"), "--no-save", "--quiet")
	b.measure("Inspect a package with a 256 MiB random payload", 5, "inspect", b.p("big.deb"), "--no-save", "--quiet")
	b.measure("Inspect and store a 4 KiB script", 10, "inspect", b.p("small.sh"), "--quiet")

	before := b.size()
	b.measure("Snapshot of 10,000 files", 5, "snapshot", "create", "--name", "a%d", "--component", "filesystem", "--root", b.p("t10"), "--quiet")
	after10 := b.size()
	b.measure("Snapshot of 100,000 files", 3, "snapshot", "create", "--name", "b%d", "--component", "filesystem", "--root", b.p("t100"), "--quiet")
	after100 := b.size()
	for i := range 1000 { // 1,000 changed, added and removed files
		b.write(fmt.Sprintf("t100/%03d/file-%06d", i%500, i), []byte("changed"))
		b.write(fmt.Sprintf("t100/%03d/new-%06d", i%500, i), []byte("new"))
		fail(os.Remove(b.p(fmt.Sprintf("t100/%03d/file-%06d", i%500, 50_000+i))))
	}
	fail(b.cmd("snapshot", "create", "--name", "c", "--component", "filesystem", "--root", b.p("t100"), "--quiet").Run())
	b.measure("Compare snapshots of 100,000 files with 3,000 changes", 5, "diff", "b0", "c", "--quiet")
	id := b.latest()
	for _, f := range []string{"json", "html", "markdown"} {
		b.measure("Export that comparison as "+f, 5, "report", "export", id, "--format", f)
	}
	fmt.Printf("\nDatabase growth: %.1f MiB for each snapshot of 10,000 files, %.1f MiB for each of 100,000.\n", float64(after10-before)/5/(1<<20), float64(after100-after10)/3/(1<<20))
	b.ui()
}

func (b *bench) latest() string {
	out, err := b.cmd("history", "--json", "--limit", "1").Output()
	fail(err)
	var v struct{ Assessments []struct{ ID string } }
	fail(json.Unmarshal(out, &v))
	if len(v.Assessments) != 1 {
		fail(fmt.Errorf("no assessment in history"))
	}
	return v.Assessments[0].ID
}

// ui measures the start, the API and idle use of the workspace.
func (b *bench) ui() {
	c := b.cmd("ui", "--json", "--address", "127.0.0.1:0")
	out, err := c.StdoutPipe()
	fail(err)
	start := time.Now()
	fail(c.Start())
	defer func() {
		_ = c.Process.Signal(syscall.SIGINT)
		_ = c.Wait()
	}()
	var v struct{ URL string }
	fail(json.NewDecoder(out).Decode(&v))
	ready := time.Since(start)
	base, token, _ := strings.Cut(v.URL, "/#token=")
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	key := ""
	call := func(method, path, body string) []byte {
		q, err := http.NewRequest(method, base+path, strings.NewReader(body))
		fail(err)
		q.Header.Set("Origin", base)
		q.Header.Set("Content-Type", "application/json")
		q.Header.Set("X-Instra-Key", key)
		r, err := client.Do(q)
		fail(err)
		defer r.Body.Close()
		data, err := io.ReadAll(r.Body)
		fail(err)
		if r.StatusCode >= 300 {
			fail(fmt.Errorf("%s: %s: %s", path, r.Status, data))
		}
		return data
	}
	var s struct{ Key string }
	fail(json.Unmarshal(call("POST", "/api/v1/session", `{"token":"`+token+`"}`), &s))
	key = s.Key
	var times []time.Duration
	for range 50 {
		t := time.Now()
		call("GET", "/api/v1/overview", "")
		times = append(times, time.Since(t))
	}
	slices.Sort(times)
	cpu := func() int64 {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", c.Process.Pid))
		fail(err)
		f := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))
		u, _ := strconv.ParseInt(f[11], 10, 64)
		k, _ := strconv.ParseInt(f[12], 10, 64)
		return (u + k) * 10 // clock ticks are 10 ms on Linux
	}
	rss := ""
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", c.Process.Pid))
	fail(err)
	for l := range strings.Lines(string(status)) {
		if v, ok := strings.CutPrefix(l, "VmRSS:"); ok {
			rss = strings.TrimSpace(v)
		}
	}
	before := cpu()
	time.Sleep(15 * time.Second)
	fmt.Printf("\nWorkspace: ready %s after start. Overview API: median %.1f ms, slowest %.1f ms of 50. Idle: %s resident, %d ms of CPU time in 15 s.\n",
		ms(ready), float64(times[25])/1e6, float64(times[49])/1e6, rss, cpu()-before)
}
