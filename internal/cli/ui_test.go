package cli

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestUI(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- Execute(ctx, []string{"--state-dir", filepath.Join(e.dir, "state"), "--config", e.conf, "ui", "--address", "127.0.0.1:0"}, strings.NewReader(""), &out, &errb)
	}()
	link := regexp.MustCompile(`http://127\.0\.0\.1:\d+/#token=[A-Za-z0-9_-]{43}`)
	var url string
	for range 500 {
		if url = link.FindString(out.String()); url != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if url == "" {
		t.Fatalf("no link in %q %q", out.String(), errb.String())
	}
	base, token, _ := strings.Cut(url, "/#token=")
	q, _ := http.NewRequest("POST", base+"/api/v1/session", strings.NewReader(`{"token":"`+token+`"}`))
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set("Origin", base)
	r, err := http.DefaultClient.Do(q)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 || !strings.Contains(string(b), "key") {
		t.Errorf("%d %s", r.StatusCode, b)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("stopping the workspace is not an error: %d %s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("does not stop")
	}
	if strings.Contains(errb.String(), token) {
		t.Error("token in diagnostics")
	}
}

func TestUIRefusesOtherAddresses(t *testing.T) {
	e := newEnv(t)
	for _, a := range []string{"0.0.0.0:0", "localhost:0", "192.168.1.1:0", "x"} {
		e.code(ExitUsage, "ui", "--address", a)
	}
}
