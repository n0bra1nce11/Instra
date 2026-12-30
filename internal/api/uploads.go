package api

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxUploads = 1 << 30 // bytes held at once
	uploadLife = 15 * time.Minute
)

// uploadIdle is how long an upload may stall. Tests shorten it.
var uploadIdle = 30 * time.Second

// uploads holds artifacts sent by the browser until they are inspected. Every
// server has its own directory, protected by a lock that ends with the process.
type uploads struct {
	dir  string
	lock *os.File
	mu   sync.Mutex
	used int64
}

func newUploads(state string) (*uploads, error) {
	base := filepath.Join(state, "uploads")
	if err := os.Mkdir(base, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if st, err := os.Lstat(base); err != nil || !st.IsDir() {
		return nil, errors.Join(errors.New("the upload directory is not a directory"), err)
	}
	removeStale(base)
	dir, err := os.MkdirTemp(base, "run-")
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		os.RemoveAll(dir) //nolint:errcheck // our own empty directory
		return nil, err
	}
	return &uploads{dir: dir, lock: f}, nil
}

// removeStale deletes directories left by servers that no longer run.
func removeStale(base string) {
	list, _ := os.ReadDir(base)
	for _, d := range list {
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "run-") {
			continue
		}
		p := filepath.Join(base, d.Name())
		f, err := os.OpenFile(filepath.Join(p, "lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			continue
		}
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			os.RemoveAll(p) //nolint:errcheck // retried at the next start
		}
		f.Close()
	}
}

func (u *uploads) close() {
	os.RemoveAll(u.dir) //nolint:errcheck // removed at the next start otherwise
	u.lock.Close()
}

// idleReader extends the read deadline while data keeps arriving.
type idleReader struct {
	r   io.Reader
	c   *http.ResponseController
	end time.Time
}

func (i idleReader) Read(p []byte) (int, error) {
	d := time.Now().Add(uploadIdle)
	if d.After(i.end) {
		d = i.end
	}
	if err := i.c.SetReadDeadline(d); err != nil {
		return 0, err
	}
	return i.r.Read(p)
}

// receive stores a request body. The returned function deletes the file.
func (u *uploads) receive(w http.ResponseWriter, r *http.Request, limit int64) (f *os.File, remove func(), err error) {
	size := r.ContentLength
	switch {
	case size < 0:
		return nil, nil, &problem{http.StatusLengthRequired, "invalid_request", "The upload must state its size.", nil}
	case size == 0:
		return nil, nil, invalid("The file is empty.")
	case size > limit:
		return nil, nil, &problem{http.StatusRequestEntityTooLarge, "too_large", "The file is larger than the configured limit.", nil}
	}
	u.mu.Lock()
	full := u.used+size > maxUploads
	if !full {
		u.used += size
	}
	u.mu.Unlock()
	if full {
		return nil, nil, &problem{http.StatusTooManyRequests, "busy", "Too much uploaded data is waiting. Try again soon.", nil}
	}
	free := func() {
		u.mu.Lock()
		u.used -= size
		u.mu.Unlock()
	}
	f, err = os.CreateTemp(u.dir, "artifact-") // mode 0600
	if err != nil {
		free()
		return nil, nil, err
	}
	remove = sync.OnceFunc(func() {
		f.Close()
		os.Remove(f.Name()) //nolint:errcheck // the directory is removed at exit
		free()
	})
	body := idleReader{http.MaxBytesReader(w, r.Body, size), http.NewResponseController(w), time.Now().Add(uploadLife)}
	if _, err = io.Copy(f, body); err != nil {
		remove()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			err = &problem{http.StatusRequestTimeout, "timeout", "The upload stalled.", nil}
		} else if errors.Is(err, io.ErrUnexpectedEOF) {
			err = invalid("The upload was interrupted.")
		}
		return nil, nil, err
	}
	return f, remove, nil
}
