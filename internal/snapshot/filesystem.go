package snapshot

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/n0bra1nce11/instra/internal/platform"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

// Test hooks for changes that happen while collecting.
var (
	hookAfterList  = func(string) {}
	hookDuringHash = func(string) {}
)

var maxIssues = 20_000

const maxDirNames = 1_000_000

type job struct {
	f     *os.File
	st    platform.Stat
	index int
	path  string
}

type walker struct {
	ctx      context.Context
	scope    Scope
	deadline time.Time
	progress func(int)
	cov      Coverage
	items    []Item
	index    map[string]bool
	roots    []RootInfo
	hashLeft int64
	stopped  bool

	jobs   chan job
	wg     sync.WaitGroup
	mu     sync.Mutex
	hashes map[int]hashed
}

// hashed is the digest of a file, or the reason why there is none, with the
// metadata that belongs to it.
type hashed struct {
	sum, reason string
	st          platform.Stat
}

func collectFiles(ctx context.Context, c Component, s Scope, roots []Path, targets []Target, progress func(int), keep bool) ([]Item, []RootInfo, Coverage, error) {
	w := &walker{ctx: ctx, scope: s, deadline: time.Now().Add(s.Limits.Duration), progress: progress, cov: Coverage{Component: c},
		index: map[string]bool{}, hashLeft: s.Limits.TotalHashBytes, jobs: make(chan job, s.Limits.Workers), hashes: map[int]hashed{}}
	for range s.Limits.Workers {
		w.wg.Go(w.hashWorker)
	}
	for _, r := range roots {
		w.root(string(r))
	}
	for _, t := range targets {
		if t.Status == TargetAccepted && !w.halt() {
			w.target(t)
		}
	}
	close(w.jobs)
	w.wg.Wait()
	if err := ctx.Err(); err != nil {
		if !keep {
			return nil, nil, Coverage{}, err
		}
		w.limit("cancelled", true)
	}
	for i, h := range w.hashes {
		a := w.items[i].Attrs
		if h.reason != "" {
			a["hash"] = h.reason
			if h.reason == "duration" {
				w.limit("duration", false)
			}
			continue
		}
		a["sha256"], a["size"], a["mtime"] = h.sum, strconv.FormatInt(h.st.Size, 10), mtime(h.st)
	}
	slices.SortFunc(w.items, func(a, b Item) int { return cmp.Compare(a.Key, b.Key) })
	w.cov.Count = len(w.items)
	w.cov.Status = Complete
	if w.cov.IssueTotal > 0 || w.cov.Truncated || len(w.cov.LimitsHit) > 0 {
		w.cov.Status = Partial
	}
	slices.Sort(w.cov.LimitsHit)
	return w.items, w.roots, w.cov, nil
}

// halt reports whether collection must stop, recording the reason.
func (w *walker) halt() bool {
	if w.stopped || w.ctx.Err() != nil {
		return true
	}
	if time.Now().After(w.deadline) {
		w.limit("duration", true)
	}
	return w.stopped
}

func (w *walker) limit(name string, stop bool) {
	if !slices.Contains(w.cov.LimitsHit, name) {
		w.cov.LimitsHit = append(w.cov.LimitsHit, name)
	}
	if stop {
		w.stopped, w.cov.Truncated = true, true
	}
}

func (w *walker) issue(p, reason string) {
	w.cov.IssueTotal++
	if len(w.cov.Issues) >= maxIssues {
		w.cov.Truncated = true // coverage is no longer fully known
		return
	}
	w.cov.Issues = append(w.cov.Issues, Issue{Path(p), reason})
}

func (w *walker) excluded(p string) bool {
	return Protect(p) == Excluded || slices.ContainsFunc(w.scope.Exclude, func(x Path) bool { return Under(p, string(x)) })
}

func (w *walker) root(p string) {
	if w.halt() {
		return
	}
	info := RootInfo{Path: Path(p)}
	defer func() { w.roots = append(w.roots, info) }()
	if w.excluded(p) {
		w.issue(p, "excluded")
		return
	}
	parent, err := platform.OpenDir(path.Dir(p))
	if err != nil {
		if r := platform.Reason(err); r != "missing" {
			w.issue(p, r)
		}
		return
	}
	defer parent.Close()
	st, err := platform.StatAt(parent, path.Base(p))
	if err != nil {
		if r := platform.Reason(err); r != "missing" {
			w.issue(p, r)
		}
		return
	}
	info.Present = true
	at := parent
	if st.Type == "directory" {
		d, err := platform.OpenDirAt(parent, path.Base(p))
		if err != nil {
			w.issue(p, platform.Reason(err))
			return
		}
		defer d.Close()
		at = d
	}
	fsys, err := platform.Filesystem(at)
	if err != nil {
		w.issue(p, platform.Reason(err))
		return
	}
	info.FSType, info.FSID = fsys.Type, fsys.ID
	if fsys.Refused {
		w.issue(p, "refused_filesystem")
		return
	}
	if st.Type == "symlink" {
		w.issue(p, "symlink")
	}
	w.entry(parent, p, path.Base(p), st, true)
	if st.Type == "directory" {
		w.dir(at, p, st.Dev, 0)
	}
}

// dir lists an open directory and records everything beneath it.
func (w *walker) dir(d *os.File, p string, dev uint64, depth int) {
	if w.halt() {
		return
	}
	if depth >= w.scope.Limits.Depth {
		w.issue(p, "depth")
		w.limit("depth", false)
		return
	}
	before, err := platform.StatFile(d)
	if err != nil {
		w.issue(p, platform.Reason(err))
		return
	}
	var names []string
	for {
		part, err := d.Readdirnames(4096)
		names = append(names, part...)
		if w.halt() {
			return
		}
		if len(names) > maxDirNames {
			w.issue(p, "too_many_entries")
			w.limit("directory_entries", false)
			return
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			w.issue(p, platform.Reason(err))
			return
		}
	}
	slices.Sort(names)
	hookAfterList(p)
	for _, n := range names {
		if w.halt() {
			return
		}
		child := path.Join(p, n)
		if w.excluded(child) {
			w.issue(child, "excluded")
			continue
		}
		st, err := platform.StatAt(d, n)
		if err != nil {
			w.issue(child, platform.Reason(err))
			continue
		}
		if !w.entry(d, child, n, st, true) || st.Type != "directory" {
			continue
		}
		if st.Dev != dev {
			w.issue(child, "other_filesystem")
			continue
		}
		sub, err := platform.OpenDirAt(d, n)
		if err != nil {
			w.issue(child, platform.Reason(err))
			continue
		}
		if now, err := platform.StatFile(sub); err != nil || now.Ino != st.Ino || now.Dev != st.Dev {
			w.issue(child, "unstable")
		} else {
			w.dir(sub, child, dev, depth+1)
		}
		sub.Close()
	}
	if after, err := platform.StatFile(d); err != nil || after.Mtime != before.Mtime || after.Ctime != before.Ctime {
		w.issue(p, "unstable")
	}
}

func mtime(st platform.Stat) string { return time.Unix(0, st.Mtime).UTC().Format(time.RFC3339Nano) }

// entry records one object and queues its hash. It reports false once the
// entry limit is reached.
func (w *walker) entry(dir *os.File, p, name string, st platform.Stat, hash bool) bool {
	if w.index[p] {
		return true
	}
	if len(w.items) >= w.scope.Limits.Entries {
		w.limit("entries", true)
		return false
	}
	w.index[p] = true
	a := map[string]string{"type": st.Type, "mode": fmt.Sprintf("%04o", st.Mode), "uid": strconv.Itoa(int(st.UID)), "gid": strconv.Itoa(int(st.GID)),
		"mtime": mtime(st)}
	w.items = append(w.items, Item{Key: p, State: Present, Attrs: a})
	if w.progress != nil && len(w.items)%256 == 0 {
		w.progress(len(w.items))
	}
	switch st.Type {
	case "symlink":
		if t, err := platform.ReadlinkAt(dir, name); err == nil {
			var redacted bool
			if a["target"], redacted = sanitize.Path(t); redacted {
				sum := sha256.Sum256([]byte(t)) // still lets a comparison notice a change
				a["target_sha256"] = hex.EncodeToString(sum[:])
			}
		} else {
			a["target_status"] = platform.Reason(err)
		}
	case "file":
		a["size"] = strconv.FormatInt(st.Size, 10)
		switch {
		case Protect(p) != Open:
			a["hash"] = "protected"
		case !hash:
			a["hash"] = "not_requested"
		case st.Size > w.scope.Limits.FileHashBytes:
			a["hash"] = "too_large"
		case st.Size > w.hashLeft:
			a["hash"] = "budget"
			w.hashLeft = 0 // keep the cut-off independent of later file sizes
			w.limit("hash_bytes", false)
		default:
			f, now, err := platform.OpenFileAt(dir, name)
			if err != nil {
				a["hash"] = platform.Reason(err)
				break
			}
			if now.Ino != st.Ino || now.Dev != st.Dev {
				f.Close()
				a["hash"] = "unstable"
				break
			}
			w.hashLeft -= st.Size
			w.jobs <- job{f, now, len(w.items) - 1, p}
		}
	}
	return true
}

func (w *walker) target(t Target) {
	p := string(t.Path)
	if w.index[p] {
		return
	}
	if refused(p) || w.excluded(p) {
		w.issue(p, "excluded")
		return
	}
	parent, err := platform.OpenDir(path.Dir(p))
	if err != nil {
		w.absentOr(p, err)
		return
	}
	defer parent.Close()
	if fsys, err := platform.Filesystem(parent); err != nil || fsys.Refused {
		w.issue(p, "refused_filesystem")
		return
	}
	st, err := platform.StatAt(parent, path.Base(p))
	if err != nil {
		w.absentOr(p, err)
		return
	}
	w.entry(parent, p, path.Base(p), st, t.Hash)
}

func (w *walker) absentOr(p string, err error) {
	reason := platform.Reason(err)
	if reason != "missing" {
		w.issue(p, reason)
		return
	}
	if len(w.items) >= w.scope.Limits.Entries {
		w.limit("entries", true)
		return
	}
	w.index[p] = true
	w.items = append(w.items, Item{Key: p, State: Absent})
}

func (w *walker) hashWorker() {
	buf := make([]byte, 256<<10)
	for j := range w.jobs {
		h := w.hash(j, buf)
		j.f.Close()
		w.mu.Lock()
		w.hashes[j.index] = h
		w.mu.Unlock()
	}
}

// maxGrowth is how much a file may grow while it is read and still be retried.
const maxGrowth = 1 << 20

// hash reads a file and confirms that it did not change meanwhile.
func (w *walker) hash(j job, buf []byte) hashed {
	before := j.st
	for range 2 {
		sum := sha256.New()
		var n int64
		for {
			if w.ctx.Err() != nil {
				return hashed{reason: "cancelled"}
			}
			if time.Now().After(w.deadline) {
				return hashed{reason: "duration"}
			}
			k, err := j.f.Read(buf)
			sum.Write(buf[:k])
			n += int64(k)
			if errors.Is(err, io.EOF) || n > before.Size { // it grew: stop, the check below fails
				break
			}
			if err != nil {
				return hashed{reason: platform.Reason(err)}
			}
		}
		hookDuringHash(j.path)
		after, err := platform.StatFile(j.f)
		if err != nil {
			return hashed{reason: "error"}
		}
		if n == before.Size && after.Size == before.Size && after.Mtime == before.Mtime && after.Ctime == before.Ctime {
			return hashed{sum: hex.EncodeToString(sum.Sum(nil)), st: after}
		}
		if after.Size > w.scope.Limits.FileHashBytes || after.Size > j.st.Size+maxGrowth {
			break // the limits were checked for the original size
		}
		before = after
		if _, err := j.f.Seek(0, io.SeekStart); err != nil {
			return hashed{reason: "error"}
		}
	}
	return hashed{reason: "unstable"}
}
