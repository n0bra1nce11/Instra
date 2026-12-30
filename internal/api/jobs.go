package api

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

// Limits on concurrent work per kind.
var jobLimits = map[string]int{"snapshot": 1, "inspection": 2, "comparison": 1}

const keptJobs = 50

type jobView struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Label    string         `json:"label"`
	State    string         `json:"state"` // running, succeeded, failed or cancelled
	Stage    string         `json:"stage,omitempty"`
	Done     int            `json:"done"`
	Started  time.Time      `json:"started_at"`
	Finished *time.Time     `json:"finished_at,omitempty"`
	Result   map[string]any `json:"result,omitempty"`
	Error    *problem       `json:"error,omitempty"`
}

type runningJob struct {
	jobView
	cancel context.CancelFunc
}

type jobs struct {
	mu     sync.Mutex
	wg     sync.WaitGroup
	base   context.Context
	stop   context.CancelFunc
	all    []*runningJob // oldest first
	active map[string]int
	log    *slog.Logger
	// patience limits the wait for cancelled jobs when the server stops.
	patience time.Duration
}

func newJobs(log *slog.Logger) *jobs {
	ctx, stop := context.WithCancel(context.Background())
	return &jobs{base: ctx, stop: stop, active: map[string]int{}, log: log, patience: 15 * time.Second}
}

func (j *jobs) close() {
	j.mu.Lock()
	j.stop()
	j.mu.Unlock()
	done := make(chan struct{})
	go func() { j.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(j.patience): // storage writes are transactions, so leaving is safe
		j.log.Warn("a cancelled task did not stop in time")
	}
}

// reserve claims a slot before any work is done. The returned function gives
// it back and may be called more than once.
func (j *jobs) reserve(kind string) (release func(), err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.base.Err() != nil {
		return nil, &problem{http.StatusServiceUnavailable, "stopping", "Instra is shutting down.", nil}
	}
	if j.active[kind] >= jobLimits[kind] {
		return nil, &problem{http.StatusTooManyRequests, "busy", "Another " + kind + " is still running. Wait for it or cancel it.", nil}
	}
	j.active[kind]++
	return sync.OnceFunc(func() {
		j.mu.Lock()
		j.active[kind]--
		j.mu.Unlock()
	}), nil
}

type work func(ctx context.Context, progress func(stage string, done int)) (map[string]any, error)

// jobID is chosen by the browser, so that it can cancel work whose answer it
// never received.
var jobID = regexp.MustCompile(`^[A-Za-z0-9-]{16,64}$`)

// run calls f and turns a panic into an error, so that a defect ends one job
// and not the server.
func (j *jobs) run(kind string, f func() (map[string]any, error)) (result map[string]any, err error) {
	defer func() {
		if p := recover(); p != nil {
			// The panic value may quote the artifact. The stack does not.
			j.log.Error("a job stopped because of a defect", "kind", kind, "type", fmt.Sprintf("%T", p), "stack", string(debug.Stack()))
			result, err = nil, &problem{http.StatusInternalServerError, "internal", "A defect in Instra stopped this task. Nothing was stored. The terminal shows the details.", nil}
		}
	}()
	return f()
}

// start runs f in the background and takes over release.
func (j *jobs) start(q *http.Request, kind, label string, release func(), f work) (jobView, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.base.Err() != nil {
		return jobView{}, &problem{http.StatusServiceUnavailable, "stopping", "Instra is shutting down.", nil}
	}
	if err := q.Context().Err(); err != nil { // cancelled while it was sent
		return jobView{}, err
	}
	id := q.URL.Query().Get("job")
	if id == "" {
		id = rand.Text()
	} else if !jobID.MatchString(id) || slices.ContainsFunc(j.all, func(x *runningJob) bool { return x.ID == id }) {
		return jobView{}, invalid("Bad job ID.")
	}
	ctx, cancel := context.WithCancel(j.base)
	r := &runningJob{jobView{ID: id, Kind: kind, Label: label, State: "running", Started: time.Now().UTC()}, cancel}
	if len(j.all) >= keptJobs {
		if i := slices.IndexFunc(j.all, func(x *runningJob) bool { return x.State != "running" }); i >= 0 {
			j.all = slices.Delete(j.all, i, i+1)
		}
	}
	j.all = append(j.all, r)
	j.wg.Go(func() {
		defer cancel()
		result, err := j.run(kind, func() (map[string]any, error) {
			return f(ctx, func(stage string, done int) {
				j.mu.Lock()
				r.Stage, r.Done = stage, done
				j.mu.Unlock()
			})
		})
		release()
		j.mu.Lock()
		defer j.mu.Unlock()
		now := time.Now().UTC()
		r.Finished = &now
		switch {
		case err == nil:
			r.State, r.Result = "succeeded", result
		case errors.Is(err, context.Canceled):
			r.State = "cancelled"
		default:
			r.State, r.Error = "failed", asProblem(err)
		}
	})
	return r.jobView, nil
}

func (j *jobs) list() []jobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := []jobView{}
	for _, r := range slices.Backward(j.all) {
		out = append(out, r.jobView)
	}
	return out
}

func (j *jobs) get(id string, cancel bool) (jobView, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, r := range j.all {
		if r.ID == id {
			if cancel {
				r.cancel()
			}
			return r.jobView, nil
		}
	}
	return jobView{}, &problem{http.StatusNotFound, "not_found", "This task is no longer known.", nil}
}
