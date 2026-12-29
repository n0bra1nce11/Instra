package api

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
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
}

func newJobs() *jobs {
	ctx, stop := context.WithCancel(context.Background())
	return &jobs{base: ctx, stop: stop, active: map[string]int{}}
}

func (j *jobs) close() {
	j.mu.Lock()
	j.stop()
	j.mu.Unlock()
	j.wg.Wait()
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

// start runs f in the background and takes over release.
func (j *jobs) start(kind, label string, release func(), f work) (jobView, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.base.Err() != nil {
		return jobView{}, &problem{http.StatusServiceUnavailable, "stopping", "Instra is shutting down.", nil}
	}
	ctx, cancel := context.WithCancel(j.base)
	r := &runningJob{jobView{ID: rand.Text(), Kind: kind, Label: label, State: "running", Started: time.Now().UTC()}, cancel}
	if len(j.all) >= keptJobs {
		if i := slices.IndexFunc(j.all, func(x *runningJob) bool { return x.State != "running" }); i >= 0 {
			j.all = slices.Delete(j.all, i, i+1)
		}
	}
	j.all = append(j.all, r)
	j.wg.Go(func() {
		defer cancel()
		result, err := f(ctx, func(stage string, done int) {
			j.mu.Lock()
			r.Stage, r.Done = stage, done
			j.mu.Unlock()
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
