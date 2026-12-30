package api

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"
)

// A task that ignores cancellation must not keep the server from stopping.
func TestStuckJobDoesNotBlockShutdown(t *testing.T) {
	j := newJobs(slog.New(slog.DiscardHandler))
	j.patience = 50 * time.Millisecond
	release, err := j.reserve("comparison")
	if err != nil {
		t.Fatal(err)
	}
	stuck := make(chan struct{})
	defer close(stuck)
	if _, err := j.start(httptest.NewRequest("POST", "/", nil), "comparison", "", release, func(context.Context, func(string, int)) (map[string]any, error) {
		<-stuck
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { j.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the server waits for a stuck task")
	}
}
