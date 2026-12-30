//go:build hostread

package platform

import (
	"context"
	"testing"
	"time"
)

// TestRealHostReadOnly reads package, service and socket lists of this computer
// and stores nothing. Run it with: go test -tags hostread ./internal/platform
func TestRealHostReadOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	h := Linux{}
	if p, _, err := h.Packages(ctx); err != nil || len(p) == 0 {
		t.Errorf("packages: %d, %v", len(p), err)
	}
	if u, err := h.Units(ctx, false); err != nil || len(u) == 0 {
		t.Errorf("units: %d, %v", len(u), err)
	}
	if _, _, err := h.Sockets(ctx); err != nil {
		t.Errorf("sockets: %v", err)
	}
}
