package correlation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

// tree returns n files that one snapshot has and the other does not.
func tree(n int) items {
	var out []snapshot.Item
	for i := range n {
		out = append(out, file(fmt.Sprintf("/opt/app/%06d", i)))
	}
	return fs(out...)
}

// A script may repeat, or vary, an operation on a large directory thousands of
// times. Fresh review finding H-1.
func TestWorkIsBounded(t *testing.T) {
	d, c := world(t, tree(40_000), nil, nil)
	for name, vary := range map[string]func(i int) Prediction{
		"identical": func(int) Prediction {
			return pred("file.remove", "path", "/opt/app", attrs{"effect": "remove", "recursive": "true"})
		},
		"different": func(i int) Prediction {
			return pred("perm.change", "path", "/opt/app", attrs{"effect": "mode", "mode": fmt.Sprintf("%04o", i%4096), "recursive": "true", "child": fmt.Sprint(i)})
		},
	} {
		var preds []Prediction
		for i := range 9000 {
			p := vary(i)
			p.EvidenceID = fmt.Sprint("ev-", i)
			preds = append(preds, p)
		}
		start := time.Now()
		r, err := Correlate(t.Context(), preds, d, c)
		if err != nil {
			t.Fatal(name, err)
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
		if name == "identical" && (r.Counts[Consistent] != 9000 || r.Incomplete != "") {
			t.Errorf("identical predictions must all be judged: %v %q", r.Counts, r.Incomplete)
		}
		if name == "different" {
			if r.Counts[Unmatched] != 0 || !strings.Contains(r.Incomplete, "limit") {
				t.Errorf("a prediction that was not checked must not make changes look unpredicted: %v %q", r.Counts, r.Incomplete)
			}
			found := false
			for _, e := range r.Evidence {
				found = found || e.Attributes["reason"] == "work_limit" && e.Class == evidence.Unknown
			}
			if !found {
				t.Error("the limit is not shown in the evidence")
			}
		}
	}
}

func TestCorrelationCanBeCancelled(t *testing.T) {
	d, c := world(t, tree(10), nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Correlate(ctx, []Prediction{pred("file.remove", "path", "/opt/app", attrs{"effect": "remove", "recursive": "true"})}, d, c); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestRecursiveOperationOnTheRoot(t *testing.T) {
	d, c := world(t, tree(3), nil, func(a, b *snapshot.Meta) {
		a.Roots, b.Roots = []snapshot.RootInfo{{Path: "/", Present: true}}, []snapshot.RootInfo{{Path: "/", Present: true}}
	})
	r := outcomes(t, []Prediction{pred("file.remove", "path", "/", attrs{"effect": "remove", "recursive": "true"})}, d, c)
	if r.Counts[Consistent] != 1 || r.Counts[Unmatched] != 0 {
		t.Error(r.Counts)
	}
}

// The confidence of a correlation is the lowest of its inputs, also for the
// summary of a package's files. Fresh review finding M-1.
func TestConfidenceIsTheLowestInput(t *testing.T) {
	for _, bulk := range []bool{false, true} {
		for _, tc := range []struct {
			name   string
			change evidence.Confidence
			uneven bool
			host   string
			want   evidence.Confidence
			absent evidence.Confidence
		}{
			{"certain", evidence.High, false, "", evidence.High, evidence.High},
			{"uncertain difference", evidence.Low, false, "", evidence.Low, evidence.High},
			{"different coverage", evidence.High, true, "", evidence.Medium, evidence.Medium},
			{"different computers", evidence.High, false, "other", evidence.Low, evidence.Low},
		} {
			d, c := world(t, nil, fs(file("/opt/new")), nil)
			d.Uneven = tc.uneven
			d.Changes[0].Evidence.Confidence = tc.change
			c.After.Host.HostID = tc.host
			for value, want := range map[string]evidence.Confidence{"/opt/new": tc.want, "/opt/missing": tc.absent} {
				p := Prediction{Class: evidence.Declared, Category: "package.file", Kind: "path", Value: value, Effect: "create", Certainty: evidence.Explicit, Confidence: evidence.High, Bulk: bulk}
				if got := outcomes(t, []Prediction{p}, d, c).Evidence[0]; got.Confidence != want {
					t.Errorf("%s, bulk=%v, %s: %s confidence, want %s", tc.name, bulk, value, got.Confidence, want)
				}
			}
		}
	}
}
