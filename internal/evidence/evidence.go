// Package evidence defines the schema shared by every Instra module.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Class says where knowledge comes from.
type Class string

// Certainty says how directly the source states something.
type Certainty string

// Confidence is Instra's confidence in its own interpretation.
type Confidence string

// Availability describes whether the underlying data could be read.
type Availability string

const (
	Declared   Class = "DECLARED"
	Predicted  Class = "PREDICTED"
	Observed   Class = "OBSERVED"
	Correlated Class = "CORRELATED"
	Unknown    Class = "UNKNOWN"

	Explicit   Certainty = "explicit"
	Inferred   Certainty = "inferred"
	Unresolved Certainty = "unresolved"

	High   Confidence = "high"
	Medium Confidence = "medium"
	Low    Confidence = "low"

	Available   Availability = "available"
	Partial     Availability = "partial"
	Denied      Availability = "denied"
	Excluded    Availability = "excluded"
	Unsupported Availability = "unsupported"
	Errored     Availability = "error"
)

// Classes, and the other lists below, are the complete sets of valid values.
var (
	Classes        = []Class{Declared, Predicted, Observed, Correlated, Unknown}
	Certainties    = []Certainty{Explicit, Inferred, Unresolved}
	Confidences    = []Confidence{High, Medium, Low}
	Availabilities = []Availability{Available, Partial, Denied, Excluded, Unsupported, Errored}
)

// Source locates the origin of a piece of evidence.
type Source struct {
	Module    string   `json:"module"`
	Artifact  string   `json:"artifact,omitempty"`
	File      string   `json:"file,omitempty"`
	Line      int      `json:"line,omitempty"`
	Column    int      `json:"column,omitempty"`
	EndLine   int      `json:"end_line,omitempty"`
	Snapshots []string `json:"snapshots,omitempty"`
}

// Subject is what the evidence is about.
type Subject struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Evidence is one traceable statement.
type Evidence struct {
	ID           string            `json:"id"`
	Class        Class             `json:"class"`
	Category     string            `json:"category"`
	Source       Source            `json:"source"`
	Subject      Subject           `json:"subject"`
	Before       map[string]string `json:"before,omitempty"`
	After        map[string]string `json:"after,omitempty"`
	Certainty    Certainty         `json:"certainty"`
	Confidence   Confidence        `json:"confidence"`
	Availability Availability      `json:"availability"`
	Excerpt      string            `json:"excerpt,omitempty"`
	Explanation  string            `json:"explanation"`
	Relevance    string            `json:"relevance,omitempty"`
	Limitations  []string          `json:"limitations,omitempty"`
	Related      []string          `json:"related,omitempty"`
	Attributes   map[string]string `json:"attributes,omitempty"`
	ObservedAt   *time.Time        `json:"observed_at,omitempty"`
}

// Attr returns an attribute, or "".
func (e Evidence) Attr(key string) string { return e.Attributes[key] }

// Validate reports whether the evidence satisfies the schema.
func (e Evidence) Validate() error {
	var errs []error
	if !slices.Contains(Classes, e.Class) {
		errs = append(errs, fmt.Errorf("invalid class %q", e.Class))
	}
	if e.Category == "" {
		errs = append(errs, errors.New("missing category"))
	}
	if !slices.Contains(Certainties, e.Certainty) {
		errs = append(errs, fmt.Errorf("invalid certainty %q", e.Certainty))
	}
	if !slices.Contains(Confidences, e.Confidence) {
		errs = append(errs, fmt.Errorf("invalid confidence %q", e.Confidence))
	}
	if !slices.Contains(Availabilities, e.Availability) {
		errs = append(errs, fmt.Errorf("invalid availability %q", e.Availability))
	}
	if e.Explanation == "" {
		errs = append(errs, errors.New("missing explanation"))
	}
	return errors.Join(errs...)
}

// AssignIDs gives each item a content-derived ID. Identical input yields
// identical IDs. Exact duplicates get an ordinal suffix. ObservedAt and
// snapshot IDs are excluded so that IDs describe content, not the run.
func AssignIDs(items []Evidence) {
	seen := make(map[string]int, len(items))
	for i := range items {
		c := items[i]
		c.ID, c.ObservedAt, c.Source.Snapshots = "", nil, nil
		raw, err := json.Marshal(c) // map keys are sorted by encoding/json
		if err != nil {
			panic("evidence: cannot encode: " + err.Error()) // plain strings cannot fail
		}
		sum := sha256.Sum256(raw)
		id := "ev-" + hex.EncodeToString(sum[:8])
		seen[id]++
		if n := seen[id]; n > 1 {
			id = fmt.Sprintf("%s-%d", id, n)
		}
		items[i].ID = id
	}
}

var rank = map[Confidence]int{Low: 0, Medium: 1, High: 2}

// MinConfidence returns the lowest of the given values.
func MinConfidence(first Confidence, rest ...Confidence) Confidence {
	low := first
	for _, c := range rest {
		if rank[c] < rank[low] {
			low = c
		}
	}
	return low
}
