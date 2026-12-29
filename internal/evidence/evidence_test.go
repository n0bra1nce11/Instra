package evidence

import "testing"

func sample(target string) Evidence {
	return Evidence{
		Class: Predicted, Category: "file.write", Certainty: Explicit, Confidence: High,
		Availability: Available, Subject: Subject{Kind: "path", Value: target},
		Source:      Source{Module: "analyzer", File: "install.sh", Line: 3},
		Explanation: "writes a file",
	}
}

func TestIDsStableAndDistinct(t *testing.T) {
	a := []Evidence{sample("/etc/a"), sample("/etc/b"), sample("/etc/a")}
	b := []Evidence{sample("/etc/a"), sample("/etc/b"), sample("/etc/a")}
	AssignIDs(a)
	AssignIDs(b)
	seen := map[string]bool{}
	for i := range a {
		if a[i].ID != b[i].ID {
			t.Fatalf("unstable ID: %s vs %s", a[i].ID, b[i].ID)
		}
		if seen[a[i].ID] {
			t.Fatalf("duplicate ID %s", a[i].ID)
		}
		seen[a[i].ID] = true
	}
	if a[2].ID != a[0].ID+"-2" {
		t.Fatalf("duplicate should carry an ordinal: %s, %s", a[0].ID, a[2].ID)
	}
}

func TestValidate(t *testing.T) {
	good := sample("/a")
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Evidence){
		"class":        func(e *Evidence) { e.Class = "FACT" },
		"category":     func(e *Evidence) { e.Category = "" },
		"certainty":    func(e *Evidence) { e.Certainty = "sure" },
		"confidence":   func(e *Evidence) { e.Confidence = "" },
		"availability": func(e *Evidence) { e.Availability = "maybe" },
		"explanation":  func(e *Evidence) { e.Explanation = "" },
	} {
		e := sample("/a")
		change(&e)
		if e.Validate() == nil {
			t.Errorf("%s: invalid evidence accepted", name)
		}
	}
}

func TestMinConfidence(t *testing.T) {
	if MinConfidence(High, Low, Medium) != Low || MinConfidence(High, High) != High {
		t.Fatal("wrong minimum")
	}
}
