package correlation

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"slices"
	"strings"
	"testing"

	"github.com/n0bra1nce11/instra/internal/diff"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

type attrs = map[string]string

var aliases = map[string]string{"/bin": "/usr/bin"}

func meta(id string) snapshot.Meta {
	m := snapshot.Meta{ID: id, Aliases: aliases, Host: snapshot.HostInfo{Home: "/home/me"}, Roots: []snapshot.RootInfo{{Path: "/etc", Present: true}, {Path: "/home/me/.bashrc", Present: true}, {Path: "/opt", Present: true}, {Path: "/usr/bin", Present: true}}}
	for _, c := range snapshot.AllComponents {
		m.Coverage = append(m.Coverage, snapshot.Coverage{Component: c, Status: snapshot.Complete})
	}
	return m
}

func file(key string, kv ...string) snapshot.Item {
	a := attrs{"type": "file", "mode": "0644", "uid": "0", "gid": "0", "size": "1", "mtime": "t", "sha256": "aa"}
	for i := 0; i < len(kv); i += 2 {
		a[kv[i]] = kv[i+1]
	}
	return snapshot.Item{Key: key, State: snapshot.Present, Attrs: a}
}

type items = map[snapshot.Component][]snapshot.Item

func world(t testing.TB, a, b items, edit func(a, b *snapshot.Meta)) (diff.Result, Context) {
	t.Helper()
	ma, mb := meta("s1"), meta("s2")
	if edit != nil {
		edit(&ma, &mb)
	}
	seq := func(m items) func(snapshot.Component) iter.Seq2[snapshot.Item, error] {
		return func(c snapshot.Component) iter.Seq2[snapshot.Item, error] {
			return func(yield func(snapshot.Item, error) bool) {
				for _, i := range m[c] {
					if !yield(i, nil) {
						return
					}
				}
			}
		}
	}
	r, err := diff.Compare(context.Background(), diff.Side{Meta: ma, Items: seq(a)}, diff.Side{Meta: mb, Items: seq(b)}, diff.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r, Context{Before: ma, After: mb}
}

func pred(category, kind, value string, at attrs) Prediction {
	return FromEvidence([]evidence.Evidence{{ID: "ev-p", Class: evidence.Predicted, Category: category, Subject: evidence.Subject{Kind: kind, Value: value},
		Certainty: evidence.Explicit, Confidence: evidence.High, Attributes: at}})[0]
}

func outcomes(t testing.TB, p []Prediction, r diff.Result, c Context) Result {
	t.Helper()
	out, err := Correlate(t.Context(), p, r, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range out.Evidence {
		if err := e.Validate(); err != nil || e.ID == "" {
			t.Fatalf("%v %+v", err, e)
		}
		if e.Class != evidence.Correlated && e.Class != evidence.Unknown {
			t.Fatalf("correlation produced %s", e.Class)
		}
	}
	return out
}

func one(t testing.TB, p Prediction, a, b items, edit func(a, b *snapshot.Meta)) evidence.Evidence {
	t.Helper()
	r, c := world(t, a, b, edit)
	for _, e := range outcomes(t, []Prediction{p}, r, c).Evidence {
		if e.Attributes["outcome"] != string(Unmatched) {
			return e
		}
	}
	t.Fatalf("no outcome for %+v", p)
	return evidence.Evidence{}
}

func fs(i ...snapshot.Item) items { return items{snapshot.Filesystem: i} }

func TestOperationSemantics(t *testing.T) {
	x := "/etc/x"
	states := map[string][2]items{
		"added": {nil, fs(file(x))}, "removed": {fs(file(x)), nil}, "content": {fs(file(x)), fs(file(x, "sha256", "bb"))},
		"mode": {fs(file(x)), fs(file(x, "mode", "0755"))}, "owner": {fs(file(x)), fs(file(x, "uid", "9"))}, "none": {fs(file(x)), fs(file(x))},
		"link": {fs(file(x, "type", "symlink", "target", "a")), fs(file(x, "type", "symlink", "target", "b"))}, "newlink": {nil, fs(file(x, "type", "symlink", "target", "b"))},
	}
	for _, tc := range []struct {
		category string
		at       attrs
		want     map[string]Outcome
	}{
		{"file.write", attrs{"effect": "create"}, map[string]Outcome{"added": Consistent, "content": Consistent, "removed": Conflicting, "mode": NotObserved, "owner": NotObserved, "none": NotObserved}},
		{"file.write", attrs{"effect": "modify"}, map[string]Outcome{"added": Consistent, "content": Consistent, "removed": Conflicting, "none": NotObserved}},
		{"file.remove", attrs{"effect": "remove"}, map[string]Outcome{"added": NotObserved, "content": NotObserved, "removed": Consistent, "none": NotObserved}},
		{"perm.change", attrs{"effect": "mode", "mode": "755"}, map[string]Outcome{"mode": Consistent, "content": NotObserved, "removed": Conflicting, "added": Conflicting, "none": NotObserved}},
		{"perm.change", attrs{"effect": "mode", "mode": "700"}, map[string]Outcome{"mode": Conflicting}},
		{"perm.change", attrs{"effect": "mode", "mode": "+x"}, map[string]Outcome{"mode": Consistent, "added": Insufficient}},
		{"owner.change", attrs{"effect": "owner", "owner": "root"}, map[string]Outcome{"owner": Consistent, "mode": NotObserved, "added": Insufficient}},
		{"file.write", attrs{"effect": "link"}, map[string]Outcome{"link": Consistent, "newlink": Consistent, "added": Conflicting, "removed": Conflicting}},
	} {
		for state, want := range tc.want {
			e := one(t, pred(tc.category, "path", x, tc.at), states[state][0], states[state][1], nil)
			if got := Outcome(e.Attributes["outcome"]); got != want {
				t.Errorf("%s %v against %s: %s, want %s", tc.category, tc.at, state, got, want)
			}
		}
	}
}

func TestServicesAndPackages(t *testing.T) {
	it := func(c snapshot.Component, key string, a attrs) items {
		return items{c: {{Key: key, State: snapshot.Present, Attrs: a}}}
	}
	ok := "install ok installed"
	for _, tc := range []struct {
		p    Prediction
		a, b items
		want Outcome
	}{
		{pred("service.register", "unit", "x.service", attrs{"effect": "enable", "manager": "system"}), it(snapshot.Services, "system:x.service", attrs{"enabled": "disabled"}), it(snapshot.Services, "system:x.service", attrs{"enabled": "enabled"}), Consistent},
		{pred("service.register", "unit", "x.service", attrs{"effect": "enable"}), it(snapshot.Services, "system:x.service", attrs{"enabled": "enabled"}), it(snapshot.Services, "system:x.service", attrs{"enabled": "disabled"}), Conflicting},
		{pred("service.register", "unit", "x.service", attrs{"effect": "enable"}), nil, it(snapshot.Services, "system:x.service", attrs{"enabled": "disabled"}), NotObserved},
		{pred("service.register", "unit", "x.service", attrs{"effect": "enable"}), nil, it(snapshot.Services, "system:x.service", attrs{"enabled": "enabled"}), Consistent},
		{pred("service.register", "unit", "x.service", attrs{"effect": "enable", "manager": "user"}), nil, it(snapshot.Services, "system:x.service", attrs{"enabled": "enabled"}), NotObserved},
		{pred("service.register", "unit", "x.service", attrs{"effect": "create"}), nil, it(snapshot.Services, "system:x.service", nil), Consistent},
		{pred("service.register", "unit", "x.service", attrs{"effect": "start"}), it(snapshot.Services, "system:x.service", attrs{"active": "inactive"}), it(snapshot.Services, "system:x.service", attrs{"active": "active"}), Consistent},
		{pred("package.install", "package", "p", attrs{"effect": "install", "manager": "apt"}), nil, it(snapshot.Packages, "p:amd64", attrs{"name": "p", "version": "1", "status": ok}), Consistent},
		{pred("package.install", "package", "p", attrs{"effect": "install", "manager": "apt", "version": "2"}), nil, it(snapshot.Packages, "p:amd64", attrs{"name": "p", "version": "1", "status": ok}), Conflicting},
		{pred("package.install", "package", "p", attrs{"effect": "remove", "manager": "apt"}), it(snapshot.Packages, "p:amd64", attrs{"name": "p", "version": "1", "status": ok}), nil, Consistent},
		{pred("package.install", "package", "p", attrs{"effect": "install", "manager": "apt"}), it(snapshot.Packages, "p:amd64", attrs{"name": "p", "version": "1", "status": ok}), nil, Conflicting},
		{pred("package.install", "package", "p", attrs{"effect": "install", "manager": "apt"}), nil, nil, NotObserved},
		{pred("package.install", "package", "p", attrs{"effect": "install", "manager": "pip"}), nil, it(snapshot.Packages, "p:amd64", attrs{"name": "p", "version": "1", "status": ok}), Insufficient},
	} {
		if e := one(t, tc.p, tc.a, tc.b, nil); Outcome(e.Attributes["outcome"]) != tc.want {
			t.Errorf("%s %s %v: %s, want %s", tc.p.Category, tc.p.Value, tc.p.Effect, e.Attributes["outcome"], tc.want)
		}
	}
}

func TestMergedUsrAndHome(t *testing.T) {
	e := one(t, pred("file.write", "path", "/bin/x", attrs{"effect": "create"}), nil, fs(file("/usr/bin/x")), nil)
	if e.Attributes["outcome"] != string(Consistent) {
		t.Errorf("merged /usr: %v", e.Attributes)
	}
	e = one(t, pred("shell.startup", "path", "~/.bashrc", attrs{"effect": "modify"}), fs(file("/home/me/.bashrc")), fs(file("/home/me/.bashrc", "sha256", "b")), nil)
	if e.Attributes["outcome"] != string(Consistent) || !strings.Contains(strings.Join(e.Limitations, " "), "sudo") {
		t.Errorf("home: %v %v", e.Attributes, e.Limitations)
	}
}

func TestPathMatching(t *testing.T) {
	r := func(p Prediction, key string) Outcome {
		return Outcome(one(t, p, nil, fs(file(key)), nil).Attributes["outcome"])
	}
	rec := attrs{"effect": "create", "recursive": "true"}
	if r(pred("file.write", "path", "/opt/a", rec), "/opt/a/deep/x") != Consistent {
		t.Error("recursive write should match content beneath it")
	}
	if r(pred("file.write", "path", "/opt/a", rec), "/opt/ab") != NotObserved {
		t.Error("/opt/a must not match /opt/ab")
	}
	if r(pred("file.write", "path", "/opt/a", attrs{"effect": "create"}), "/opt/a/x") != NotObserved {
		t.Error("a plain write must not match content beneath it")
	}
	if r(pred("file.write", "path", "/usr/bin", attrs{"effect": "create", "child": "tool"}), "/usr/bin/tool") != Consistent {
		t.Error("copy into a directory should match the child")
	}
}

func TestInsufficientAndScope(t *testing.T) {
	un := pred("file.write", "path", "$D/x", attrs{"effect": "create"})
	un.Certainty = evidence.Unresolved
	for name, p := range map[string]Prediction{"unresolved": un, "relative": pred("file.write", "relative_path", "x", attrs{"effect": "create"}),
		"crontab": pred("schedule.register", "schedule", "user crontab", attrs{"effect": "schedule"})} {
		if e := one(t, p, nil, fs(file("/etc/x")), nil); e.Attributes["outcome"] != string(Insufficient) || e.Class != evidence.Unknown {
			t.Errorf("%s: %s %v", name, e.Class, e.Attributes)
		}
	}
	p := pred("file.write", "path", "/srv/x", attrs{"effect": "create"})
	if e := one(t, p, nil, nil, nil); e.Attributes["outcome"] != string(IncompatibleScope) || e.Attributes["reason"] != "outside_scope" {
		t.Errorf("%v", e.Attributes)
	}
	denied := func(_, b *snapshot.Meta) { b.Coverage[0].Issues = []snapshot.Issue{{Path: "/etc/p", Reason: "denied"}} }
	if e := one(t, pred("file.write", "path", "/etc/p/x", attrs{"effect": "create"}), nil, nil, denied); e.Attributes["outcome"] != string(IncompatibleScope) {
		t.Errorf("%v", e.Attributes)
	}
	nohash := file("/etc/h", "hash", "denied")
	delete(nohash.Attrs, "sha256")
	if e := one(t, pred("file.write", "path", "/etc/h", attrs{"effect": "modify"}), fs(nohash), fs(nohash), nil); e.Attributes["outcome"] != string(Insufficient) {
		t.Errorf("uncompared content cannot be 'not observed': %v", e.Attributes)
	}
}

func TestUncheckableOperationsAreSummarised(t *testing.T) {
	r, c := world(t, nil, nil, nil)
	res := outcomes(t, []Prediction{pred("net.download", "url", "https://e.test", nil), pred("privilege.request", "command", "sudo", nil), pred("env.access", "variable", "X", nil)}, r, c)
	if len(res.Evidence) != 1 || res.Counts[Insufficient] != 3 || res.Evidence[0].Class != evidence.Unknown {
		t.Fatalf("%+v", res)
	}
}

func TestConditionalLowersConfidence(t *testing.T) {
	e := one(t, pred("file.write", "path", "/etc/x", attrs{"effect": "create", "conditional": "true"}), nil, nil, nil)
	if e.Attributes["outcome"] != string(NotObserved) || e.Confidence == evidence.High {
		t.Errorf("%+v", e)
	}
	p := pred("file.write", "path", "/etc/x", attrs{"effect": "create"})
	p.Confidence = evidence.Low
	if e := one(t, p, nil, fs(file("/etc/x")), nil); e.Confidence != evidence.Low {
		t.Errorf("a correlation is only as good as its weakest input: %s", e.Confidence)
	}
}

func TestUnmatched(t *testing.T) {
	r, c := world(t, nil, items{snapshot.Filesystem: {file("/etc/known"), file("/etc/other")}, snapshot.Sockets: {{Key: "tcp 0.0.0.0:1", State: snapshot.Present}}}, nil)
	res := outcomes(t, []Prediction{pred("file.write", "path", "/etc/known", attrs{"effect": "create"})}, r, c)
	var got []string
	for _, e := range res.Evidence {
		if e.Attributes["outcome"] == string(Unmatched) {
			got = append(got, e.Subject.Value)
			if len(e.Related) != 1 || !strings.HasPrefix(e.Related[0], "ev-") {
				t.Errorf("not linked to its observation: %+v", e)
			}
		}
	}
	if !slices.Equal(got, []string{"/etc/other", "tcp 0.0.0.0:1"}) || res.Counts[Unmatched] != 2 {
		t.Errorf("%v %v", got, res.Counts)
	}
}

func TestPackageInventoryIsSummarised(t *testing.T) {
	var preds []Prediction
	var after []snapshot.Item
	for i := range 3000 {
		p := fmt.Sprintf("/opt/app/%05d", i)
		preds = append(preds, Prediction{Class: evidence.Declared, Category: "package.file", Kind: "path", Value: p, Effect: "create", SHA256: "aa", Certainty: evidence.Explicit, Confidence: evidence.High, Bulk: true})
		if i%2 == 0 {
			after = append(after, file(p))
		}
	}
	after[0].Attrs["sha256"] = "tampered"
	r, c := world(t, nil, fs(after...), nil)
	res := outcomes(t, preds, r, c)
	if res.Counts[Consistent] != 1499 || res.Counts[NotObserved] != 1500 || res.Counts[Conflicting] != 1 || res.Counts[Unmatched] != 0 || len(res.Evidence) > 5 {
		t.Fatalf("%v, %d evidence items", res.Counts, len(res.Evidence))
	}
	found := false
	for _, e := range res.Evidence {
		found = found || e.Attributes["outcome"] == string(Conflicting) && e.Subject.Value == "/opt/app/00000"
	}
	if !found {
		t.Error("a file that differs from the package must be listed on its own")
	}
}

func TestNoCausalWording(t *testing.T) {
	r, c := world(t, fs(file("/etc/a"), file("/etc/c")), fs(file("/etc/b"), file("/etc/c", "mode", "0600")), nil)
	res := outcomes(t, []Prediction{pred("file.write", "path", "/etc/b", attrs{"effect": "create"}), pred("file.write", "path", "/etc/a", attrs{"effect": "create"}), pred("file.write", "path", "/etc/c", attrs{"effect": "create"}),
		pred("file.write", "path", "/etc/d", attrs{"effect": "create"}), pred("file.write", "path", "/srv/d", attrs{"effect": "create"})}, r, c)
	raw, _ := json.Marshal(res)
	text := strings.ToLower(string(raw))
	for _, bad := range []string{"caused by", "because of the installer", "proves", "was made by", "verified"} {
		if strings.Contains(text, bad) {
			t.Errorf("causal wording %q", bad)
		}
	}
	if !strings.Contains(strings.Join(res.Limitations, " "), "cause") {
		t.Error("missing causation statement")
	}
	again, _ := json.Marshal(outcomes(t, []Prediction{pred("file.write", "path", "/etc/b", attrs{"effect": "create"})}, r, c))
	twice, _ := json.Marshal(outcomes(t, []Prediction{pred("file.write", "path", "/etc/b", attrs{"effect": "create"})}, r, c))
	if string(again) != string(twice) {
		t.Error("not deterministic")
	}
}

func TestDeclaredDependencyIsNotUnmatched(t *testing.T) {
	added := func(n string) snapshot.Item {
		return snapshot.Item{Key: n + ":amd64", State: snapshot.Present, Attrs: attrs{"name": n, "version": "1", "status": "install ok installed"}}
	}
	r, c := world(t, nil, items{snapshot.Packages: {added("libdep"), added("other")}}, nil)
	dep := attrs{"effect": "install", "relationship": "Depends"}
	res := outcomes(t, []Prediction{pred("package.dependency", "package", "libdep", dep), pred("package.dependency", "package", "present-already", dep)}, r, c)
	if res.Counts[Consistent] != 1 || res.Counts[Unmatched] != 1 || res.Counts[NotObserved] != 0 {
		t.Errorf("%v", res.Counts)
	}
}
