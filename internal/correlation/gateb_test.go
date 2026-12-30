package correlation

import (
	"strings"
	"testing"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

// These tests hold the correlator to one question: when do two snapshots
// justify saying "not observed" or "conflicting"?

func dir(key string) snapshot.Item {
	return snapshot.Item{Key: key, State: snapshot.Present, Attrs: attrs{"type": "directory", "mode": "0755", "uid": "0", "gid": "0"}}
}

func link(key, target string) snapshot.Item {
	return snapshot.Item{Key: key, State: snapshot.Present, Attrs: attrs{"type": "symlink", "mode": "0777", "uid": "0", "gid": "0", "target": target}}
}

func want(t *testing.T, name string, e evidence.Evidence, o Outcome, reason string) {
	t.Helper()
	if e.Attributes["outcome"] != string(o) || reason != "" && e.Attributes["reason"] != reason {
		t.Errorf("%s: %s/%s, want %s/%s (%s)", name, e.Attributes["outcome"], e.Attributes["reason"], o, reason, e.Explanation)
	}
}

func write(p string, kv ...string) Prediction {
	a := attrs{"effect": "create"}
	for i := 0; i < len(kv); i += 2 {
		a[kv[i]] = kv[i+1]
	}
	return pred("file.write", "path", p, a)
}

func TestReplacedFilesystemIsNotNotObserved(t *testing.T) {
	e := one(t, write("/opt/x"), nil, fs(file("/opt/x")), func(a, b *snapshot.Meta) {
		a.Roots = []snapshot.RootInfo{{Path: "/opt", Present: true, FSID: "1"}}
		b.Roots = []snapshot.RootInfo{{Path: "/opt", Present: true, FSID: "2"}}
	})
	want(t, "replaced", e, IncompatibleScope, "filesystem_replaced")
}

func TestWritesThroughSymbolicLinks(t *testing.T) {
	parent := []snapshot.Item{link("/opt/man", "share/man"), dir("/opt/share"), dir("/opt/share/man")}
	want(t, "parent", one(t, write("/opt/man/page"), fs(parent...), fs(append(parent[:3:3], file("/opt/share/man/page"))...), nil), Consistent, "")
	want(t, "parent, no change", one(t, write("/opt/man/page"), fs(parent...), fs(parent...), nil), NotObserved, "")
	want(t, "final", one(t, write("/opt/conf"), fs(link("/opt/conf", "real"), file("/opt/real")), fs(link("/opt/conf", "real"), file("/opt/real", "sha256", "b")), nil), Consistent, "")
	out := fs(link("/opt/conf", "/srv/real"))
	want(t, "leaves the scope", one(t, write("/opt/conf"), out, out, nil), IncompatibleScope, "outside_scope")
	loop := fs(link("/opt/a", "b"), link("/opt/b", "a"))
	want(t, "loop", one(t, write("/opt/a"), loop, loop, nil), Insufficient, "symbolic_link")
	hidden := fs(link("/opt/a", "/srv/token=[redacted]"))
	want(t, "redacted", one(t, write("/opt/a"), hidden, hidden, nil), Insufficient, "symbolic_link")
	rm := pred("file.remove", "path", "/opt/conf", attrs{"effect": "remove"})
	want(t, "removing the link itself", one(t, rm, out, nil, nil), Consistent, "")
	want(t, "link kept", one(t, rm, out, out, nil), NotObserved, "")
}

func TestRecursiveNeedsTheWholeTree(t *testing.T) {
	rec := write("/srv/app", "recursive", "true")
	target := func(a, b *snapshot.Meta) {
		for _, m := range []*snapshot.Meta{a, b} {
			m.Scope.Targets = []snapshot.Target{{Path: "/srv/app", Status: snapshot.TargetAccepted}}
		}
	}
	want(t, "target directory is never listed", one(t, rec, fs(dir("/srv/app")), fs(dir("/srv/app")), target), Insufficient, "partly_visible")
	absent := fs(snapshot.Item{Key: "/srv/app", State: snapshot.Absent})
	want(t, "nothing can exist below an absent directory", one(t, rec, absent, absent, target), NotObserved, "")
	below := write("/opt/app", "recursive", "true")
	tree := fs(dir("/opt/app"), dir("/opt/app/private"))
	denied := func(a, b *snapshot.Meta) {
		for _, m := range []*snapshot.Meta{a, b} {
			m.Coverage[0].Issues = []snapshot.Issue{{Path: "/opt/app/private", Reason: "denied"}}
			m.Coverage[0].IssueTotal = 1
		}
	}
	want(t, "unreadable subdirectory", one(t, below, tree, tree, denied), Insufficient, "partly_visible")
	want(t, "fully listed", one(t, below, tree, tree, nil), NotObserved, "")
	h := file("/opt/app/k", "hash", "protected")
	delete(h.Attrs, "sha256")
	want(t, "unhashed file below", one(t, below, fs(dir("/opt/app"), h), fs(dir("/opt/app"), h), nil), Insufficient, "content_not_compared")
	gone := one(t, below, fs(dir("/opt/app"), file("/opt/app/old")), fs(dir("/opt/app")), nil)
	want(t, "an unrelated removal below is no contradiction", gone, NotObserved, "")
}

func TestUnitsOutsideWhatIsCollected(t *testing.T) {
	unit := func(name, effect string, kv ...string) Prediction {
		a := attrs{"effect": effect}
		for i := 0; i < len(kv); i += 2 {
			a[kv[i]] = kv[i+1]
		}
		return pred("service.register", "unit", name, a)
	}
	for _, n := range []string{"data.mount", "graphical.target", "my.slice"} {
		want(t, n, one(t, unit(n, "enable"), nil, nil, nil), Insufficient, "not_visible")
	}
	want(t, "instance", one(t, unit("getty@tty9.service", "enable"), nil, nil, nil), Insufficient, "template_instance")
	want(t, "normal", one(t, unit("x.service", "enable"), nil, nil, nil), NotObserved, "")
	svc := func(kv ...string) items {
		a := attrs{}
		for i := 0; i < len(kv); i += 2 {
			a[kv[i]] = kv[i+1]
		}
		return items{snapshot.Services: {{Key: "system:x.timer", State: snapshot.Present, Attrs: a}}}
	}
	want(t, "unmask", one(t, unit("x.timer", "unmask"), svc("enabled", "masked"), svc("enabled", "disabled"), nil), Consistent, "")
	started := pred("schedule.register", "unit", "x.timer", attrs{"effect": "schedule"})
	want(t, "started timer", one(t, started, svc("active", "inactive"), svc("active", "active"), nil), Consistent, "")
	want(t, "enable while only the running state differs", one(t, unit("x.timer", "enable"), svc("active", "active", "enabled", "enabled"), svc("active", "inactive", "enabled", "enabled"), nil), NotObserved, "")
	want(t, "enable but it was disabled", one(t, unit("x.timer", "enable"), svc("enabled", "enabled"), svc("enabled", "disabled"), nil), Conflicting, "")
}

func TestOtherPropertiesAreNoContradiction(t *testing.T) {
	want(t, "chmod already right", one(t, pred("perm.change", "path", "/opt/x", attrs{"effect": "mode", "mode": "0644"}), fs(file("/opt/x")), fs(file("/opt/x", "sha256", "b")), nil), NotObserved, "")
	decl := Prediction{Class: evidence.Declared, Category: "package.file", Kind: "path", Value: "/opt/x", Effect: "create", SHA256: "aa", Certainty: evidence.Explicit, Confidence: evidence.High}
	e := one(t, decl, fs(file("/opt/x", "mode", "0600")), fs(file("/opt/x")), nil)
	want(t, "identical content, other mode", e, NotObserved, "")
	want(t, "link replaced by the declared file", one(t, decl, fs(link("/opt/x", "y")), fs(file("/opt/x")), nil), Consistent, "")
	e = one(t, decl, fs(file("/opt/x")), fs(file("/opt/x", "sha256", "bb")), nil)
	want(t, "tampered", e, Conflicting, "")
	if !strings.Contains(e.Explanation, "not the content declared") {
		t.Error(e.Explanation)
	}
	if e = one(t, decl, fs(file("/opt/x")), nil, nil); e.Attributes["outcome"] != string(Conflicting) || strings.Contains(e.Explanation, "content") {
		t.Errorf("a removal says nothing about content: %s", e.Explanation)
	}
}

func TestStateThatSnapshotsDoNotRecord(t *testing.T) {
	for _, k := range []string{"capabilities", "acl", "file_attributes"} {
		p := pred("perm.change", "path", "/opt/x", attrs{"effect": "mode", k: "true"})
		want(t, k, one(t, p, fs(file("/opt/x")), fs(file("/opt/x", "mode", "0700")), nil), Insufficient, "not_visible")
	}
	want(t, "symbolic mode that does not fit", one(t, pred("perm.change", "path", "/opt/x", attrs{"effect": "mode", "mode": "u+x"}), fs(file("/opt/x")), fs(file("/opt/x", "mode", "0600")), nil), Insufficient, "")
}

func TestUnverifiedContentIsSaid(t *testing.T) {
	after := file("/opt/x", "hash", "not_requested", "size", "3")
	delete(after.Attrs, "sha256")
	decl := Prediction{Class: evidence.Declared, Category: "package.file", Kind: "path", Value: "/opt/x", Effect: "create", SHA256: "aa", Size: "3", Certainty: evidence.Explicit, Confidence: evidence.High}
	e := one(t, decl, nil, fs(after), nil)
	want(t, "same size", e, Consistent, "content_not_checked")
	if e.Confidence == evidence.High || !strings.Contains(e.Explanation, "not checked") {
		t.Errorf("%s %s", e.Confidence, e.Explanation)
	}
	decl.Size = "4"
	want(t, "other size", one(t, decl, nil, fs(after), nil), Conflicting, "")
	decl.Size, decl.Bulk = "3", true
	if e = one(t, decl, nil, fs(after), nil); !strings.Contains(e.Explanation, "not checked") || !strings.Contains(e.Explanation, "--hash-targets") {
		t.Errorf("%s", e.Explanation)
	}
}

func TestCopyIntoDirectoryChecksTheChild(t *testing.T) {
	d := dir("/opt/share")
	key := file("/opt/share/k.pem", "hash", "protected")
	delete(key.Attrs, "sha256")
	want(t, "never hashed", one(t, write("/opt/share", "child", "k.pem"), fs(d, key), fs(d, key), nil), Insufficient, "content_not_compared")
	want(t, "always excluded", one(t, write("/opt/share", "child", ".netrc"), fs(d), fs(d), nil), IncompatibleScope, "excluded")
	want(t, "destination is a file", one(t, write("/opt/share", "child", ".netrc"), fs(file("/opt/share")), fs(file("/opt/share")), nil), NotObserved, "")
}

func TestConfigComponentCountsAsCoverage(t *testing.T) {
	e := one(t, write("/etc/cron.d/x"), nil, nil, func(a, b *snapshot.Meta) {
		for _, m := range []*snapshot.Meta{a, b} {
			m.Coverage[0].Status, m.Roots = snapshot.Skipped, nil
			m.ConfigRoots = []snapshot.RootInfo{{Path: "/etc/cron.d", Present: true}}
		}
	})
	want(t, "config only", e, NotObserved, "")
}

// TestStopIsNotDisable covers audit finding A-13: stopping a service says
// nothing about whether it starts again.
func TestStopIsNotDisable(t *testing.T) {
	unit := func(active, enabled string) items {
		return items{snapshot.Services: {snapshot.Item{Key: "system:x.service", State: snapshot.Present, Attrs: map[string]string{"active": active, "enabled": enabled}}}}
	}
	p := pred("service.register", "unit", "x.service", attrs{"effect": "stop"})
	want(t, "stopped", one(t, p, unit("active", "enabled"), unit("inactive", "enabled"), nil), Consistent, "")
	want(t, "started", one(t, p, unit("inactive", "enabled"), unit("active", "enabled"), nil), Conflicting, "")
	if e := one(t, p, unit("active", "enabled"), unit("active", "disabled"), nil); e.Attr("outcome") == string(Consistent) {
		t.Error("disabling is not stopping")
	}
}
