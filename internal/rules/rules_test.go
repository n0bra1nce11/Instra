package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/n0bra1nce11/instra/internal/evidence"
)

func load(t testing.TB, y string) (Set, []Problem) {
	t.Helper()
	return Load(strings.NewReader(y))
}

func rule(extra string) string {
	return "schema: 1\nrules:\n  - id: X-1\n    version: 1\n    title: t\n    category: c\n    level: review\n    confidence: high\n    explanation: e\n    recommendation: r\n    false_positives: f\n" + extra
}

const okMatch = "    match: {field: category, equals: a}\n"

func TestInvalidRules(t *testing.T) {
	deep := strings.Repeat("{not: ", 40) + "{field: class, exists: true}" + strings.Repeat("}", 40)
	for name, y := range map[string]string{
		"unknown key": rule(okMatch + "    command: rm\n"), "unknown field": rule("    match: {field: shell, equals: x}\n"), "bad regex": rule("    match: {field: category, regex: '('}\n"),
		"duplicate": rule(okMatch) + strings.TrimPrefix(rule(okMatch), "schema: 1\nrules:\n"), "no operator": rule("    match: {field: category}\n"),
		"two operators": rule("    match: {field: category, equals: a, prefix: b}\n"), "mixed": rule("    match: {field: category, equals: a, all: []}\n"), "empty all": rule("    match: {all: []}\n"),
		"deep": rule("    match: " + deep + "\n"), "alias": "schema: 1\nx: &a [1]\nrules: *a\n", "schema": "schema: 2\nrules: []\n", "level": strings.Replace(rule(okMatch), "review", "critical", 1),
		"no match": rule(""), "id": strings.Replace(rule(okMatch), "X-1", "x y", 1), "version": strings.Replace(rule(okMatch), "version: 1", "version: 0", 1), "missing text": strings.Replace(rule(okMatch), "    explanation: e\n", "", 1),
		"issue on predicted": strings.Replace(rule(okMatch), "review", "issue", 1), "issue any": strings.Replace(rule("    match:\n      any:\n        - {field: class, equals: OBSERVED}\n        - {field: category, equals: a}\n"), "review", "issue", 1),
		"bad glob": rule("    match: {field: category, glob: '['}\n"), "not yaml": "\t: [", "empty": "", "two documents": rule(okMatch) + "---\nschema: 1\n", "bad class": rule("    match: {field: class, equals: MAYBE}\n"),
		"null operand": rule("    match: {field: subject.value, equals: }\n"), "impossible certainty": rule("    match: {field: certainty, equals: exact}\n"),
		"safety title": strings.Replace(rule(okMatch), "title: t", "title: completely safe software", 1),
		"safety claim": strings.Replace(rule(okMatch), "explanation: e", "explanation: This software is safe.", 1),
	} {
		_, problems := load(t, y)
		if len(problems) == 0 {
			t.Errorf("%s: accepted", name)
			continue
		}
		if name != "empty" && !slices.ContainsFunc(problems, func(p Problem) bool { return p.Line > 0 }) {
			t.Errorf("%s: no line number in %v", name, problems)
		}
	}
	if _, p := Load(strings.NewReader("# " + strings.Repeat("x", 300<<10))); len(p) != 1 || !strings.Contains(p[0].Message, "large") {
		t.Errorf("%v", p)
	}
}

func ev(change func(*evidence.Evidence)) evidence.Evidence {
	e := evidence.Evidence{Class: evidence.Predicted, Category: "a", Subject: evidence.Subject{Kind: "path", Value: "/etc/x.conf"}, Certainty: evidence.Explicit, Confidence: evidence.High,
		Availability: evidence.Available, Explanation: "x", Attributes: map[string]string{"k": "v"}, After: map[string]string{"mode": "0644"}, Source: evidence.Source{Module: "m"}}
	if change != nil {
		change(&e)
	}
	return e
}

func evaluate(t testing.TB, s Set, items ...evidence.Evidence) []Finding {
	t.Helper()
	evidence.AssignIDs(items)
	f := s.Evaluate(items)
	for _, x := range f {
		for _, id := range x.EvidenceIDs {
			if !slices.ContainsFunc(items, func(e evidence.Evidence) bool { return e.ID == id }) {
				t.Fatalf("%s refers to unknown evidence %s", x.RuleID, id)
			}
		}
		if len(x.EvidenceIDs) == 0 || x.ID == "" || x.Explanation == "" || x.Recommendation == "" || x.FalsePositives == "" || x.RuleVersion == 0 {
			t.Fatalf("incomplete finding %+v", x)
		}
	}
	return f
}

func TestOperators(t *testing.T) {
	for cond, want := range map[string]bool{
		"{field: category, equals: a}": true, "{field: category, equals: b}": false, "{field: class, in: [OBSERVED, PREDICTED]}": true, "{field: subject.value, prefix: /etc/}": true,
		"{field: subject.value, glob: '/etc/*.conf'}": true, "{field: subject.value, glob: '/*.conf'}": false, "{field: subject.value, regex: '^/etc/x'}": true, "{field: attr.k, exists: true}": true,
		"{field: attr.z, exists: true}": false, "{field: attr.z, exists: false}": true, "{field: after.mode, equals: '0644'}": true, "{field: module, equals: m}": true, "{field: before.mode, equals: ''}": false,
		"{not: {field: category, equals: a}}": false, "{all: [{field: category, equals: a}, {field: attr.k, equals: v}]}": true, "{any: [{field: category, equals: z}, {field: attr.k, equals: v}]}": true,
	} {
		s, p := load(t, rule("    match: "+cond+"\n"))
		if len(p) > 0 {
			t.Errorf("%s: %v", cond, p)
			continue
		}
		if got := len(evaluate(t, s, ev(nil))) == 1; got != want {
			t.Errorf("%s: %v, want %v", cond, got, want)
		}
	}
}

func TestFindingKeepsUncertainty(t *testing.T) {
	s, _ := load(t, rule(okMatch))
	low := func(e *evidence.Evidence) {
		e.Confidence, e.Availability, e.Limitations = evidence.Low, evidence.Partial, []string{"caveat"}
	}
	f := evaluate(t, s, ev(low))[0]
	if f.Confidence != evidence.Low || f.Availability != evidence.Partial || !slices.Contains(f.Limitations, "caveat") {
		t.Errorf("%+v", f)
	}
	f = evaluate(t, s, ev(low), ev(nil))[0]
	if f.Confidence != evidence.High || f.Total != 2 || f.Availability != evidence.Partial {
		t.Errorf("%+v", f)
	}
}

func defaults(t testing.TB) Set {
	s, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDefaultRules(t *testing.T) {
	s := defaults(t)
	mk := func(class evidence.Class, category, kind, value string, kv ...string) evidence.Evidence {
		return ev(func(e *evidence.Evidence) {
			e.Class, e.Category, e.Subject, e.Attributes, e.After = class, category, evidence.Subject{Kind: kind, Value: value}, map[string]string{}, nil
			for i := 0; i < len(kv); i += 2 {
				e.Attributes[kv[i]] = kv[i+1]
			}
		})
	}
	P, D, O, C, U := evidence.Predicted, evidence.Declared, evidence.Observed, evidence.Correlated, evidence.Unknown
	unresolved := mk(P, "file.write", "path", "$X")
	unresolved.Certainty = evidence.Unresolved
	enabled := mk(O, "service.state", "unit", "system:x")
	enabled.Before, enabled.After = map[string]string{"enabled": "disabled"}, map[string]string{"enabled": "enabled"}
	disabled := mk(O, "service.state", "unit", "system:x")
	disabled.Before, disabled.After = enabled.After, enabled.Before
	covered := map[string]bool{}
	for _, tc := range []struct {
		id    string
		match evidence.Evidence
		near  evidence.Evidence
	}{
		{"INS-PRIV-001", mk(P, "privilege.request", "command", "sudo"), mk(P, "process.invoke", "command", "sudoedit")},
		{"INS-PRIV-002", mk(P, "account.change", "account", "x"), mk(P, "file.write", "path", "/home/x")},
		{"INS-PRIV-003", mk(O, "file.added", "path", "/etc/sudoers.d/x"), mk(O, "file.added", "path", "/etc/sudoersx")},
		{"INS-SHELL-001", mk(O, "file.content", "path", "/etc/profile", "implies", "shell.startup"), mk(O, "file.content", "path", "/etc/profile2")},
		{"INS-SVC-001", enabled, disabled}, {"INS-SVC-001", mk(D, "service.register", "unit", "x", "effect", "create"), mk(P, "service.register", "unit", "x", "effect", "disable")},
		{"INS-HOOK-001", mk(D, "system.hook", "path", "/etc/ld.so.preload"), mk(O, "file.removed", "path", "/etc/ld.so.preload", "implies", "system.hook")},
		{"INS-REPO-001", mk(P, "repo.change", "path", "/etc/apt/x"), mk(P, "file.write", "path", "/etc/apt")},
		{"INS-PERM-001", mk(P, "perm.change", "path", "/x", "mode", "755"), mk(P, "file.write", "path", "/x")},
		{"INS-PERM-002", mk(P, "perm.change", "path", "/x", "mode", "u+s", "special", "setuid"), mk(P, "perm.change", "path", "/x", "mode", "755")},
		{"INS-PERM-002", mk(P, "perm.change", "path", "/x", "mode", "4755", "special", "setuid"), mk(P, "perm.change", "path", "/x", "mode", "0644")},
		{"INS-PERM-002", mk(P, "perm.change", "path", "/x", "mode", "777", "special", "world-writable"), mk(P, "perm.change", "path", "/x", "mode", "+x")},
		{"INS-PERM-002", mk(P, "perm.change", "path", "/x", "mode", "o+w", "special", "world-writable"), mk(P, "perm.change", "path", "/x", "mode", "1755")},
		{"INS-PERM-003", mk(O, "file.added", "path", "/x", "special", "world-writable", "executable", "true", "type", "file"), mk(O, "file.added", "path", "/x", "special", "world-writable", "type", "file")},
		{"INS-EXEC-001", mk(O, "file.added", "path", "/opt/x", "unusual_location", "true"), mk(O, "file.added", "path", "/usr/bin/x", "executable", "true")},
		{"INS-PRIV-003", mk(D, "file.write", "path", "/usr/share/polkit-1/rules.d/x"), mk(P, "file.write", "path", "/usr/share/polkit")},
		{"INS-SCHED-001", mk(O, "config.added", "path", "/etc/cron.d/x", "implies", "schedule.register"), mk(O, "file.removed", "path", "/etc/cron.d/x", "implies", "schedule.register")},
		{"INS-SCHED-001", mk(O, "file.content", "path", "/etc/cron.d/x", "implies", "schedule.register"), mk(O, "file.mode", "path", "/etc/cron.d/x", "implies", "schedule.register")},
		{"INS-SCHED-001", mk(P, "schedule.register", "schedule", "user crontab", "effect", "schedule"), mk(P, "schedule.register", "schedule", "user crontab", "effect", "remove")},
		{"INS-DL-002", mk(P, "net.download", "url", "HTTP://e.test"), mk(P, "net.download", "url", "HTTPS://e.test")},
		{"INS-DL-002", mk(P, "net.download", "url", "e.test/x", "transport", "assumed_http"), mk(P, "net.download", "url", "e.test/x")},
		{"INS-REMOVE-001", mk(P, "file.remove", "path", "/etc/*", "recursive", "true"), mk(P, "file.remove", "path", "/etc/app/*", "recursive", "true")},
		{"INS-SCHED-001", mk(P, "schedule.register", "schedule", "user crontab"), mk(P, "process.invoke", "command", "crond")},
		{"INS-NET-001", mk(O, "socket.added", "socket", "tcp 0.0.0.0:1", "scope", "all_addresses"), mk(O, "socket.added", "socket", "tcp 127.0.0.1:1", "scope", "loopback")},
		{"INS-DYN-001", mk(P, "dynamic.command", "command", "eval"), mk(P, "dynamic.command", "command", "bash", "input_source", "download")},
		{"INS-PRIV-003", mk(P, "access.rules", "path", "~/.ssh/authorized_keys"), mk(P, "file.write", "path", "/etc/ssh/ssh_config")},
		{"INS-DYN-002", mk(P, "dynamic.command", "command", "bash", "input_source", "download"), mk(P, "dynamic.command", "command", "eval")},
		{"INS-DYN-003", unresolved, mk(P, "file.write", "path", "/x")},
		{"INS-DL-001", mk(P, "net.download", "url", "https://e.test"), mk(P, "process.invoke", "command", "curlie")},
		{"INS-DL-002", mk(P, "net.download", "url", "http://e.test"), mk(P, "net.download", "url", "https://e.test")},
		{"INS-REMOVE-001", mk(P, "file.remove", "path", "$DIR/", "recursive", "true"), mk(P, "file.remove", "path", "/opt/app", "recursive", "true")},
		{"INS-PKG-001", mk(D, "package.unsafe_entry", "path", "../x"), mk(D, "package.metadata", "package", "x")},
		{"INS-MATCH-001", mk(C, "correlation.unmatched", "path", "/x"), mk(C, "correlation.unmatched", "path", "/x", "executable", "true")},
		{"INS-MATCH-002", mk(C, "correlation.conflicting", "path", "/x"), mk(C, "correlation.consistent", "path", "/x")},
		{"INS-MATCH-003", mk(C, "correlation.unmatched", "path", "/x", "executable", "true"), mk(C, "correlation.unmatched", "path", "/x")},
		{"INS-COV-001", mk(U, "analysis.syntax", "source", "x"), mk(O, "file.added", "path", "/x")},
		{"INS-COV-002", mk(U, "correlation.insufficient", "path", "/x"), mk(C, "correlation.consistent", "path", "/x")},
	} {
		has := func(e evidence.Evidence) bool {
			return slices.ContainsFunc(evaluate(t, s, e), func(f Finding) bool { return f.RuleID == tc.id })
		}
		covered[tc.id] = true
		if !has(tc.match) {
			t.Errorf("%s did not match", tc.id)
		}
		if has(tc.near) {
			t.Errorf("%s matched a near miss", tc.id)
		}
	}
	for _, r := range s.Rules {
		if !covered[r.ID] {
			t.Errorf("rule %s has no test", r.ID)
		}
	}
}

func TestRoutineInstallIsNotIssue(t *testing.T) {
	for _, r := range defaults(t).Rules {
		text := strings.ToLower(r.Title + r.Explanation + r.Recommendation)
		if strings.Contains(text, "malicious") || strings.Contains(text, "malware") || strings.Contains(text, "is safe") {
			t.Errorf("%s: loaded wording", r.ID)
		}
	}
	f := evaluate(t, defaults(t), ev(func(e *evidence.Evidence) { e.Category = "package.install" }), ev(func(e *evidence.Evidence) { e.Category = "privilege.request" }))
	for _, x := range f {
		if x.Level == Issue || x.Level == Review {
			t.Errorf("routine step raised %s %s", x.Level, x.RuleID)
		}
	}
}

func TestLevels(t *testing.T) {
	if !Issue.AtLeast(Review) || Info.AtLeast(Review) || !Review.AtLeast(Review) {
		t.Fatal("level order")
	}
	if _, err := ParseLevel("high"); err == nil {
		t.Fatal("unknown level accepted")
	}
}

func FuzzLoad(f *testing.F) {
	f.Add(rule(okMatch))
	f.Fuzz(func(t *testing.T, s string) { Load(strings.NewReader(s)) })
}
