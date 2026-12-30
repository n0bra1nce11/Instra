package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/n0bra1nce11/instra/internal/analyzer"
	"github.com/n0bra1nce11/instra/internal/assessment"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/packages"
	"github.com/n0bra1nce11/instra/internal/rules"
	"github.com/n0bra1nce11/instra/internal/snapshot"
)

func sample(hostile string) assessment.Assessment {
	at := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	info := func(id string) assessment.SnapshotInfo {
		return assessment.SnapshotInfo{ID: id, Name: id + "-name", CreatedAt: at, Status: snapshot.Partial, Roots: []snapshot.RootInfo{{Path: "/home/secretuser/tree", Present: true}},
			Coverage: []snapshot.Coverage{{Component: snapshot.Filesystem, Status: snapshot.Partial, Count: 3, IssueTotal: 1, Issues: []snapshot.Issue{{Path: "/etc/denied-dir", Reason: "denied"}}}, {Component: snapshot.Packages, Status: snapshot.Unavailable, Reason: "missing"}}}
	}
	mk := func(c evidence.Class, category, value string, at map[string]string) evidence.Evidence {
		return evidence.Evidence{Class: c, Category: category, Subject: evidence.Subject{Kind: "path", Value: value}, Certainty: evidence.Explicit, Confidence: evidence.High, Availability: evidence.Available,
			Source: evidence.Source{Module: "m", File: "install.sh", Line: 7}, Explanation: "explained", Excerpt: hostile, Attributes: at, Limitations: []string{"item-limitation"}}
	}
	a := assessment.Assessment{SchemaVersion: 1, ID: "assessment-042", Kind: assessment.Comparison, Title: hostile, CreatedAt: at, AppVersion: "9.8.7",
		System: assessment.System{OS: "Fixture Linux", Kernel: "1", Hostname: "secret-host", User: "secretuser", Home: "/home/secretuser"}, Artifact: &assessment.Artifact{Name: hostile, Kind: assessment.Package, SHA256: "abc123sum", Size: 10},
		Package:    &packages.Package{Name: hostile, Version: "1.2.3-pkg", Architecture: "amd64", Maintainer: hostile, Description: hostile, Dependencies: []packages.Dependency{{Kind: "Depends", Value: "libdep"}}, Scripts: []packages.Script{{Name: "postinst", Syntax: analyzer.SyntaxOK}}},
		Comparison: &assessment.Compared{Before: info("snapshot-001"), After: info("snapshot-002"), Against: "assessment-041", Changes: map[string]int{"file.added": 1}, Outcomes: map[string]int{"consistent": 1}},
		Incomplete: true, Reasons: []string{"reason-incomplete"}, Limitations: []string{"Snapshots show differences between two moments. They do not show what caused a difference."},
		Evidence: []evidence.Evidence{mk(evidence.Predicted, "file.write", "/etc/predicted", nil), mk(evidence.Observed, "file.added", "/home/secretuser/observed", nil), mk(evidence.Correlated, "correlation.consistent", "/etc/correlated", map[string]string{"outcome": "consistent"}), mk(evidence.Unknown, "analysis.syntax", "unknown-thing", nil)}}
	evidence.AssignIDs(a.Evidence)
	a.Findings = []rules.Finding{{ID: "fd", RuleID: "INS-X-001", RuleVersion: 3, Title: "finding-title", Level: rules.Review, Category: "cat", Confidence: evidence.Medium, Explanation: "finding-explained", Recommendation: "finding-recommended", FalsePositives: "finding-false", EvidenceIDs: []string{a.Evidence[0].ID}, Total: 1}}
	a.EvidenceTotal = len(a.Evidence)
	a.Summarize()
	return a
}

func render(t *testing.T, f Format, a assessment.Assessment, o Options) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(&b, f, a, o); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestReportFields(t *testing.T) {
	a := sample("plain")
	for _, f := range Formats {
		out := render(t, f, a, Options{})
		if f == Markdown {
			out = strings.ReplaceAll(out, `\`, "")
		}
		for _, want := range []string{"assessment-042", "2026-12-29", "9.8.7", "Fixture Linux", "abc123sum", "snapshot-001-name", "snapshot-002-name", "/etc/predicted", "1.2.3-pkg", "libdep", "postinst", "file.added", "consistent", "INS-X-001",
			"finding-title", "finding-explained", "finding-recommended", "finding-false", a.Evidence[0].ID, "/etc/denied-dir", "denied", "reason-incomplete", "They do not show what caused", "do not show that software is harmful", "item-limitation", "assessment-041", "PREDICTED", "UNKNOWN", "best effort", "install.sh"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q", f, want)
			}
		}
	}
}

func TestHostIdentityOmittedByDefault(t *testing.T) {
	a := sample("plain")
	for _, f := range Formats {
		out := render(t, f, a, Options{})
		plain := strings.ReplaceAll(out, `\`, "")
		if strings.Contains(plain, "secret-host") || strings.Contains(plain, "secretuser") {
			t.Errorf("%s leaks host identity", f)
		}
		if !strings.Contains(strings.ReplaceAll(out, `\`, ""), "~/observed") {
			t.Errorf("%s: home not shortened", f)
		}
		if out := render(t, f, a, Options{IncludeHost: true}); !strings.Contains(strings.ReplaceAll(out, `\`, ""), "secret-host") {
			t.Errorf("%s: --include-host ignored", f)
		}
	}
	if a.System.Hostname != "secret-host" {
		t.Error("rendering changed its input")
	}
	b := sample("plain")
	b.Evidence[0].Subject.Value = "/home/secretuser2/x"
	if out := render(t, JSON, b, Options{}); !strings.Contains(out, "/home/secretuser2/x") {
		t.Error("another directory with the same prefix was rewritten")
	}
}

const attack = "\"><script>alert(1)</script><img src=x onerror=alert(1)> [x](javascript:alert(1)) ![i](http://evil.test/i.png) <http://evil.test> `code` | cell\n# heading\n\x1b[31m\u202e</style><a href='http://evil.test'>"

func TestReportHostileInputHTML(t *testing.T) {
	out := render(t, HTML, sample(attack), Options{IncludeHost: true})
	doc, err := html.Parse(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	csp := false
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "img", "iframe", "object", "embed", "form", "base", "link", "svg", "video", "input":
				t.Errorf("element <%s>", n.Data)
			}
			for _, a := range n.Attr {
				if strings.HasPrefix(a.Key, "on") || a.Key == "src" || a.Key == "style" || a.Key == "href" && !strings.HasPrefix(a.Val, "#") {
					t.Errorf("<%s %s=%q>", n.Data, a.Key, a.Val)
				}
				csp = csp || a.Key == "content" && strings.Contains(a.Val, "default-src 'none'") && !strings.Contains(a.Val, "unsafe")
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if !csp {
		t.Error("no restrictive content security policy")
	}
	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Error("control characters survived")
	}
}

func TestReportHostileInputMarkdown(t *testing.T) {
	out := render(t, Markdown, sample(attack), Options{})
	for _, bad := range []string{"<script", "<img", "](javascript", "](http", "<http", "\n# heading", "\x1b", "\u202e", "<a "} {
		if strings.Contains(out, bad) {
			t.Errorf("active Markdown %q", bad)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "|") && strings.Count(strings.ReplaceAll(line, `\|`, ""), "|") < 3 {
			t.Errorf("broken table row %q", line)
		}
	}
}

func TestJSONIsValidAndComplete(t *testing.T) {
	var d Document
	if err := json.Unmarshal([]byte(render(t, JSON, sample(attack), Options{})), &d); err != nil {
		t.Fatal(err)
	}
	if d.SchemaVersion != 1 || len(d.Assessment.Evidence) != 4 || len(d.Notices) == 0 || d.HostDetails {
		t.Errorf("%+v", d)
	}
}

func TestLongReportsStateWhatIsLeftOut(t *testing.T) {
	a := sample("plain")
	for i := range maxListed + 50 {
		a.Evidence = append(a.Evidence, evidence.Evidence{ID: fmt.Sprint("ev-", i), Class: evidence.Observed, Category: "file.added", Subject: evidence.Subject{Kind: "path", Value: fmt.Sprint("/n/", i)}, Explanation: "x"})
	}
	for _, f := range []Format{HTML, Markdown} {
		if out := render(t, f, a, Options{}); !strings.Contains(out, "54 more") {
			t.Errorf("%s silently truncates", f)
		}
	}
}

func TestNoSafetyClaims(t *testing.T) {
	a := sample("plain")
	a.Findings, a.Evidence = nil, nil
	a.EvidenceTotal = 0
	a.Summarize()
	for _, f := range Formats {
		out := strings.ToLower(render(t, f, a, Options{}))
		for _, bad := range []string{"is safe", "no threats", "clean bill", "security score", "certified", "verified safe"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: %q", f, bad)
			}
		}
	}
}

func TestParseFormat(t *testing.T) {
	if f, err := ParseFormat("md"); err != nil || f != Markdown {
		t.Error(err)
	}
	if _, err := ParseFormat("pdf"); err == nil {
		t.Error("pdf")
	}
}

func TestNamesInsidePathsAreRemoved(t *testing.T) {
	a := sample("plain")
	a.Evidence[0].Subject.Value = "/var/spool/cron/crontabs/secretuser"
	a.Evidence[3].Subject.Value = "/etc/secret-host.conf"
	a.Evidence[1].Subject.Value = "/srv/secretuser2"
	for _, f := range Formats {
		out := strings.ReplaceAll(render(t, f, a, Options{}), `\`, "")
		if strings.Contains(out, "crontabs/secretuser") || strings.Contains(out, "secret-host") || !strings.Contains(out, "/srv/secretuser2") {
			t.Errorf("%s: names inside paths", f)
		}
	}
}

func TestCorrelationRowsNameTheirSources(t *testing.T) {
	a := sample("plain")
	a.Evidence[2].Related = []string{a.Evidence[0].ID}
	a.Comparison.Before.Exclude = []snapshot.Path{"/srv/left-out"}
	for _, f := range Formats {
		out := strings.ReplaceAll(render(t, f, a, Options{}), `\`, "")
		if strings.Count(out, a.Evidence[0].ID) < 3 || !strings.Contains(out, "/srv/left-out") {
			t.Errorf("%s: missing related evidence or exclusions", f)
		}
	}
}

func TestDefaultNamesDoNotCorruptEvidence(t *testing.T) {
	a := sample("plain")
	a.System.Hostname, a.System.User, a.System.OS = "kali", "kali", "Kali GNU/Linux Rolling"
	a.Evidence[0].Subject.Value = "/etc/kali-menu.conf"
	for _, f := range Formats {
		out := strings.ReplaceAll(render(t, f, a, Options{}), `\`, "")
		if !strings.Contains(out, "kali-menu.conf") || strings.Contains(out, "[host]") || strings.Contains(out, "[user]") {
			t.Errorf("%s: a default name was replaced", f)
		}
	}
}

func TestCoverageIsReported(t *testing.T) {
	a := sample("x")
	a.Kind = assessment.Script
	a.Script = &analyzer.Result{Syntax: analyzer.SyntaxOK, Coverage: analyzer.Coverage{Commands: 7, External: 2, Reasons: []string{"2 programs would run whose behaviour was not analysed"}}}
	for _, f := range []Format{HTML, Markdown} {
		if out := render(t, f, a, Options{}); !strings.Contains(out, "2 programs would run whose behaviour was not analysed") || !strings.Contains(out, "Behaviour understood") {
			t.Errorf("%s does not show what was not understood", f)
		}
	}
}

func TestShortNamesAreAdmitted(t *testing.T) {
	const note = "too short to be removed"
	a := sample("plain")
	a.System.User = "al"
	for _, f := range Formats {
		if !strings.Contains(render(t, f, a, Options{}), note) {
			t.Errorf("%s does not say that the user name can remain", f)
		}
		if strings.Contains(render(t, f, sample("plain"), Options{}), note) || strings.Contains(render(t, f, a, Options{IncludeHost: true}), note) {
			t.Errorf("%s: needless note", f)
		}
	}
}
