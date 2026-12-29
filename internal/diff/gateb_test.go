package diff

import (
	"strings"
	"testing"

	"github.com/n0bra1nce11/instra/internal/snapshot"
)

func TestRemovalDoesNotDescribeCurrentPermissions(t *testing.T) {
	r := compare(t, side("a", files(f("/opt/x", "mode", "0777")), nil), side("b", nil, nil))
	if v := r.Changes[0].Evidence.Attributes["special"]; v != "" {
		t.Errorf("a removed file is still called %s", v)
	}
}

func TestGapsInBothSnapshotsAreReported(t *testing.T) {
	gap := func(m *snapshot.Meta) {
		m.Coverage[0].Issues, m.Coverage[0].IssueTotal = []snapshot.Issue{{Path: "/etc/priv", Reason: "denied"}, {Path: "/etc/x", Reason: "excluded"}}, 2
		m.Coverage[2].Missing, m.Coverage[2].IssueTotal = []string{"user:"}, 1
	}
	r := compare(t, side("a", nil, gap), side("b", nil, gap))
	expect(t, r, "UNKNOWN coverage.limited filesystem", "UNKNOWN coverage.limited services")
	if r.Incomplete || r.Uneven || !strings.Contains(strings.Join(r.Limitations, " "), "Neither snapshot could read") || !strings.HasPrefix(r.Changes[0].Evidence.Explanation, "1 location ") {
		t.Errorf("%v %v %s", r.Incomplete, r.Uneven, r.Changes[0].Evidence.Explanation)
	}
	only := func(m *snapshot.Meta) {
		m.Coverage[0].Issues, m.Coverage[0].IssueTotal = []snapshot.Issue{{Path: "/etc/x", Reason: "excluded"}}, 1
	}
	if r = compare(t, side("a", nil, only), side("b", nil, only)); r.Incomplete || len(r.Changes) != 0 {
		t.Error("a chosen exclusion is not missing evidence")
	}
}

func TestConfigFilesystemReplaced(t *testing.T) {
	cfg := func(id string) func(*snapshot.Meta) {
		return func(m *snapshot.Meta) {
			m.Coverage[0].Status, m.Roots = snapshot.Skipped, nil
			m.ConfigRoots = []snapshot.RootInfo{{Path: "/etc/apt", Present: true, FSID: id}}
		}
	}
	one := func(k string) fsItems { return fsItems{snapshot.Config: {f(k)}} }
	expect(t, compare(t, side("a", one("/etc/apt/a"), cfg("1")), side("b", one("/etc/apt/b"), cfg("2"))), "UNKNOWN filesystem.replaced /etc/apt")
}

func TestConfigHashFillsAGap(t *testing.T) {
	bare := f("/etc/apt/s.list", "sha256", "", "hash", "not_requested")
	later := f("/etc/apt/s.list", "sha256", "", "hash", "not_requested", "mtime", "t2")
	r := compare(t, side("a", fsItems{snapshot.Filesystem: {bare}, snapshot.Config: {f("/etc/apt/s.list")}}, nil),
		side("b", fsItems{snapshot.Filesystem: {later}, snapshot.Config: {f("/etc/apt/s.list", "sha256", "bb")}}, nil))
	expect(t, r, "OBSERVED config.content /etc/apt/s.list")
	if r.NotComparedCount != 0 || r.NotCompared["/etc/apt/s.list"] {
		t.Error("the content was compared after all")
	}
}

func TestChangedAliasesAreUnknown(t *testing.T) {
	root := func(p string, al map[string]string) func(*snapshot.Meta) {
		return func(m *snapshot.Meta) {
			m.Roots, m.Aliases = []snapshot.RootInfo{{Path: snapshot.Path(p), Present: true}}, al
		}
	}
	r := compare(t, side("a", files(f("/bin/ls")), root("/bin", nil)), side("b", files(f("/usr/bin/ls")), root("/usr/bin", map[string]string{"/bin": "/usr/bin"})))
	if got := list(r); strings.Contains(got, "OBSERVED") || !strings.Contains(got, "UNKNOWN filesystem.replaced /bin") || !r.Incomplete {
		t.Error(got)
	}
}

func TestRedactedLinkTargetsStillCompare(t *testing.T) {
	l := func(sum string) snapshot.Item {
		return f("/opt/l", "type", "symlink", "sha256", "", "target", "/srv/token=[redacted]", "target_sha256", sum)
	}
	expect(t, compare(t, side("a", files(l("1")), nil), side("b", files(l("2")), nil)), "OBSERVED file.link /opt/l")
}
