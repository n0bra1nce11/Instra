package snapshot

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGrowingFileStaysWithinLimits(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "log")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	grown := false
	defer setHook(&hookDuringHash, func(string) {
		if !grown {
			grown = true
			if err := os.WriteFile(p, []byte(strings.Repeat("x", 1000)), 0o600); err != nil {
				t.Error(err)
			}
		}
	})()
	s := files(t, Scope{Roots: []Path{Path(root)}, Limits: Limits{FileHashBytes: 10, TotalHashBytes: 10}})
	for _, i := range s.Items[Filesystem] {
		if i.Key == p && (i.Attrs["sha256"] != "" || i.Attrs["hash"] != "unstable") {
			t.Errorf("a file that outgrew its limit was hashed: %v", i.Attrs)
		}
	}
}

func TestHashAndMetadataBelongTogether(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "log")
	if err := os.WriteFile(p, []byte("abcd"), 0o600); err != nil {
		t.Fatal(err)
	}
	cut := false
	defer setHook(&hookDuringHash, func(string) {
		if !cut {
			cut = true
			if err := os.Truncate(p, 2); err != nil {
				t.Error(err)
			}
		}
	})()
	for _, i := range files(t, Scope{Roots: []Path{Path(root)}}).Items[Filesystem] {
		if i.Key == p && (i.Attrs["size"] != "2" || i.Attrs["sha256"] == "") {
			t.Errorf("hash and size describe different moments: %v", i.Attrs)
		}
	}
}

func TestRedactedLinkTargetKeepsADigest(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("/srv/token=aaaabbbbcccc", filepath.Join(root, "l")); err != nil {
		t.Fatal(err)
	}
	for _, i := range files(t, Scope{Roots: []Path{Path(root)}}).Items[Filesystem] {
		if i.Attrs["type"] == "symlink" && (strings.Contains(i.Attrs["target"], "aaaa") || len(i.Attrs["target_sha256"]) != 64) {
			t.Errorf("%v", i.Attrs)
		}
	}
}
