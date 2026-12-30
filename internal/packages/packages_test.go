package packages

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/packages/debtest"
)

func open(t testing.TB, data []byte) *os.File {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.deb")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func inspect(t testing.TB, data []byte, l Limits) (Package, error) {
	t.Helper()
	return Inspect(context.Background(), open(t, data), l)
}

func file(p Package, path string) *File {
	for i := range p.Files {
		if p.Files[i].Path == path {
			return &p.Files[i]
		}
	}
	return nil
}

func ev(p Package, category, value string) *evidence.Evidence {
	for i, e := range p.Evidence {
		if e.Category == category && (value == "" || e.Subject.Value == value) {
			return &p.Evidence[i]
		}
	}
	return nil
}

func TestInspectCompressions(t *testing.T) {
	for _, c := range []string{"", "gz", "xz", "zst"} {
		s := debtest.Demo()
		s.Compression = c
		data := debtest.Build(s)
		p, err := inspect(t, data, Limits{})
		if err != nil {
			t.Fatalf("%q: %v", c, err)
		}
		sum := sha256.Sum256(data)
		if p.Name != "demo" || p.Version != "1.2-1" || p.Architecture != "amd64" || p.SHA256 != hex.EncodeToString(sum[:]) || p.Size != int64(len(data)) {
			t.Errorf("%q: %+v", c, p)
		}
		if p.Description != "harmless fixture\nA longer line.\n\nLast line." || len(p.Files) != len(s.Files)-1 {
			t.Errorf("%q: description %q, %d files", c, p.Description, len(p.Files))
		}
		if len(p.Dependencies) != 3 || p.Dependencies[0] != (Dependency{"Depends", "libc6 (>= 2.31)"}) {
			t.Errorf("dependencies: %v", p.Dependencies)
		}
	}
	for _, name := range []string{"data.tar.bz2", "data.tar.lzma"} {
		_, err := inspect(t, debtest.Ar([]debtest.Member{{Name: "debian-binary", Data: []byte("2.0\n")},
			{Name: "control.tar", Data: debtest.Tar([]debtest.Entry{{Name: "control", Body: debtest.Control}})}, {Name: name, Data: []byte("x")}}), Limits{})
		if !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestInventoryAndEvidence(t *testing.T) {
	p, err := inspect(t, debtest.Build(debtest.Demo()), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if f := file(p, "/usr/bin/demo"); f == nil || !f.Executable || f.Format != "ELF" || f.Mode != "0755" || f.Owner != "root" || len(f.SHA256) != 64 {
		t.Errorf("%+v", f)
	}
	if f := file(p, "/usr/bin/demo-helper"); f == nil || f.Mode != "4755" || f.Format != "script" {
		t.Errorf("%+v", f)
	}
	if f := file(p, "/usr/bin/demo-link"); f == nil || f.Type != "symlink" || f.LinkTarget != "/usr/bin/demo" || len(f.Issues) != 0 {
		t.Errorf("ordinary absolute symlink: %+v", f)
	}
	if f := file(p, "/etc/demo.conf"); f == nil || !f.Conffile {
		t.Errorf("%+v", f)
	}
	for _, w := range [][2]string{{"package.metadata", "demo"}, {"package.dependency", "adduser"}, {"service.register", "demo.service"}, {"schedule.register", "/etc/cron.d/demo"},
		{"perm.change", "/usr/bin/demo-helper"}, {"package.script", "postinst"}} {
		if e := ev(p, w[0], w[1]); e == nil || e.Class != evidence.Declared {
			t.Errorf("missing DECLARED %v", w)
		}
	}
	var fromScript bool
	for _, e := range p.Evidence {
		if err := e.Validate(); err != nil || e.ID == "" {
			t.Errorf("%v: %+v", err, e)
		}
		if e.Class == evidence.Observed || e.Class == evidence.Correlated {
			t.Errorf("package inspection claimed %s", e.Class)
		}
		fromScript = fromScript || e.Source.File == "postinst" && e.Class == evidence.Predicted && e.Category == "account.change" && e.Source.Line == 3
	}
	if !fromScript || len(p.Scripts) != 2 {
		t.Errorf("maintainer scripts not analysed: %+v", p.Scripts)
	}
	joined := strings.Join(p.Limitations, " ")
	if !strings.Contains(joined, "signature") {
		t.Error("must state that signatures are not verified")
	}
}

func TestAgainstDpkgDeb(t *testing.T) {
	bin, err := exec.LookPath("dpkg-deb")
	if err != nil {
		t.Skip("dpkg-deb not available")
	}
	root := t.TempDir()
	for name, body := range map[string]string{"DEBIAN/control": debtest.Control, "usr/bin/demo": "#!/bin/sh\n", "etc/demo.conf": "x\n"} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"", "DEBIAN", "usr", "usr/bin", "etc"} {
		if err := os.Chmod(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []string{"xz", "zstd", "gzip", "none"} {
		out := filepath.Join(t.TempDir(), "demo.deb")
		if msg, err := exec.Command(bin, "--root-owner-group", "-Z"+c, "--build", root, out).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, msg)
		}
		listing, err := exec.Command(bin, "--contents", out).Output()
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(out)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Inspect(context.Background(), f, Limits{})
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		if n := strings.Count(string(listing), "\n") - 1; n != len(p.Files) { // the root entry is not listed
			t.Errorf("%s: dpkg-deb lists %d entries, Instra %d", c, n, len(p.Files))
		}
		if p.Name != "demo" || file(p, "/usr/bin/demo") == nil {
			t.Errorf("%s: %+v", c, p)
		}
	}
}

func TestMalformed(t *testing.T) {
	good := debtest.Build(debtest.Spec{Files: []debtest.Entry{{Name: "./a", Body: strings.Repeat("x", 4000)}}})
	bin := debtest.Member{Name: "debian-binary", Data: []byte("2.0\n")}
	ctl := debtest.Member{Name: "control.tar", Data: debtest.Tar([]debtest.Entry{{Name: "control", Body: debtest.Control}})}
	dat := debtest.Member{Name: "data.tar", Data: debtest.Tar(nil)}
	control := func(s string) []byte {
		return debtest.Ar([]debtest.Member{bin, {Name: "control.tar", Data: debtest.Tar([]debtest.Entry{{Name: "control", Body: s}})}, dat})
	}
	badSize := bytes.Clone(good)
	copy(badSize[8+48:], "99999999  ")
	negSize := bytes.Clone(good)
	copy(negSize[8+48:], "-4        ")
	for name, data := range map[string][]byte{
		"empty": {}, "not ar": []byte("hello world, this is not a package"), "magic only": []byte("!<arch>\n"),
		"truncated": good[:len(good)-2000], "header cut": good[:40], "bad size": badSize, "negative size": negSize,
		"wrong order": debtest.Ar([]debtest.Member{bin, dat, ctl}), "no data": debtest.Ar([]debtest.Member{bin, ctl}),
		"second control": debtest.Ar([]debtest.Member{bin, ctl, ctl, dat}), "version": debtest.Ar([]debtest.Member{{Name: "debian-binary", Data: []byte("3.0\n")}, ctl, dat}),
		"unknown member":  debtest.Ar([]debtest.Member{bin, ctl, {Name: "extra", Data: []byte("x")}, dat}),
		"no control file": debtest.Ar([]debtest.Member{bin, {Name: "control.tar", Data: debtest.Tar(nil)}, dat}),
		"duplicate field": control("Package: a\nPackage: b\nVersion: 1\nArchitecture: all\n"), "missing version": control("Package: a\nArchitecture: all\n"),
		"bad name": control("Package: ../../a b\nVersion: 1\nArchitecture: all\n"), "garbage control": control("\x00\x01\x02"),
		"orphan continuation": control(" x\nPackage: a\nVersion: 1\nArchitecture: all\n"),
		"corrupt gzip":        debtest.Ar([]debtest.Member{bin, ctl, {Name: "data.tar.gz", Data: []byte("\x1f\x8b\x08nonsense")}}),
	} {
		if _, err := inspect(t, data, Limits{}); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: want ErrMalformed, got %v", name, err)
		}
	}
}

func TestExtraMembers(t *testing.T) {
	p, err := inspect(t, debtest.Build(debtest.Spec{
		Before: []debtest.Member{{Name: "_gpgbuilder", Data: []byte("sig")}}, After: []debtest.Member{{Name: "anything", Data: []byte("z")}}}), Limits{})
	if err != nil || len(p.Members) != 5 || ev(p, "package.member", "_gpgbuilder") == nil || ev(p, "package.member", "anything") == nil {
		t.Fatalf("%v %+v", err, p.Members)
	}
}

func TestUnsafeEntriesReported(t *testing.T) {
	entries := []debtest.Entry{
		{Name: "../climb", Body: "x"}, {Name: "/abs", Body: "x"}, {Name: "./a/../../b", Body: "x"},
		{Name: "./up", Type: tar.TypeSymlink, Link: "../../etc/shadow"}, {Name: "./hard", Type: tar.TypeLink, Link: "../x"},
		{Name: "./hard2", Type: tar.TypeLink, Link: "./never"},
		{Name: "./dev", Type: tar.TypeChar}, {Name: "./blk", Type: tar.TypeBlock}, {Name: "./pipe", Type: tar.TypeFifo},
		{Name: "./dup", Body: "1"}, {Name: "./dup", Body: "2"}, {Name: "./w", Body: "x", Mode: 0o666}, {Name: "./g", Body: "x", Mode: 0o2755},
		{Name: "./cap", Body: "x", Mode: 0o755, PAX: map[string]string{"SCHILY.xattr.security.capability": "\x01\x00"}},
		{Name: "./evil\x1b[2J\n", Body: "x"},
		{Name: "./usr/ok", Body: "fine"}, {Name: "./usr/lib/rel", Type: tar.TypeSymlink, Link: "../ok"},
	}
	p, err := inspect(t, debtest.Build(debtest.Spec{Files: entries}), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Files) != len(entries) {
		t.Fatalf("listed %d of %d", len(p.Files), len(entries))
	}
	flagged := map[string]bool{}
	for _, f := range p.Files {
		if strings.ContainsAny(f.Path, "\x1b\n") {
			t.Errorf("unescaped name %q", f.Path)
		}
		if len(f.Issues) > 0 {
			flagged[f.Path] = true
		}
	}
	for _, n := range []string{"../climb", "/abs", "a/../../b", "/up", "/hard", "/hard2", "/dev", "/blk", "/pipe", "/dup"} {
		if !flagged[n] {
			t.Errorf("%s not flagged; flagged: %v", n, flagged)
		}
	}
	for _, n := range []string{"/usr/ok", "/usr/lib/rel", "/w"} {
		if flagged[n] {
			t.Errorf("%s wrongly flagged as unsafe", n)
		}
	}
	for _, n := range []string{"/w", "/g", "/cap"} {
		if ev(p, "perm.change", n) == nil {
			t.Errorf("no permission evidence for %s", n)
		}
	}
	if ev(p, "package.unsafe_entry", "../climb") == nil {
		t.Error("no evidence for a climbing path")
	}
}

func TestLimits(t *testing.T) {
	big := debtest.Build(debtest.Spec{Compression: "gz", Files: []debtest.Entry{{Name: "./big", Size: 8 << 20}}})
	var many []debtest.Entry
	for i := range 50 {
		many = append(many, debtest.Entry{Name: "./f" + strings.Repeat("x", i)})
	}
	long := debtest.Build(debtest.Spec{Files: []debtest.Entry{{Name: "./" + strings.Repeat("d/", 3000) + "x"}}})
	bigControl := debtest.Build(debtest.Spec{Compression: "gz", Scripts: map[string]string{"templates": strings.Repeat("x", 1<<20)}})
	for name, tc := range map[string]struct {
		data []byte
		l    Limits
	}{
		"package size": {big, Limits{PackageBytes: 100}}, "decompressed": {big, Limits{DecompressedBytes: 1 << 20}},
		"entries": {debtest.Build(debtest.Spec{Files: many}), Limits{Entries: 20}}, "path": {long, Limits{}}, "control": {bigControl, Limits{ControlBytes: 1 << 16}},
	} {
		if _, err := inspect(t, tc.data, tc.l); !errors.Is(err, ErrLimit) {
			t.Errorf("%s: want ErrLimit, got %v", name, err)
		}
	}
}

// TestDecompressionBomb covers threat T6 for every decoder.
func TestDecompressionBomb(t *testing.T) {
	for _, c := range []string{"gz", "zst"} {
		t.Run(c, func(t *testing.T) {
			body := debtest.Tar([]debtest.Entry{{Name: "./a", Size: 32 << 20}})
			data := debtest.Ar([]debtest.Member{{Name: "debian-binary", Data: []byte("2.0\n")},
				{Name: "control.tar", Data: debtest.Tar([]debtest.Entry{{Name: "control", Body: debtest.Control}})}, {Name: "data.tar." + c, Data: debtest.Compress(c, body)}})
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			_, err := inspect(t, data, Limits{DecompressedBytes: 16 << 20})
			runtime.ReadMemStats(&after)
			if !errors.Is(err, ErrLimit) {
				t.Fatalf("got %v", err)
			}
			if d := after.TotalAlloc - before.TotalAlloc; d > 256<<20 {
				t.Fatalf("allocated %d MiB", d>>20)
			}
		})
	}
	// A sparse entry can claim a huge logical size with almost no data.
	// The fixture was made with: truncate -s 1T s; tar --sparse --format=gnu -cf - ./s
	sparse, err := os.ReadFile("testdata/sparse-1TiB.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	data := debtest.Ar([]debtest.Member{{Name: "debian-binary", Data: []byte("2.0\n")},
		{Name: "control.tar", Data: debtest.Tar([]debtest.Entry{{Name: "control", Body: debtest.Control}})}, {Name: "data.tar.gz", Data: sparse}})
	start := time.Now()
	if _, err := inspect(t, data, Limits{DecompressedBytes: 64 << 20}); !errors.Is(err, ErrLimit) {
		t.Errorf("sparse bomb: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("sparse entry took %v", d)
	}
}

func TestDictionaryLimit(t *testing.T) {
	// An xz stream whose block header declares a 1.5 GiB dictionary.
	raw := debtest.Compress("xz", debtest.Tar(nil))
	i := bytes.Index(raw, []byte{0x21, 0x01})
	if i < 0 {
		t.Fatal("no LZMA2 filter found in fixture")
	}
	raw[i+2] = 37
	data := debtest.Ar([]debtest.Member{{Name: "debian-binary", Data: []byte("2.0\n")},
		{Name: "control.tar", Data: debtest.Tar([]debtest.Entry{{Name: "control", Body: debtest.Control}})}, {Name: "data.tar.xz", Data: raw}})
	if _, err := inspect(t, data, Limits{}); err == nil {
		t.Fatal("oversized dictionary accepted")
	}
}

func TestCancellation(t *testing.T) {
	data := debtest.Build(debtest.Spec{Compression: "gz", Files: []debtest.Entry{{Name: "./a", Size: 64 << 20}}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Inspect(ctx, open(t, data), Limits{})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestChangedDuringRead(t *testing.T) {
	f := open(t, debtest.Build(debtest.Demo()))
	betweenPasses = func() {
		if err := os.Chtimes(f.Name(), time.Unix(1, 0), time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { betweenPasses = func() {} }()
	if _, err := Inspect(context.Background(), f, Limits{}); !errors.Is(err, ErrChanged) {
		t.Fatalf("got %v", err)
	}
}

func TestNothingWrittenOrExecuted(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	canary := filepath.Join(dir, "canary")
	if _, err := inspect(t, debtest.Build(debtest.Spec{Scripts: map[string]string{"postinst": "#!/bin/sh\ntouch " + canary + "\n", "preinst": "#!/usr/bin/python3\nopen('" + canary + "','w')\n"},
		Files: []debtest.Entry{{Name: "./x", Body: "y"}}}), Limits{}); err != nil {
		t.Fatal(err)
	}
	entries, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, e := range entries {
		if e == canary {
			t.Fatal("package content was executed")
		}
	}
}

func FuzzInspect(f *testing.F) {
	f.Add(debtest.Build(debtest.Spec{Files: []debtest.Entry{{Name: "./a", Body: "b"}}}))
	f.Add(debtest.Build(debtest.Spec{Compression: "gz"}))
	f.Fuzz(func(t *testing.T, data []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = InspectReader(ctx, bytes.NewReader(data), int64(len(data)), Limits{DecompressedBytes: 4 << 20})
	})
}

func FuzzControl(f *testing.F) {
	f.Add([]byte(debtest.Control))
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = parseControl(context.Background(), data) })
}

// TestScriptBudgetsAreSeparate covers audit finding A-10: one expensive
// maintainer script must not cost the rest of the package.
func TestScriptBudgetsAreSeparate(t *testing.T) {
	slow := "#!/bin/sh\nmkdir /opt/before\n" + strings.Repeat("find a b c d e f g h i j k l m n o p -exec ", 8) + "echo {} +\n"
	p, err := inspect(t, debtest.Build(debtest.Spec{Scripts: map[string]string{"preinst": slow, "postinst": "#!/bin/sh\nmkdir /opt/after\n"}}), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Scripts {
		if s.Truncated != (s.Name == "preinst") || s.Coverage.Complete != (s.Name == "postinst") {
			t.Errorf("%s: truncated %t, coverage %+v", s.Name, s.Truncated, s.Coverage)
		}
	}
	for _, d := range []string{"/opt/before", "/opt/after"} {
		if ev(p, "dir.create", d) == nil {
			t.Errorf("%s is missing", d)
		}
	}
}
