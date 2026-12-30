package packages

import (
	"archive/tar"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/packages/debtest"
)

// A maintainer script must never disappear because of how it is stored.
func TestOddlyStoredMaintainerScripts(t *testing.T) {
	const body = "#!/bin/sh\nadduser --system demo\n"
	for name, e := range map[string]debtest.Entry{
		"double slash": {Name: ".//postinst", Body: body}, "two dots": {Name: "././postinst", Body: body}, "absolute": {Name: "/postinst", Body: body},
	} {
		p, err := inspect(t, debtest.Build(debtest.Spec{ControlTar: []debtest.Entry{e}}), Limits{})
		if err != nil || len(p.Scripts) != 1 || p.Scripts[0].Syntax != "ok" {
			t.Errorf("%s: %v %+v", name, err, p.Scripts)
		}
	}
	for name, e := range map[string]debtest.Entry{
		"symlink": {Name: "./postinst", Type: tar.TypeSymlink, Link: "helper"}, "hard link": {Name: "./postinst", Type: tar.TypeLink, Link: "./helper"}, "fifo": {Name: "./postinst", Type: tar.TypeFifo},
	} {
		p, err := inspect(t, debtest.Build(debtest.Spec{ControlTar: []debtest.Entry{{Name: "./helper", Body: body}, e}}), Limits{})
		if err != nil || len(p.Scripts) != 1 || p.Scripts[0].Syntax == "ok" {
			t.Errorf("%s: %v %+v", name, err, p.Scripts)
			continue
		}
		if u := ev(p, "analysis.unsupported", "postinst"); u == nil || u.Class != evidence.Unknown {
			t.Errorf("%s: the script is not reported as unknown", name)
		}
	}
	p, err := inspect(t, debtest.Build(debtest.Spec{ControlTar: []debtest.Entry{{Name: "./conffiles", Type: tar.TypeSymlink, Link: "x"}}}), Limits{})
	if err != nil || ev(p, "analysis.unsupported", "conffiles") == nil {
		t.Errorf("linked conffiles: %v", err)
	}
}

func TestSensitiveLocationsAreDeclared(t *testing.T) {
	p, err := inspect(t, debtest.Build(debtest.Spec{Files: []debtest.Entry{
		{Name: "./etc/sudoers.d/demo", Body: "x"}, {Name: "./etc/pam.d/demo", Body: "x"}, {Name: "./usr/share/polkit-1/rules.d/d.rules", Body: "x"}, {Name: "./etc/ld.so.preload", Body: "x"},
		{Name: "./usr/lib/systemd/system-generators/gen", Body: "x", Mode: 0o755},
		{Name: "./etc/systemd/system/multi-user.target.wants/demo.service", Type: tar.TypeSymlink, Link: "/usr/lib/systemd/system/demo.service"},
		{Name: "./etc/systemd/system/ssh.service.d/demo.conf", Body: "x"}, {Name: "/etc/cron.d/abs", Body: "x"}}}), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range [][3]string{{"access.rules", "/etc/sudoers.d/demo", "create"}, {"access.rules", "/etc/pam.d/demo", "create"}, {"access.rules", "/usr/share/polkit-1/rules.d/d.rules", "create"},
		{"system.hook", "/etc/ld.so.preload", "create"}, {"system.hook", "/usr/lib/systemd/system-generators/gen", "create"},
		{"service.register", "demo.service", "enable"}, {"service.register", "ssh.service", "modify"}, {"schedule.register", "/etc/cron.d/abs", "create"}} {
		if e := ev(p, w[0], w[1]); e == nil || e.Attributes["effect"] != w[2] || e.Class != evidence.Declared {
			t.Errorf("%v: %+v", w, e)
		}
	}
}

// Four times the lines may take about four times as long; quadratic work takes
// sixteen times. A fixed limit would depend on the machine and its load.
func TestControlFieldIsLinear(t *testing.T) {
	c := debtest.Control + strings.Repeat(" a\n", 340_000)
	best := func(control string) time.Duration {
		b, deb := time.Hour, debtest.Build(debtest.Spec{Compression: "gz", Control: control})
		for range 2 {
			start := time.Now()
			if _, err := inspect(t, deb, Limits{}); err != nil {
				t.Fatal(err)
			}
			b = min(b, time.Since(start))
		}
		return b
	}
	small, large := best(c[:len(c)/4/3*3]), best(c)
	if large > 9*small+20*time.Millisecond {
		t.Errorf("a quarter took %s, all of it %s", small, large)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := parseControl(ctx, []byte(c)); !errors.Is(err, context.Canceled) {
		t.Errorf("not interruptible: %v", err)
	}
}

func TestUnpackedSizeCountedOnce(t *testing.T) {
	data := debtest.Build(debtest.Spec{Compression: "gz", Files: []debtest.Entry{{Name: "./opt/big", Size: 10 << 20}}})
	p, err := inspect(t, data, Limits{DecompressedBytes: 15 << 20})
	if err != nil || p.Unpacked > 11<<20 || p.Unpacked < 10<<20 {
		t.Errorf("%v, %d bytes", err, p.Unpacked)
	}
}
