// Package debtest builds harmless Debian package fixtures in memory.
package debtest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

// Entry is one tar entry. A zero Type means a regular file.
type Entry struct {
	Name, Body, Link string
	Mode             int64
	Type             byte
	Size             int64 // for repeated zero content without a body
	PAX              map[string]string
	Owner            string
}

// Member is one raw ar member.
type Member struct {
	Name string
	Data []byte
}

// Spec describes a package.
type Spec struct {
	Compression string // "", "gz", "xz" or "zst"
	Control     string
	Scripts     map[string]string // control.tar files besides control
	ControlTar  []Entry           // further control.tar entries
	Files       []Entry
	Before      []Member // inserted before data.tar
	After       []Member
}

// Control is a minimal valid control file.
const Control = "Package: demo\nVersion: 1.2-1\nArchitecture: amd64\nMaintainer: Example <demo@example.test>\nDepends: libc6 (>= 2.31), adduser\nRecommends: curl\nDescription: harmless fixture\n A longer line.\n .\n Last line.\n"

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// Tar builds a tar archive.
func Tar(entries []Entry) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		h := &tar.Header{Name: e.Name, Mode: e.Mode, Typeflag: e.Type, Linkname: e.Link, ModTime: time.Unix(1700000000, 0), Uname: "root", Gname: "root", PAXRecords: e.PAX}
		if e.Owner != "" {
			h.Uname = e.Owner
		}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.Body)) + e.Size
		}
		must(w.WriteHeader(h))
		if h.Typeflag == tar.TypeReg {
			_, err := io.WriteString(w, e.Body)
			must(err)
			_, err = io.CopyN(w, zeros{}, e.Size)
			must(err)
		}
	}
	must(w.Close())
	return b.Bytes()
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// Compress applies the named compression.
func Compress(kind string, data []byte) []byte {
	var b bytes.Buffer
	var w io.WriteCloser
	var err error
	switch kind {
	case "":
		return data
	case "gz":
		w = gzip.NewWriter(&b)
	case "xz":
		w, err = xz.NewWriter(&b)
	case "zst":
		w, err = zstd.NewWriter(&b)
	default:
		panic("unknown compression " + kind)
	}
	must(err)
	_, err = w.Write(data)
	must(err)
	must(w.Close())
	return b.Bytes()
}

// Ar builds an ar archive.
func Ar(members []Member) []byte {
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, m := range members {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.Name, 1700000000, 0, 0, "100644", len(m.Data))
		b.Write(m.Data)
		if len(m.Data)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// Build creates a complete package.
func Build(s Spec) []byte {
	suffix := ""
	if s.Compression != "" {
		suffix = "." + s.Compression
	}
	if s.Control == "" {
		s.Control = Control
	}
	control := []Entry{{Name: "./", Type: tar.TypeDir, Mode: 0o755}, {Name: "./control", Body: s.Control}}
	for _, n := range []string{"conffiles", "md5sums", "preinst", "postinst", "prerm", "postrm", "config", "triggers", "templates"} {
		if body, ok := s.Scripts[n]; ok {
			control = append(control, Entry{Name: "./" + n, Body: body, Mode: 0o755})
		}
	}
	control = append(control, s.ControlTar...)
	m := []Member{{"debian-binary", []byte("2.0\n")}, {"control.tar" + suffix, Compress(s.Compression, Tar(control))}}
	m = append(m, s.Before...)
	m = append(m, Member{"data.tar" + suffix, Compress(s.Compression, Tar(s.Files))})
	return Ar(append(m, s.After...))
}

// Demo is a package that exercises most features.
func Demo() Spec {
	return Spec{Compression: "xz",
		Scripts: map[string]string{
			"conffiles": "/etc/demo.conf\n", "md5sums": "0123456789abcdef0123456789abcdef  usr/bin/demo\n",
			"postinst": "#!/bin/sh\nset -e\nadduser --system demo\nsystemctl enable demo.service\nchmod 0750 /var/lib/demo\n",
			"prerm":    "#!/bin/sh\nset -e\nsystemctl stop demo.service\n",
		},
		Files: []Entry{
			{Name: "./", Type: tar.TypeDir, Mode: 0o755}, {Name: "./usr/", Type: tar.TypeDir, Mode: 0o755}, {Name: "./usr/bin/", Type: tar.TypeDir, Mode: 0o755},
			{Name: "./usr/bin/demo", Body: "\x7fELF fixture, not a program", Mode: 0o755},
			{Name: "./usr/bin/demo-helper", Body: "#!/bin/sh\necho hi\n", Mode: 0o4755},
			{Name: "./usr/bin/demo-link", Type: tar.TypeSymlink, Link: "/usr/bin/demo", Mode: 0o777},
			{Name: "./etc/", Type: tar.TypeDir, Mode: 0o755}, {Name: "./etc/demo.conf", Body: "a=1\n"},
			{Name: "./usr/lib/systemd/system/demo.service", Body: "[Service]\nExecStart=/usr/bin/demo\n"},
			{Name: "./etc/cron.d/demo", Body: "0 3 * * * demo true\n"},
			{Name: "./var/lib/demo/", Type: tar.TypeDir, Mode: 0o755},
		}}
}
