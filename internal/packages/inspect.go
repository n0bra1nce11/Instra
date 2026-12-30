// Package packages inspects Debian packages as untrusted streams. Nothing is
// extracted to disk and no package content is executed.
package packages

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/n0bra1nce11/instra/internal/analyzer"
	"github.com/n0bra1nce11/instra/internal/evidence"
	"github.com/n0bra1nce11/instra/internal/pathinfo"
	"github.com/n0bra1nce11/instra/internal/sanitize"
)

// Reasons an inspection can fail.
var (
	ErrMalformed   = errors.New("malformed package")
	ErrUnsupported = errors.New("unsupported package feature")
	ErrLimit       = errors.New("package exceeds a processing limit")
	ErrChanged     = errors.New("the file changed while it was being inspected")
)

// Limits bounds one inspection. Zero values mean defaults.
type Limits struct {
	PackageBytes      int64
	DecompressedBytes int64
	ControlBytes      int64
	Entries           int
	Script            analyzer.Options
}

// DefaultLimits are documented in docs/ARCHITECTURE.md §6.
var DefaultLimits = Limits{PackageBytes: 512 << 20, DecompressedBytes: 4 << 30, ControlBytes: 16 << 20, Entries: 200_000}

const (
	maxPath         = 4096
	maxNamesBytes   = 64 << 20
	maxFileEvidence = 2000
)

func (l Limits) withDefaults() Limits {
	d := DefaultLimits
	if l.PackageBytes > 0 {
		d.PackageBytes = l.PackageBytes
	}
	if l.DecompressedBytes > 0 {
		d.DecompressedBytes = l.DecompressedBytes
	}
	if l.ControlBytes > 0 {
		d.ControlBytes = l.ControlBytes
	}
	if l.Entries > 0 {
		d.Entries = l.Entries
	}
	d.Script = l.Script
	return d
}

// File is one entry the package would install.
type File struct {
	Path       string   `json:"path"` // escaped; see sanitize.EncodePath
	Type       string   `json:"type"`
	Mode       string   `json:"mode"`
	Size       int64    `json:"size"`
	Owner      string   `json:"owner"`
	Group      string   `json:"group"`
	LinkTarget string   `json:"link_target,omitempty"`
	SHA256     string   `json:"sha256,omitempty"`
	Format     string   `json:"format,omitempty"` // ELF or script
	Executable bool     `json:"executable,omitempty"`
	Conffile   bool     `json:"conffile,omitempty"`
	Redacted   bool     `json:"redacted,omitempty"`
	Issues     []string `json:"issues,omitempty"`
}

// Script summarises one maintainer script. Its evidence is in Package.Evidence.
type Script struct {
	Name        string                `json:"name"`
	Size        int                   `json:"size"`
	Dialect     string                `json:"dialect"`
	Interpreter string                `json:"interpreter,omitempty"`
	Syntax      analyzer.SyntaxStatus `json:"syntax"`
	SyntaxError string                `json:"syntax_error,omitempty"`
	Truncated   bool                  `json:"truncated,omitempty"`
	Coverage    analyzer.Coverage     `json:"coverage"`
}

// Package is what a .deb declares about itself.
type Package struct {
	Name          string              `json:"name"`
	Version       string              `json:"version"`
	Architecture  string              `json:"architecture"`
	Maintainer    string              `json:"maintainer"`
	Description   string              `json:"description"`
	Section       string              `json:"section,omitempty"`
	Homepage      string              `json:"homepage,omitempty"`
	Source        string              `json:"source,omitempty"`
	InstalledSize string              `json:"installed_size_kib,omitempty"`
	Dependencies  []Dependency        `json:"dependencies"`
	Files         []File              `json:"files"`
	Conffiles     []string            `json:"conffiles"`
	ControlFiles  []string            `json:"control_files"`
	Scripts       []Script            `json:"scripts"`
	Members       []Member            `json:"members"`
	SHA256        string              `json:"sha256"`
	Size          int64               `json:"size"`
	Unpacked      int64               `json:"unpacked_bytes"`
	Limitations   []string            `json:"limitations"`
	Evidence      []evidence.Evidence `json:"-"`
}

// betweenPasses is a test hook that runs between hashing and parsing.
var betweenPasses = func() {}

// Inspect reads a package from an open regular file. The checksum and the
// content come from the same descriptor, and a change in between is an error.
func Inspect(ctx context.Context, f *os.File, l Limits) (Package, error) {
	before, err := f.Stat()
	if err != nil {
		return Package{}, err
	}
	if !before.Mode().IsRegular() {
		return Package{}, fmt.Errorf("%w: not a regular file", ErrMalformed)
	}
	p, err := InspectReader(ctx, f, before.Size(), l)
	if err != nil {
		return Package{}, err
	}
	after, err := f.Stat()
	if err != nil {
		return Package{}, err
	}
	if after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return Package{}, ErrChanged
	}
	return p, nil
}

// InspectReader is Inspect for in-memory data.
func InspectReader(ctx context.Context, r io.ReaderAt, size int64, l Limits) (Package, error) {
	l = l.withDefaults()
	if size > l.PackageBytes {
		return Package{}, fmt.Errorf("%w: %d bytes, limit %d", ErrLimit, size, l.PackageBytes)
	}
	h := sha256.New()
	if _, err := io.CopyBuffer(h, source{ctx, io.NewSectionReader(r, 0, size)}, make([]byte, 64<<10)); err != nil {
		return Package{}, err
	}
	betweenPasses()
	i := &inspection{ctx: ctx, limits: l, budget: &budget{ctx, l.DecompressedBytes}, seen: map[string]bool{}, scripts: map[string][]byte{}, unread: map[string]string{}, logical: budget{ctx, l.DecompressedBytes}}
	i.p.SHA256, i.p.Size = hex.EncodeToString(h.Sum(nil)), size
	if err := i.run(r, size); err != nil {
		return Package{}, err
	}
	return i.p, nil
}

type inspection struct {
	ctx       context.Context
	limits    Limits
	budget    *budget
	logical   budget            // sizes of unpacked entries, which can exceed the archive for sparse files
	unread    map[string]string // control files that could not be read, and why
	p         Package
	control   []byte
	scripts   map[string][]byte
	seen      map[string]bool
	names     int
	conffiles map[string]bool
	ev        []evidence.Evidence
	fileEv    int
	fileEvCut bool
	buf       []byte
}

func (i *inspection) run(r io.ReaderAt, size int64) error {
	members, err := readMembers(r, size)
	if err != nil {
		return err
	}
	section := func(m Member) io.Reader { return io.NewSectionReader(r, m.offset, m.Size) }
	if len(members) == 0 || members[0].Name != "debian-binary" {
		return malformed("the first member must be debian-binary")
	}
	version := make([]byte, min(members[0].Size, 16))
	if _, err := io.ReadFull(section(members[0]), version); err != nil || !bytes.HasPrefix(version, []byte("2.")) {
		return malformed("unsupported package format version")
	}
	control, data := -1, -1
	for n := 1; n < len(members); n++ {
		m := &members[n]
		switch {
		case data >= 0:
			m.Note = "not interpreted"
		case strings.HasPrefix(m.Name, "_"):
			m.Note = "not interpreted"
		case control < 0 && strings.HasPrefix(m.Name, "control.tar"):
			control = n
		case control >= 0 && strings.HasPrefix(m.Name, "data.tar"):
			data = n
		default:
			return malformed("unexpected archive member %q", m.Name)
		}
	}
	if control < 0 || data < 0 {
		return malformed("the control or data archive is missing")
	}
	i.p.Members = members

	cb := &budget{i.ctx, i.limits.ControlBytes}
	if err := i.tar(section(members[control]), strings.TrimPrefix(members[control].Name, "control.tar"), cb, i.controlEntry); err != nil {
		return fmt.Errorf("control archive: %w", err)
	}
	if i.control == nil {
		return malformed("the control file is missing")
	}
	fields, err := parseControl(i.ctx, i.control)
	if err != nil {
		return err
	}
	i.metadata(fields)
	if err := i.tar(section(members[data]), strings.TrimPrefix(members[data].Name, "data.tar"), i.budget, i.dataEntry); err != nil {
		return fmt.Errorf("data archive: %w", err)
	}
	i.p.Unpacked = i.limits.DecompressedBytes - i.budget.left
	return i.finish()
}

// decodeError labels decoder failures without hiding limits or cancellation.
func decodeError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, ErrLimit) || errors.Is(err, ErrMalformed) || errors.Is(err, ErrUnsupported) {
		return err
	}
	return fmt.Errorf("%w: %s", ErrMalformed, sanitize.Terminal(sanitize.Clip(err.Error(), 200)))
}

func (i *inspection) tar(r io.Reader, suffix string, b *budget, entry func(*tar.Header, io.Reader) error) error {
	z, done, err := decompress(suffix, r, b)
	if err != nil {
		return err
	}
	defer done()
	t := tar.NewReader(z)
	for n := 0; ; n++ {
		if err := i.ctx.Err(); err != nil {
			return err
		}
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return decodeError(i.ctx, err)
		}
		if n >= i.limits.Entries {
			return fmt.Errorf("%w: more than %d entries", ErrLimit, i.limits.Entries)
		}
		if len(h.Name) > maxPath || len(h.Linkname) > maxPath {
			return fmt.Errorf("%w: a path is longer than %d bytes", ErrLimit, maxPath)
		}
		if i.names += len(h.Name) + len(h.Linkname); i.names > maxNamesBytes {
			return fmt.Errorf("%w: file names use too much memory", ErrLimit)
		}
		// Sparse entries expand while being read, so logical bytes count too.
		if err := entry(h, bounded{t, &i.logical}); err != nil {
			return decodeError(i.ctx, err)
		}
	}
	// Read to the end so that checksums inside the compressed stream are verified.
	if _, err := io.Copy(io.Discard, z); err != nil {
		return decodeError(i.ctx, err)
	}
	return nil
}

var scriptNames = []string{"preinst", "postinst", "prerm", "postrm", "config"}

func (i *inspection) controlEntry(h *tar.Header, r io.Reader) error {
	name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
	if name == "" || h.Typeflag == tar.TypeDir {
		return nil
	}
	shown, _ := sanitize.Path(name)
	i.p.ControlFiles = append(i.p.ControlFiles, shown)
	script := slices.Contains(scriptNames, name)
	if !script && name != "control" && name != "conffiles" {
		return nil
	}
	delete(i.unread, name) // as when unpacking, the last entry wins
	if t := h.Typeflag; t != tar.TypeReg && t != tar.TypeCont && t != tar.TypeGNUSparse {
		// The package manager may still use it, so it must not go unnoticed.
		i.unread[name] = "it is stored as a link or special file"
		if script {
			i.scripts[name] = nil
		}
		return nil
	}
	limit := int64(maxControl)
	if h.Size > limit {
		if script {
			i.scripts[name], i.unread[name] = nil, "it is too large"
			return nil
		}
		return fmt.Errorf("%w: control file %s is too large", ErrLimit, shown)
	}
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	switch name {
	case "control":
		if i.control != nil {
			return malformed("two control files")
		}
		i.control = body
	case "conffiles":
		i.conffiles = map[string]bool{}
		for line := range strings.Lines(string(body)) {
			line = strings.TrimSpace(line)
			line = strings.TrimPrefix(line, "remove-on-upgrade ")
			if line != "" && !i.conffiles[line] {
				i.conffiles[line] = true
				shown, _ := sanitize.Path(line)
				i.p.Conffiles = append(i.p.Conffiles, sanitize.Clip(shown, maxPath))
			}
		}
	default:
		if body == nil {
			body = []byte{}
		}
		i.scripts[name] = body
	}
	return nil
}

func text(s string, limit int) string {
	s = sanitize.Clip(s, 4*limit) // bounds the work; the rest would be cut below anyway
	lines := strings.Split(sanitize.Redact(s), "\n")
	for n := range lines {
		lines[n] = sanitize.Terminal(lines[n])
	}
	return sanitize.Clip(strings.Join(lines, "\n"), limit)
}

func (i *inspection) metadata(f map[string]string) {
	p := &i.p
	p.Name, p.Version, p.Architecture = f["package"], f["version"], text(f["architecture"], 64)
	p.Maintainer, p.Description = text(f["maintainer"], 512), text(f["description"], 8192)
	p.Section, p.Homepage, p.Source = text(f["section"], 128), text(f["homepage"], 1024), text(f["source"], 256)
	p.InstalledSize = text(f["installed-size"], 32)
	p.Dependencies = dependencies(f)
	i.declare("package.metadata", "package", p.Name, map[string]string{"version": p.Version, "architecture": p.Architecture, "maintainer": p.Maintainer, "effect": "install"},
		"The package declares this identity.", "Anyone can write this text. It does not prove who made the package.")
	for _, d := range p.Dependencies {
		if d.Kind == "Depends" || d.Kind == "Pre-Depends" || d.Kind == "Recommends" {
			name, _, _ := strings.Cut(d.Value, " ")
			i.declare("package.dependency", "package", name, map[string]string{"relationship": d.Kind, "expression": d.Value, "effect": "install"},
				"The package declares this dependency.", "The package manager may install further packages because of it.")
		}
	}
	for _, m := range p.Members {
		if m.Note != "" {
			i.declare("package.member", "archive_member", m.Name, map[string]string{"size": fmt.Sprint(m.Size)},
				"The package contains an extra member that was not interpreted.", "Extra members can hold embedded signatures or unrelated data.")
		}
	}
}

func (i *inspection) declare(category, kind, value string, at map[string]string, explanation, relevance string) {
	for k, v := range at {
		if v == "" {
			delete(at, k)
		}
	}
	i.ev = append(i.ev, evidence.Evidence{Class: evidence.Declared, Category: category, Source: evidence.Source{Module: "packages", Artifact: i.p.Name},
		Subject: evidence.Subject{Kind: kind, Value: value}, Certainty: evidence.Explicit, Confidence: evidence.High, Availability: evidence.Available,
		Explanation: explanation, Relevance: relevance, Attributes: at})
}

// declareFile is declare with a cap, since packages can hold many files.
func (i *inspection) declareFile(category, kind, value string, at map[string]string, explanation, relevance string) {
	if i.fileEv++; i.fileEv > maxFileEvidence {
		i.fileEvCut = true
		return
	}
	i.declare(category, kind, value, at, explanation, relevance)
}

var types = map[byte]string{tar.TypeReg: "file", tar.TypeDir: "directory", tar.TypeSymlink: "symlink", tar.TypeLink: "hardlink",
	tar.TypeChar: "character device", tar.TypeBlock: "block device", tar.TypeFifo: "named pipe", tar.TypeGNUSparse: "file"}

// climbs reports whether a relative path leaves the directory it starts in.
func climbs(base, rel string) bool {
	depth := 0
	for part := range strings.SplitSeq(base+"/"+rel, "/") {
		switch part {
		case "", ".":
		case "..":
			if depth--; depth < 0 {
				return true
			}
		default:
			depth++
		}
	}
	return false
}

func (i *inspection) dataEntry(h *tar.Header, r io.Reader) error {
	rel := strings.TrimPrefix(h.Name, "./")
	f := File{Type: types[h.Typeflag], Mode: fmt.Sprintf("%04o", h.Mode&0o7777), Size: h.Size, Owner: text(h.Uname, 64), Group: text(h.Gname, 64)}
	if f.Owner == "" {
		f.Owner = fmt.Sprint(h.Uid)
	}
	if f.Group == "" {
		f.Group = fmt.Sprint(h.Gid)
	}
	if f.Type == "" {
		f.Type = "unknown"
	}
	raw := rel
	switch {
	case strings.HasPrefix(h.Name, "/"):
		f.Issues = append(f.Issues, "the archive uses an absolute path")
	case climbs("", rel):
		f.Issues = append(f.Issues, "the path leaves the package root")
	default:
		raw = path.Clean("/" + rel)
		if raw == "/" {
			return nil
		}
		if i.seen[raw] {
			f.Issues = append(f.Issues, "the path appears more than once")
		}
	}
	safe := strings.HasPrefix(raw, "/") && len(f.Issues) == 0
	f.Path, f.Redacted = sanitize.Path(raw)

	switch h.Typeflag {
	case tar.TypeSymlink:
		f.LinkTarget, _ = sanitize.Path(h.Linkname)
		if !strings.HasPrefix(h.Linkname, "/") && climbs(path.Dir(raw), h.Linkname) {
			f.Issues = append(f.Issues, "the link target leaves the package root")
		}
	case tar.TypeLink:
		target := path.Clean("/" + strings.TrimPrefix(h.Linkname, "./"))
		f.LinkTarget, _ = sanitize.Path(target)
		if climbs("", h.Linkname) {
			f.LinkTarget, _ = sanitize.Path(h.Linkname)
			f.Issues = append(f.Issues, "the hard link leaves the package root")
		} else if !i.seen[target] {
			f.Issues = append(f.Issues, "the hard link refers to a file that is not in the package")
		}
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		f.Issues = append(f.Issues, "the package contains a "+f.Type)
	case tar.TypeReg, tar.TypeGNUSparse:
		head := make([]byte, 4)
		n, err := io.ReadFull(r, head)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		sum := sha256.New()
		sum.Write(head[:n])
		if _, err := io.CopyBuffer(struct{ io.Writer }{sum}, r, i.buffer()); err != nil {
			return err
		}
		f.SHA256 = hex.EncodeToString(sum.Sum(nil))
		switch {
		case n == 4 && string(head) == "\x7fELF":
			f.Format = "ELF"
		case n >= 2 && string(head[:2]) == "#!":
			f.Format = "script"
		}
		f.Executable = h.Mode&0o111 != 0
	}
	i.seen[raw] = true
	f.Conffile = i.conffiles[raw]
	i.p.Files = append(i.p.Files, f)
	i.fileEvidence(f, raw, h, safe)
	return nil
}

func (i *inspection) buffer() []byte {
	if i.buf == nil {
		i.buf = make([]byte, 64<<10)
	}
	return i.buf
}

func (i *inspection) fileEvidence(f File, raw string, h *tar.Header, safe bool) {
	if len(f.Issues) > 0 {
		i.declareFile("package.unsafe_entry", "path", f.Path, map[string]string{"issue": strings.Join(f.Issues, "; "), "type": f.Type},
			"The package contains an entry that a careful unpacker would refuse or treat specially.", "Such entries can be used to write outside the intended location.")
	}
	at := func() map[string]string {
		return map[string]string{"effect": "create", "mode": f.Mode, "type": f.Type}
	}
	if !safe { // classify where a careless unpacker would put it
		raw = path.Clean("/" + raw)
	}
	for _, c := range pathinfo.Categories(raw) {
		explanation, relevance := analyzer.Describe(c)
		explanation = "The package installs this file. " + explanation
		if u := pathinfo.UnitName(raw); c == "service.register" {
			a := at()
			a["manager"], a["effect"] = pathinfo.UnitManager(raw), pathinfo.UnitEffect(raw)
			i.declareFile(c, "unit", text(u, 256), a, explanation, relevance)
		} else {
			i.declareFile(c, "path", f.Path, at(), explanation, relevance)
		}
	}
	if f.Executable && !pathinfo.UsualExecutable(raw) {
		i.declareFile("file.executable", "path", f.Path, at(), "The package installs an executable outside the usual program directories.", "Programs in unusual places are easier to overlook.")
	}
	var special []string
	if h.Mode&0o4000 != 0 {
		special = append(special, "setuid")
	}
	if h.Mode&0o2000 != 0 && f.Type != "directory" {
		special = append(special, "setgid")
	}
	if h.Mode&0o002 != 0 && f.Type != "symlink" && h.Mode&0o1000 == 0 {
		special = append(special, "world-writable")
	}
	for k := range h.PAXRecords {
		if strings.HasSuffix(k, "security.capability") {
			special = append(special, "file capabilities")
		}
	}
	if len(special) > 0 {
		slices.Sort(special)
		m := at()
		m["effect"], m["special"] = "mode", strings.Join(special, ", ")
		_, relevance := analyzer.Describe("perm.change")
		i.declareFile("perm.change", "path", f.Path, m, "The package declares special permissions for this file: "+m["special"]+".", relevance)
	}
}

func (i *inspection) finish() error {
	p := &i.p
	p.Limitations = []string{
		"Package metadata is declared by whoever built the package. It is not proof of origin or trustworthiness.",
		"Instra does not verify a package signature. The SHA-256 value identifies this exact file; it does not show that the file is authentic.",
		"Dependencies are listed but not inspected.",
	}
	var scripts []evidence.Evidence
	for _, name := range scriptNames {
		body, ok := i.scripts[name]
		if !ok {
			continue
		}
		i.declare("package.script", "maintainer_script", name, map[string]string{"size": fmt.Sprint(len(body))},
			"The package contains a maintainer script. It was analysed, not run.", "The package manager runs maintainer scripts with administrator rights.")
		s := Script{Name: name, Size: len(body), Syntax: analyzer.SyntaxUnsupported, Dialect: "unsupported"}
		opts := i.limits.Script
		opts.Artifact = p.Name
		var res analyzer.Result
		err := errors.New(i.unread[name])
		if body != nil {
			res, err = analyzer.Analyze(i.ctx, name, body, opts)
		}
		switch {
		case i.ctx.Err() != nil:
			return i.ctx.Err()
		case err != nil:
			s.SyntaxError = err.Error()
			i.ev = append(i.ev, evidence.Evidence{Class: evidence.Unknown, Category: "analysis.unsupported", Source: evidence.Source{Module: "packages", Artifact: p.Name, File: name},
				Subject: evidence.Subject{Kind: "maintainer_script", Value: name}, Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Unsupported,
				Explanation: "This maintainer script could not be analysed (" + err.Error() + "). Its behaviour is unknown."})
		default:
			s.Dialect, s.Interpreter, s.Syntax, s.SyntaxError, s.Truncated, s.Coverage = res.Dialect, res.Interpreter, res.Syntax, res.SyntaxError, res.Truncated, res.Coverage
			scripts = append(scripts, res.Evidence...)
		}
		p.Scripts = append(p.Scripts, s)
	}
	if why := i.unread["conffiles"]; why != "" {
		i.ev = append(i.ev, evidence.Evidence{Class: evidence.Unknown, Category: "analysis.unsupported", Source: evidence.Source{Module: "packages", Artifact: p.Name, File: "conffiles"},
			Subject: evidence.Subject{Kind: "control_file", Value: "conffiles"}, Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Unsupported,
			Explanation: "The list of configuration files could not be read (" + why + ")."})
	}
	if i.fileEvCut {
		i.ev = append(i.ev, evidence.Evidence{Class: evidence.Unknown, Category: "analysis.truncated", Source: evidence.Source{Module: "packages", Artifact: p.Name},
			Subject: evidence.Subject{Kind: "package", Value: p.Name}, Certainty: evidence.Unresolved, Confidence: evidence.High, Availability: evidence.Partial,
			Explanation: fmt.Sprintf("Only the first %d notable files have their own evidence. The file inventory is complete.", maxFileEvidence)})
	}
	evidence.AssignIDs(i.ev)
	p.Evidence = append(i.ev, scripts...) // analyzer evidence already has IDs
	return nil
}
