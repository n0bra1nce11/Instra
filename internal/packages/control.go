package packages

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxControl = 1 << 20

var (
	packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	fieldName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	versionText = regexp.MustCompile(`^[0-9A-Za-z.+:~-]{1,128}$`)
)

// parseControl reads the single paragraph of a control file.
func parseControl(data []byte) (map[string]string, error) {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, malformed("the control file is not valid text")
	}
	f := map[string]string{}
	last := ""
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(nil, maxControl+1)
	for s.Scan() {
		line := strings.TrimRight(s.Text(), " \t\r")
		switch {
		case line == "":
			last = "" // anything after the paragraph is ignored below
			if len(f) > 0 {
				return finishControl(f)
			}
		case line[0] == ' ' || line[0] == '\t':
			if last == "" {
				return nil, malformed("the control file starts with a continuation line")
			}
			text := line[1:]
			if text == "." {
				text = ""
			}
			f[last] += "\n" + text
		case line[0] == '#':
		default:
			name, value, ok := strings.Cut(line, ":")
			if !ok || !fieldName.MatchString(name) {
				return nil, malformed("invalid control field")
			}
			key := strings.ToLower(name)
			if _, dup := f[key]; dup {
				return nil, malformed("control field %q appears twice", name)
			}
			f[key], last = strings.TrimSpace(value), key
		}
	}
	if s.Err() != nil {
		return nil, malformed("control file line is too long")
	}
	return finishControl(f)
}

func finishControl(f map[string]string) (map[string]string, error) {
	switch {
	case !packageName.MatchString(f["package"]):
		return nil, malformed("missing or invalid package name")
	case !versionText.MatchString(f["version"]):
		return nil, malformed("missing or invalid version")
	case f["architecture"] == "":
		return nil, malformed("missing architecture")
	}
	return f, nil
}

// Dependency is one declared relationship.
type Dependency struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func dependencies(f map[string]string) []Dependency {
	var out []Dependency
	for _, kind := range []string{"Pre-Depends", "Depends", "Recommends", "Suggests", "Conflicts", "Breaks", "Replaces", "Provides"} {
		for v := range strings.SplitSeq(f[strings.ToLower(kind)], ",") {
			if v = text(strings.Join(strings.Fields(v), " "), 512); v != "" && len(out) < 5000 {
				out = append(out, Dependency{kind, v})
			}
		}
	}
	return out
}
