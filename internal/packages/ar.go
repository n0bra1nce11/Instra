package packages

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/n0bra1nce11/instra/internal/sanitize"
)

const (
	arMagic      = "!<arch>\n"
	arHeaderSize = 60
	maxMembers   = 64
)

// Member is one section of the package container.
type Member struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Note string `json:"note,omitempty"`

	offset int64
}

// readMembers lists the members of an ar archive without reading their data.
func readMembers(r io.ReaderAt, size int64) ([]Member, error) {
	magic := make([]byte, len(arMagic))
	if _, err := r.ReadAt(magic, 0); err != nil || string(magic) != arMagic {
		return nil, malformed("this is not a Debian package archive")
	}
	var out []Member
	head := make([]byte, arHeaderSize)
	for off := int64(len(arMagic)); off < size; {
		if len(out) == maxMembers {
			return nil, malformed("too many archive members")
		}
		if n, err := r.ReadAt(head, off); n < arHeaderSize {
			return nil, malformed("truncated member header (%v)", err)
		}
		if head[58] != '`' || head[59] != '\n' {
			return nil, malformed("invalid member header at byte %d", off)
		}
		n, err := strconv.ParseUint(string(bytes.TrimRight(head[48:58], " ")), 10, 40)
		if err != nil {
			return nil, malformed("invalid member size at byte %d", off)
		}
		off += arHeaderSize
		if int64(n) > size-off {
			return nil, malformed("a member extends past the end of the file")
		}
		name := strings.TrimSuffix(strings.TrimRight(string(head[:16]), " "), "/")
		out = append(out, Member{Name: sanitize.Terminal(name), Size: int64(n), offset: off})
		off += int64(n) + int64(n)%2
	}
	return out, nil
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}
