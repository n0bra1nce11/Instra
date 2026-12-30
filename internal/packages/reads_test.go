package packages

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/n0bra1nce11/instra/internal/packages/debtest"
)

type countedReads struct {
	io.ReaderAt
	n int
}

func (c *countedReads) ReadAt(p []byte, off int64) (int, error) {
	c.n++
	return c.ReaderAt.ReadAt(p, off)
}

// Some decoders ask for single bytes. Without a buffer, each of them was a
// system call, which doubled the time for a large package.
func TestPackageIsReadInLargePieces(t *testing.T) {
	data := make([]byte, 2<<20)
	r := rand.NewChaCha8([32]byte{1})
	r.Read(data) //nolint:errcheck // never fails
	for _, kind := range []string{"", "gz", "xz", "zst"} {
		deb := debtest.Build(debtest.Spec{Compression: kind, Control: debtest.Control, Files: []debtest.Entry{{Name: "./opt/demo", Body: string(data)}}})
		c := &countedReads{ReaderAt: bytes.NewReader(deb)}
		if _, err := InspectReader(context.Background(), c, int64(len(deb)), Limits{}); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if c.n > 2000 {
			t.Errorf("%q: %d reads for %d bytes", kind, c.n, len(deb))
		}
	}
}
