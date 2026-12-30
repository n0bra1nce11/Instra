package packages

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

const maxDictionary = 128 << 20

// budget counts output bytes across all members of one package.
type budget struct {
	ctx  context.Context
	left int64
}

func (b *budget) spend(n int) error {
	if b.left -= int64(n); b.left < 0 {
		return fmt.Errorf("%w: decompressed content is too large", ErrLimit)
	}
	return b.ctx.Err()
}

// bounded stops reading at a deadline or when the budget is spent.
type bounded struct {
	r io.Reader
	b *budget
}

func (l bounded) Read(p []byte) (int, error) {
	if len(p) > 1<<20 {
		p = p[:1<<20]
	}
	if err := l.b.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := l.r.Read(p)
	if e := l.b.spend(n); e != nil {
		return 0, e
	}
	return n, err
}

// source interrupts compressed input, so decoders also stop between outputs.
type source struct {
	ctx context.Context
	r   io.Reader
}

func (s source) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) > 64<<10 {
		p = p[:64<<10]
	}
	return s.r.Read(p)
}

// decompress wraps a tar member according to its file name suffix.
func decompress(suffix string, r io.Reader, b *budget) (io.Reader, func(), error) {
	r = bufio.NewReaderSize(source{b.ctx, r}, 64<<10) // the xz decoder reads single bytes
	done := func() {}
	switch suffix {
	case "":
	case ".gz":
		z, err := gzip.NewReader(r)
		if err != nil {
			return nil, done, decodeError(b.ctx, err)
		}
		r = z
	case ".xz":
		z, err := xz.ReaderConfig{DictCap: maxDictionary}.NewReader(r)
		if err != nil {
			return nil, done, decodeError(b.ctx, err)
		}
		r = z
	case ".zst":
		z, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(maxDictionary))
		if err != nil {
			return nil, done, decodeError(b.ctx, err)
		}
		r, done = z, z.Close
	case ".bz2", ".lzma":
		return nil, done, fmt.Errorf("%w: %s compression", ErrUnsupported, suffix[1:])
	default:
		return nil, done, malformed("unknown archive member suffix %q", suffix)
	}
	return bounded{r, b}, done, nil
}
