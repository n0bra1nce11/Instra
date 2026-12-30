package cli

import (
	"errors"

	"github.com/n0bra1nce11/instra/internal/sanitize"
	"github.com/n0bra1nce11/instra/internal/storage"
)

func safe(s string) string { return sanitize.Terminal(sanitize.Redact(s)) }

func classify(err error) int {
	var ee *exitError
	switch {
	case errors.As(err, &ee):
		return ee.code
	case errors.Is(err, storage.ErrNotFound):
		return ExitNotFound
	}
	return ExitError
}
