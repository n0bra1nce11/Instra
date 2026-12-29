package cli

import (
	"errors"

	"github.com/n0bra1nce11/instra/internal/sanitize"
)

func safe(s string) string { return sanitize.Terminal(sanitize.Redact(s)) }

func classify(err error) int {
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	return ExitError
}
