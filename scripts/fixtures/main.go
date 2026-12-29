// Command fixtures writes a harmless Debian package for tests and benchmarks.
// Usage: go run ./scripts/fixtures FILE [NUMBER-OF-FILES]
package main

import (
	"fmt"
	"os"
	"strconv"

	"github.com/n0bra1nce11/instra/internal/packages/debtest"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: fixtures FILE [NUMBER-OF-FILES]")
	}
	n := 150
	if len(args) > 1 {
		var err error
		if n, err = strconv.Atoi(args[1]); err != nil {
			return err
		}
	}
	files := []debtest.Entry{
		{Name: "./usr/bin/demo", Body: "#!/bin/sh\necho demo\n", Mode: 0o755},
		{Name: "./usr/lib/systemd/system/demo.service", Body: "[Service]\nExecStart=/usr/bin/demo\n"},
		{Name: "./etc/demo.conf", Body: "colour=green\n"},
	}
	for i := range n {
		files = append(files, debtest.Entry{Name: fmt.Sprintf("./usr/share/demo/item-%06d.txt", i), Body: "harmless\n"})
	}
	deb := debtest.Build(debtest.Spec{Control: debtest.Control, Files: files, Scripts: map[string]string{
		"conffiles": "/etc/demo.conf\n",
		"postinst":  "#!/bin/sh\nset -e\nadduser --system demo\nsystemctl enable demo.service\neval \"$DEMO_SETUP\"\n",
	}})
	return os.WriteFile(args[0], deb, 0o600)
}
