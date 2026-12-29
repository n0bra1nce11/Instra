// Package webui holds the compiled frontend.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Files returns the compiled frontend.
func Files() fs.FS {
	f, err := fs.Sub(dist, "dist")
	if err != nil {
		panic("webui: " + err.Error()) // the directory is part of the binary
	}
	return f
}
