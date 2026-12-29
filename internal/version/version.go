// Package version identifies the running build.
package version

import "runtime"

// Version is the released version.
var Version = "1.0.0"

// Commit is set by the linker.
var Commit = "unknown"

// Info describes the build.
type Info struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Go      string `json:"go"`
	Target  string `json:"target"`
}

// Get returns the current build information.
func Get() Info {
	return Info{Version, Commit, runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH}
}
