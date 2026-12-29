//go:build !instra_isolated_test

package cli

// isolatedTest is false in every release build, so nothing can make such a
// build run as root.
const isolatedTest = false
