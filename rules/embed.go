// Package defaultrules embeds the rules that ship with Instra.
package defaultrules

import _ "embed"

// YAML is the default rule file.
//
//go:embed default.yaml
var YAML []byte
