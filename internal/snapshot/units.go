package snapshot

import (
	"path"
	"slices"
	"strings"

	"github.com/n0bra1nce11/instra/internal/platform"
)

// CollectsUnit reports whether snapshots list units of this kind at all.
func CollectsUnit(name string) bool {
	return slices.Contains(platform.UnitTypes, strings.TrimPrefix(path.Ext(name), "."))
}
