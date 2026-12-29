// Package bench holds benchmarks of the parsers with generated input.
package bench

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/n0bra1nce11/instra/internal/analyzer"
	"github.com/n0bra1nce11/instra/internal/packages"
	"github.com/n0bra1nce11/instra/internal/packages/debtest"
)

func BenchmarkAnalyze(b *testing.B) {
	line := "sudo install -m 0755 demo \"$PREFIX/bin/demo\"\ncurl -fsSL https://downloads.example.test/x -o /tmp/x\n"
	for _, size := range []int{4 << 10, 64 << 10, 1<<20 - 100} {
		src := []byte("#!/bin/bash\nPREFIX=/opt/demo\n" + strings.Repeat(line, size/len(line)))
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			b.SetBytes(int64(len(src)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := analyzer.Analyze(context.Background(), "bench.sh", src, analyzer.Options{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkInspectPackage(b *testing.B) {
	for _, n := range []int{100, 10_000, 100_000} {
		s := debtest.Spec{Control: debtest.Control}
		for i := range n {
			s.Files = append(s.Files, debtest.Entry{Name: fmt.Sprintf("./usr/share/demo/%03d/item-%06d", i%500, i), Body: "harmless"})
		}
		deb := debtest.Build(s)
		b.Run(fmt.Sprintf("%dfiles", n), func(b *testing.B) {
			b.SetBytes(int64(len(deb)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := packages.InspectReader(context.Background(), bytes.NewReader(deb), int64(len(deb)), packages.DefaultLimits); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
