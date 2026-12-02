package main

import (
	"strings"
	"testing"
)

var benchDoc = strings.Repeat("4111 1111 1111 1111 and some text, ", 3000) + "\n"

func BenchmarkDetectors(b *testing.B) {
	doc := strings.Repeat(benchDoc, 10) // ~1 MB
	for name, fn := range builtin {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(doc)))
			for i := 0; i < b.N; i++ {
				fn(doc)
			}
		})
	}
}

func BenchmarkInspectTypical(b *testing.B) {
	doc := strings.Repeat("Quarterly report text line with order 12345 and mail a@b.io\n", 1000) // ~60 KB
	b.SetBytes(int64(len(doc)))
	for i := 0; i < b.N; i++ {
		for _, fn := range builtin {
			fn(doc)
		}
	}
}
