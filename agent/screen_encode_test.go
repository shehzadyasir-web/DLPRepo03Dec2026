package main

import "testing"

func TestTruncatePNG(t *testing.T) {
	in := []byte("0123456789")
	out := truncatePNG(in, 5)
	if len(out) != 5 || string(out) != "01234" {
		t.Fatalf("got %q", out)
	}
	if len(truncatePNG(in, 20)) != len(in) {
		t.Fatal("no truncate expected")
	}
}
