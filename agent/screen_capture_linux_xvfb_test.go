//go:build linux

package main

import (
	"os"
	"testing"
)

func TestCaptureScreenStubSkipsXwd(t *testing.T) {
	if os.Getenv("DISPLAY") == "" {
		t.Skip("DISPLAY not set (run under xvfb-run)")
	}
	t.Setenv("DLPAGENT_SCREENSHOT_STUB", "c3R1Yi1wbmc=")
	b, err := captureScreenPNG(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "stub-png" {
		t.Fatalf("got %q", b)
	}
}
