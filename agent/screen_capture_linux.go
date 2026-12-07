//go:build linux

package main

import (
	"errors"
	"os"
	"os/exec"
)

// captureScreenPNG uses X11 xwd when DISPLAY is set; otherwise DLPAGENT_SCREENSHOT_STUB for tests.
func captureScreenPNG(maxBytes int) ([]byte, error) {
	if b, err := screenshotFromEnv(); err == nil {
		return truncatePNG(b, maxBytes), nil
	}
	if os.Getenv("DISPLAY") == "" {
		return nil, errors.New("no X11 DISPLAY")
	}
	out, err := exec.Command("xwd", "-root", "-silent").Output()
	if err != nil {
		return nil, err
	}
	return truncatePNG(out, maxBytes), nil
}
