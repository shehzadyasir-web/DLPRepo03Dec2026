//go:build darwin

package main

import (
	"os"
	"os/exec"
)

func captureScreenPNG(maxBytes int) ([]byte, error) {
	if b, err := screenshotFromEnv(); err == nil {
		return truncatePNG(b, maxBytes), nil
	}
	f, err := os.CreateTemp("", "dlp-scr-*.png")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	_ = f.Close()
	defer os.Remove(path)
	if err := exec.Command("screencapture", "-x", path).Run(); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return truncatePNG(data, maxBytes), nil
}
