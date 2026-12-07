//go:build !windows && !darwin && !linux

package main

import "errors"

func captureScreenPNG(maxBytes int) ([]byte, error) {
	if b, err := screenshotFromEnv(); err == nil {
		return truncatePNG(b, maxBytes), nil
	}
	return nil, errors.New("screen capture unavailable on this platform build")
}
