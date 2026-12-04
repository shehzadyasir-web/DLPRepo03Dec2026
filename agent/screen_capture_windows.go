//go:build windows

package main

import "errors"

// captureScreenPNG uses GDI/DXGI in production builds; stub/env for CI.
func captureScreenPNG(maxBytes int) ([]byte, error) {
	if b, err := screenshotFromEnv(); err == nil {
		return truncatePNG(b, maxBytes), nil
	}
	return nil, errors.New("screen capture requires Windows GDI build tag (use DLPAGENT_SCREENSHOT_STUB in tests)")
}