package main

import (
	"encoding/base64"
	"errors"
	"os"
)

func screenshotFromEnv() ([]byte, error) {
	stub := os.Getenv("DLPAGENT_SCREENSHOT_STUB")
	if stub == "" {
		return nil, errors.New("no stub")
	}
	return base64.StdEncoding.DecodeString(stub)
}

func truncatePNG(b []byte, max int) []byte {
	if max <= 0 || len(b) <= max {
		return b
	}
	return b[:max]
}
