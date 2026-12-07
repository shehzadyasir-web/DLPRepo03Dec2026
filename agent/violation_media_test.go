package main

import (
	"encoding/base64"
	"os"
	"testing"
)

func TestViolationScreenshotStub(t *testing.T) {
	t.Setenv("DLPAGENT_SCREENSHOT_STUB", base64.StdEncoding.EncodeToString([]byte("PNG-stub")))
	png, err := captureScreenPNG(1024)
	if err != nil {
		t.Fatal(err)
	}
	if string(png) != "PNG-stub" {
		t.Fatalf("got %q", png)
	}
}

func TestScreenshotEncryptForUpload(t *testing.T) {
	os.Setenv("DLP_EGRESS_ENCRYPT_KEY", "test-passphrase-for-unit-tests")
	t.Cleanup(func() { os.Unsetenv("DLP_EGRESS_ENCRYPT_KEY") })
	wrapped, err := encryptEgressBytes([]byte("fake-png"), "u@x.example:violation.png")
	if err != nil {
		t.Fatal(err)
	}
	if len(wrapped) < 20 {
		t.Fatal("expected wrapper bytes")
	}
}
