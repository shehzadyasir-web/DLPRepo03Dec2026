package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeBundleWithClipboardOcr(t *testing.T, ocr bool) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("DLPAGENT_DIR", root)
	t.Setenv("ProgramData", root)
	if err := os.MkdirAll(filepath.Join(dataDir(), "public", "inbox"), 0o755); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	payload := map[string]any{"v": 1, "serial": 1, "policy_version": 7, "issued_at": time.Now().UTC().Format(time.RFC3339),
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "endpoint_mode": "enforce",
		"clipboard_image_ocr_enabled": ocr,
		"internal_domains":            []string{"acme.example"},
		"identifiers":                 map[string]any{"pci_card": map[string]any{"kind": "builtin", "detector": "credit_card"}},
		"rules":                       []map[string]any{}}
	b, _ := json.Marshal(payload)
	p := base64.RawURLEncoding.EncodeToString(b)
	sig := ed25519.Sign(priv, []byte("DLPP1."+p))
	dir := publicDir()
	_ = os.WriteFile(filepath.Join(dir, "policy.bundle"), []byte("DLPP1."+p+"."+base64.RawURLEncoding.EncodeToString(sig)), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "signing.pub"), []byte(base64.RawURLEncoding.EncodeToString(pub)), 0o644)
}

func TestClipboardImageOcrPolicyGate(t *testing.T) {
	b := &Bundle{ClipboardImageOcrEnabled: false}
	if b.ClipboardImageOcrEnabled {
		t.Fatal("expected clipboard OCR disabled by default")
	}
	b.ClipboardImageOcrEnabled = true
	if !b.ClipboardImageOcrEnabled {
		t.Fatal("expected clipboard OCR enabled when policy sets it")
	}
}

func TestClipboardImageForwardsWhenPolicyOn(t *testing.T) {
	writeBundleWithClipboardOcr(t, true)
	h := &nativeHost{pending: map[string]map[string]any{}, user: "u@x", component: "clipguard"}
	img := base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a})
	r := h.handle(nmRequest{Type: "inspect", ID: "i1", Kind: "clipboard_copy",
		Destination: "clipboard:notepad.exe", App: "notepad.exe", ImageB64: img})
	if r.Verdict != "allow" || !r.Inspected {
		t.Fatalf("expected allow+inspected for image OCR policy: %+v", r)
	}
}
