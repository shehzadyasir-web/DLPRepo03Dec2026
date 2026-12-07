package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEgressEncryptRoundTrip(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Setenv("DLP_EGRESS_ENCRYPT_KEY", key)
	plain := []byte("sensitive payload for USB egress")
	wrapped, err := encryptEgressBytes(plain, "alice@acme.example:secret.txt")
	if err != nil {
		t.Fatal(err)
	}
	back, err := decryptEgressBytes(wrapped, "alice@acme.example:secret.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(back) != string(plain) {
		t.Fatalf("round trip mismatch")
	}
}

func TestReplaceWithEncryptedContainer(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Setenv("DLP_EGRESS_ENCRYPT_KEY", key)
	dir := t.TempDir()
	path := filepath.Join(dir, "card.csv")
	if err := os.WriteFile(path, []byte("4111111111111111"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := replaceWithEncryptedContainer(path, "bob@acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("plaintext should be removed: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := decryptEgressBytes(data, "bob@acme.example:card.csv")
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "4111111111111111" {
		t.Fatalf("bad decrypt: %q", plain)
	}
}
