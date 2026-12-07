package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
)

var errBadKey = errors.New("unknown or invalid egress data key")

type keyRingFile struct {
	Version     int                     `json:"version"`
	ActiveKeyID string                  `json:"active_key_id"`
	Keys        map[string]keyRingEntry `json:"keys"`
	Master      string                  `json:"master,omitempty"`
}

type keyRingEntry struct {
	Wrapped   string `json:"wrapped"`
	CreatedAt string `json:"created_at"`
	Retired   bool   `json:"retired"`
}

func masterKeyBytes() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("DLP_EGRESS_MASTER_KEY"))
	if raw == "" {
		if p := strings.TrimSpace(os.Getenv("DLP_EGRESS_KEYRING_FILE")); p != "" {
			if b, err := os.ReadFile(p); err == nil {
				var f keyRingFile
				if json.Unmarshal(b, &f) == nil && f.Master != "" {
					raw = f.Master
				}
			}
		}
	}
	if raw == "" {
		return egressKey()
	}
	if strings.HasPrefix(raw, "base64:") {
		return base64.StdEncoding.DecodeString(raw[7:])
	}
	if len(raw) == 64 && isHex(raw) {
		return hex.DecodeString(raw)
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:], nil
}

func unwrapDEK(wrappedB64 string) ([]byte, error) {
	kek, err := masterKeyBytes()
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(wrappedB64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < 12 {
		return nil, errBadKey
	}
	return gcm.Open(nil, raw[:12], raw[12:], []byte("egress-dek-wrap"))
}

func resolveDEK(keyID string) ([]byte, error) {
	if strings.TrimSpace(keyID) == "" {
		return egressKey()
	}
	path := strings.TrimSpace(os.Getenv("DLP_EGRESS_KEYRING_FILE"))
	if path == "" {
		path = "data/egress_keyring.json"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f keyRingFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	ent, ok := f.Keys[keyID]
	if !ok || ent.Retired {
		return nil, errBadKey
	}
	return unwrapDEK(ent.Wrapped)
}

func activeKeyIDAndDEK() (string, []byte, error) {
	path := strings.TrimSpace(os.Getenv("DLP_EGRESS_KEYRING_FILE"))
	if path == "" {
		k, err := egressKey()
		return "", k, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		k, err2 := egressKey()
		return "", k, err2
	}
	var f keyRingFile
	if err := json.Unmarshal(b, &f); err != nil {
		return "", nil, err
	}
	if f.ActiveKeyID == "" {
		k, err := egressKey()
		return "", k, err
	}
	dek, err := unwrapDEK(f.Keys[f.ActiveKeyID].Wrapped)
	return f.ActiveKeyID, dek, err
}
