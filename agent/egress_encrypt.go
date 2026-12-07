package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"crypto/rand"
)

const (
	egressWrapperV1 = "DLPE1"
	egressWrapperV2 = "DLPE2"
)

// egressKey returns a 32-byte AES key from DLP_EGRESS_ENCRYPT_KEY (hex, base64:, or passphrase).
func egressKey() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("DLP_EGRESS_ENCRYPT_KEY"))
	if raw == "" {
		return nil, errors.New("DLP_EGRESS_ENCRYPT_KEY not set")
	}
	if strings.HasPrefix(raw, "base64:") {
		return base64.StdEncoding.DecodeString(raw[7:])
	}
	if len(raw) == 64 && isHex(raw) {
		k, err := hex.DecodeString(raw)
		if err != nil || len(k) != 32 {
			return nil, errors.New("invalid hex key")
		}
		return k, nil
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:], nil
}

func isHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func sealGCM(key, data []byte, aad string) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	var aadBytes []byte
	if aad != "" {
		aadBytes = []byte(aad)
	}
	ct := gcm.Seal(nil, nonce, data, aadBytes)
	out := append(append([]byte{}, nonce...), ct...)
	return out, nil
}

func openGCM(key, payload []byte, aad string) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(payload) < gcm.NonceSize() {
		return nil, errors.New("truncated container")
	}
	nonce, ct := payload[:gcm.NonceSize()], payload[gcm.NonceSize():]
	var aadBytes []byte
	if aad != "" {
		aadBytes = []byte(aad)
	}
	return gcm.Open(nil, nonce, ct, aadBytes)
}

func encryptEgressBytes(data []byte, aad string) ([]byte, error) {
	keyID, key, err := activeKeyIDAndDEK()
	if err != nil {
		return nil, err
	}
	body, err := sealGCM(key, data, aad)
	if err != nil {
		return nil, err
	}
	if keyID != "" {
		out := append([]byte(egressWrapperV2), byte(len(keyID)))
		out = append(out, []byte(keyID)...)
		return append(out, body...), nil
	}
	out := append([]byte(egressWrapperV1), body...)
	return out, nil
}

func decryptEgressBytes(wrapped []byte, aad string) ([]byte, error) {
	if len(wrapped) < 5 {
		return nil, errors.New("not a DLPE container")
	}
	magic := string(wrapped[:5])
	switch magic {
	case egressWrapperV1:
		key, err := egressKey()
		if err != nil {
			return nil, err
		}
		return openGCM(key, wrapped[5:], aad)
	case egressWrapperV2:
		if len(wrapped) < 7 {
			return nil, errors.New("truncated DLPE2 header")
		}
		klen := int(wrapped[5])
		if len(wrapped) < 6+klen {
			return nil, errors.New("truncated DLPE2 key id")
		}
		keyID := string(wrapped[6 : 6+klen])
		key, err := resolveDEK(keyID)
		if err != nil {
			return nil, err
		}
		return openGCM(key, wrapped[6+klen:], aad)
	default:
		return nil, errors.New("not a DLPE container")
	}
}

// replaceWithEncryptedContainer writes AES-256-GCM DLPE1 blob beside the path, removing plaintext when allowed.
func replaceWithEncryptedContainer(path, user string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	aad := user + ":" + filepath.Base(path)
	wrapped, err := encryptEgressBytes(data, aad)
	if err != nil {
		return "", err
	}
	out := path + ".dlpenc"
	if err := os.WriteFile(out+".tmp", wrapped, 0o600); err != nil {
		return "", err
	}
	if err := os.Remove(path); err != nil {
		_ = os.Remove(out + ".tmp")
		return "", err
	}
	if err := os.Rename(out+".tmp", out); err != nil {
		return "", err
	}
	return out, nil
}

func decryptEgressFile(inPath, outPath string, user string) error {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	aad := user + ":" + strings.TrimSuffix(filepath.Base(inPath), ".dlpenc")
	if !strings.HasSuffix(strings.ToLower(inPath), ".dlpenc") {
		aad = user + ":" + filepath.Base(inPath)
	}
	plain, err := decryptEgressBytes(data, aad)
	if err != nil {
		// retry with basename of inner file name without .dlpenc
		base := filepath.Base(inPath)
		aad = user + ":" + strings.TrimSuffix(base, ".dlpenc")
		plain, err = decryptEgressBytes(data, aad)
	}
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, plain, 0o600)
}
