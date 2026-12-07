package mgmt

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/fernet/fernet-go"
)

func fernetKeys() ([]*fernet.Key, error) {
	raw := os.Getenv("DLP_EVIDENCE_KEYS")
	if raw == "" {
		raw = os.Getenv("DLP_EVIDENCE_KEY")
	}
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	keys := make([]*fernet.Key, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		dec, err := base64.URLEncoding.DecodeString(p)
		if err != nil {
			dec, err = base64.StdEncoding.DecodeString(p)
			if err != nil {
				continue
			}
		}
		var k fernet.Key
		copy(k[:], dec)
		keys = append(keys, &k)
	}
	return keys, nil
}

func fernetDecrypt(token string) (string, error) {
	keys, err := fernetKeys()
	if err != nil || len(keys) == 0 {
		return "", err
	}
	msg := fernet.VerifyAndDecrypt([]byte(token), 0, keys)
	if msg == nil {
		return "", fmt.Errorf("decrypt failed")
	}
	return string(msg), nil
}
