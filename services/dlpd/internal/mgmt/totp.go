package mgmt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

const (
	totpStep   = 30
	totpDigits = 6
)

func totpCode(secretB32 string, at time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(strings.ToUpper(strings.TrimSpace(secretB32)), "="))
	if err != nil {
		return ""
	}
	counter := uint64(at.Unix() / totpStep)
	return hotp(key, counter, totpDigits)
}

func hotp(key []byte, counter uint64, digits int) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}

func verifyTOTP(secretB32, code string, lastStep *int64, at time.Time, window int) (int64, bool) {
	code = strings.TrimSpace(strings.ReplaceAll(code, " ", ""))
	if len(code) != totpDigits {
		return 0, false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	nowStep := at.Unix() / totpStep
	for step := nowStep - int64(window); step <= nowStep+int64(window); step++ {
		if hotpKey(secretB32, step) == code {
			if lastStep != nil && step <= *lastStep {
				return 0, false
			}
			return step, true
		}
	}
	return 0, false
}

func hotpKey(secretB32 string, step int64) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(strings.ToUpper(strings.TrimSpace(secretB32)), "="))
	if err != nil {
		return ""
	}
	return hotp(key, uint64(step), totpDigits)
}

func newTOTPSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return strings.TrimRight(base32.StdEncoding.EncodeToString(b), "=")
}
