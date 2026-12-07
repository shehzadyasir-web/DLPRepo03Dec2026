package mgmt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/crypto/scrypt"
)

const passwordMinLen = 12
const passwordHistoryN = 4

func verifyScryptPassword(pw, stored string) bool {
	if stored == "" {
		_, _ = scrypt.Key([]byte(pw), []byte("xxxxxxxxxxxxxxxx"), 32768, 8, 1, 32)
		return false
	}
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false
	}
	var n, r, p int
	if _, err := fmt.Sscanf(parts[1]+" "+parts[2]+" "+parts[3], "%d %d %d", &n, &r, &p); err != nil {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got, err := scrypt.Key([]byte(pw), salt, n, r, p, 32)
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(s))))
	return fmt.Sprintf("%x", h[:])
}

func passwordProblems(pw, username string) []string {
	var out []string
	if len(pw) < passwordMinLen {
		out = append(out, fmt.Sprintf("at least %d characters", passwordMinLen))
	}
	if username != "" && strings.Contains(strings.ToLower(pw), strings.Split(username, "@")[0]) {
		out = append(out, "must not contain the username")
	}
	seen := map[rune]bool{}
	for _, c := range pw {
		seen[c] = true
	}
	if len(seen) < 6 {
		out = append(out, "too few distinct characters")
	}
	alpha, digit := false, false
	for _, c := range pw {
		if unicode.IsLetter(c) {
			alpha = true
		}
		if unicode.IsDigit(c) {
			digit = true
		}
	}
	if !alpha || !digit {
		out = append(out, "must contain both letters and digits")
	}
	return out
}

func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := scrypt.Key([]byte(pw), salt, 32768, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("scrypt$32768$8$1$%s$%s", base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(dk)), nil
}

func passwordReuse(pw, currentHash string, history []string) bool {
	if verifyScryptPassword(pw, currentHash) {
		return true
	}
	for _, h := range history[:min(passwordHistoryN, len(history))] {
		if verifyScryptPassword(pw, h) {
			return true
		}
	}
	return false
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
