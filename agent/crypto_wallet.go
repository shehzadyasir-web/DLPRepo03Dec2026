package main

import (
	"crypto/sha256"
	"math/big"
	"regexp"
	"strings"
)

var (
	btcRe  = regexp.MustCompile(`(?i)\b([13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b`)
	ethRe  = regexp.MustCompile(`(?i)\b(0x[a-fA-F0-9]{40})\b`)
	tronRe = regexp.MustCompile(`\b(T[1-9A-HJ-NP-Za-km-z]{33})\b`)
	b58    = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

func b58decode(s string) ([]byte, bool) {
	num := big.NewInt(0)
	for _, ch := range s {
		i := strings.IndexRune(b58, ch)
		if i < 0 {
			return nil, false
		}
		num.Mul(num, big.NewInt(58))
		num.Add(num, big.NewInt(int64(i)))
	}
	dec := num.Bytes()
	pad := 0
	for pad < len(s) && s[pad] == b58[0] {
		pad++
	}
	out := make([]byte, pad+len(dec))
	copy(out[pad:], dec)
	return out, true
}

func b58checkValid(addr string) bool {
	raw, ok := b58decode(addr)
	if !ok || len(raw) < 5 {
		return false
	}
	body, chk := raw[:len(raw)-4], raw[len(raw)-4:]
	h := sha256.Sum256(body)
	h2 := sha256.Sum256(h[:])
	return string(h2[:4]) == string(chk)
}

func ethChecksumOK(addr string) bool {
	body := addr[2:]
	if len(body) != 40 {
		return false
	}
	return body == strings.ToLower(body) || body == strings.ToUpper(body)
}

func detectBTCWallet(t string) []string {
	var out []string
	for _, m := range btcRe.FindAllStringSubmatch(t, -1) {
		if len(m) < 2 {
			continue
		}
		addr := m[1]
		if strings.HasPrefix(strings.ToLower(addr), "bc1") {
			out = append(out, addr)
			continue
		}
		if b58checkValid(addr) {
			out = append(out, addr)
		}
	}
	return out
}

func detectETHWallet(t string) []string {
	var out []string
	for _, m := range ethRe.FindAllStringSubmatch(t, -1) {
		if len(m) < 2 {
			continue
		}
		if ethChecksumOK(m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

func detectTronWallet(t string) []string {
	var out []string
	for _, m := range tronRe.FindAllStringSubmatch(t, -1) {
		if len(m) < 2 {
			continue
		}
		if b58checkValid(m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

func detectCryptoWallet(t string) []string {
	seen := map[string]bool{}
	for _, f := range []func(string) []string{detectBTCWallet, detectETHWallet, detectTronWallet} {
		for _, a := range f(t) {
			seen[a] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	return out
}
