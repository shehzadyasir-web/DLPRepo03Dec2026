// Package detect provides minimal content scanning for the ICAP path (PAN / credit-card parity with agent).
package detect

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	ccCand      = regexp.MustCompile(`(?:\d[ -]?){13,19}`)
	ccSplit     = regexp.MustCompile(`[ -]`)
	awsKeyRe    = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	githubTokRe = regexp.MustCompile(`\b(?:gh[psour]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{80,})\b`)
	secretRe    = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|client[_-]?secret|token)\b\s*[:=]\s*['"]?([^\s'"]{8,})`)
)

type brand struct {
	ranges  [][2]int
	lengths map[int]bool
}

var brands = []brand{
	{[][2]int{{4, 4}}, lens(13, 16, 19)},
	{[][2]int{{51, 55}, {2221, 2720}}, lens(16)},
	{[][2]int{{34, 34}, {37, 37}}, lens(15)},
	{[][2]int{{6011, 6011}, {644, 649}, {65, 65}}, lens(16, 19)},
}

func lens(n ...int) map[int]bool {
	m := map[int]bool{}
	for _, x := range n {
		m[x] = true
	}
	return m
}

func cardBrand(d string) string {
	for _, b := range brands {
		if !b.lengths[len(d)] {
			continue
		}
		for _, r := range b.ranges {
			width := len(strconv.Itoa(r[0]))
			if len(d) < width {
				continue
			}
			v, _ := strconv.Atoi(d[:width])
			if r[0] <= v && v <= r[1] {
				return "ok"
			}
		}
	}
	return ""
}

func luhnOK(d string) bool {
	total, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		total += n
		alt = !alt
	}
	return total%10 == 0
}

func cardStartOK(text string, s int) bool {
	if s > 0 && text[s-1] >= '0' && text[s-1] <= '9' {
		return false
	}
	if s >= 2 && (text[s-2] == ' ' || text[s-2] == '-') && text[s-1] >= '0' && text[s-1] <= '9' {
		return false
	}
	return true
}

// CreditCard finds Luhn-valid card numbers in text (minimal port of agent/detect.go).
func CreditCard(text string) []string {
	var out []string
	for _, loc := range ccCand.FindAllStringIndex(text, -1) {
		s, e := loc[0], loc[1]
		if !cardStartOK(text, s) {
			continue
		}
		m := text[s:e]
		if e < len(text) && (text[e] == '-' || text[e] == ' ' || (text[e] >= '0' && text[e] <= '9')) {
			m = strings.TrimRight(m, " -")
		}
		d := ccSplit.ReplaceAllString(strings.Trim(m, " -"), "")
		if len(d) >= 13 && len(d) <= 19 && cardBrand(d) != "" && luhnOK(d) {
			out = append(out, d)
		}
	}
	return out
}

func scanLocal(body []byte) []string {
	text := string(body)
	var ids []string
	if cc := CreditCard(text); len(cc) > 0 {
		ids = append(ids, "pci_card", "credit_card")
	}
	if awsKeyRe.MatchString(text) {
		ids = append(ids, "credentials")
	}
	if secretRe.MatchString(text) {
		ids = append(ids, "credentials")
	}
	if githubTokRe.MatchString(text) {
		ids = append(ids, "github_token")
	}
	return ids
}
