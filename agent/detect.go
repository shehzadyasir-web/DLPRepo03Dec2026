package main

// Local content detectors: a Go port of dlp/detectors.py, used when the agent must decide on the PC
// (browser / AI pre-submit checks, and offline enforcement). The server remains the authority when
// reachable; tests/test_agent.py checks that both implementations agree on the shared corpus.

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type brand struct {
	name    string
	ranges  [][2]int
	lengths map[int]bool
}

func lens(n ...int) map[int]bool {
	m := map[int]bool{}
	for _, x := range n {
		m[x] = true
	}
	return m
}

var brands = []brand{
	{"visa", [][2]int{{4, 4}}, lens(13, 16, 19)},
	{"mastercard", [][2]int{{51, 55}, {2221, 2720}}, lens(16)},
	{"amex", [][2]int{{34, 34}, {37, 37}}, lens(15)},
	{"discover", [][2]int{{6011, 6011}, {644, 649}, {65, 65}, {622126, 622925}}, lens(16, 17, 18, 19)},
	{"jcb", [][2]int{{3528, 3589}}, lens(16, 17, 18, 19)},
	{"diners", [][2]int{{300, 305}, {36, 36}, {38, 39}}, lens(14, 15, 16, 17, 18, 19)},
	{"unionpay", [][2]int{{62, 62}, {81, 81}}, lens(16, 17, 18, 19)},
	{"maestro", [][2]int{{50, 50}, {56, 58}, {6304, 6304}, {6759, 6759}, {6761, 6763}}, lens(13, 14, 15, 16, 17, 18, 19)},
}

func cardBrand(d string) string {
	for _, b := range brands {
		if !b.lengths[len(d)] {
			continue
		}
		for _, r := range b.ranges {
			n := len(strconv.Itoa(r[0]))
			if len(d) < n {
				continue
			}
			v, _ := strconv.Atoi(d[:n])
			if r[0] <= v && v <= r[1] {
				return b.name
			}
		}
	}
	return ""
}

func luhnOK(d string) bool {
	total, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		x := int(d[i] - '0')
		if alt {
			x *= 2
			if x > 9 {
				x -= 9
			}
		}
		total += x
		alt = !alt
	}
	return total%10 == 0
}

var (
	ccCand     = regexp.MustCompile(`(?:\d[ -]?){13,19}`)
	ccSplit    = regexp.MustCompile(`[ -]`)
	ccGroupsOK = map[string]bool{"4,4,4,4": true, "4,6,5": true, "4,6,4": true, "4,4,4,4,3": true, "4,4,4,1": true, "4,4,4,2": true, "4,4,4,3": true}
)

func isDigitOrDash(b byte) bool { return (b >= '0' && b <= '9') || b == '-' }

// cardStartOK mirrors Python's (?<!\d)(?<!\d[ -]): a letter-hyphen ("Visa-4111…") is still a card,
// a digit-hyphen or digit-space is the middle of a longer number.
func cardStartOK(text string, s int) bool {
	if s > 0 && text[s-1] >= '0' && text[s-1] <= '9' {
		return false
	}
	if s >= 2 && (text[s-1] == '-' || text[s-1] == ' ') && text[s-2] >= '0' && text[s-2] <= '9' {
		return false
	}
	return true
}

// A number labelled as an order / invoice / tracking / reference / account number right before it is not a card,
// unless card words are nearby (mirror of dlp/detectors.py _labelled_not_card; parity-tested).
var (
	panLabelBefore = regexp.MustCompile(`(?i)\b(?:order|invoice|inv|tracking|reference|ref|po|purchase\s+order|transaction|txn|imei|serial|account|acct|customer|policy|ticket|case|booking|confirmation|shipment|awb|waybill)\b(?:\s*(?:no\.?|number|nr|num|id|#))?[\s:#.=-]{0,4}$`)
	panCardWords   = regexp.MustCompile(`(?i)\b(?:cards?|credit|debit|visa|mastercard|amex|american\s+express|discover|jcb|maestro|unionpay|diners|pan|cvv2?|cvc2?|expir\w*|exp)\b`)
)

func previousCharacters(text string, end, count int) int {
	for count > 0 && end > 0 {
		_, size := utf8.DecodeLastRuneInString(text[:end])
		end -= size
		count--
	}
	return end
}

func labelledNotCard(text string, s, e int) bool {
	lo := previousCharacters(text, s, 32)
	if !panLabelBefore.MatchString(text[lo:s]) {
		return false
	}
	lo = previousCharacters(text, lo, 32)
	hi := e
	for i := 0; i < 48 && hi < len(text); i++ {
		_, size := utf8.DecodeRuneInString(text[hi:])
		hi += size
	}
	return !panCardWords.MatchString(text[lo:hi])
}

func detectCreditCard(text string) []string {
	var out []string
	for _, loc := range ccCand.FindAllStringIndex(text, -1) {
		s, e := loc[0], loc[1]
		// python: (?<!\d)(?<!\d[ -]) ... (?![\d-]) - emulate the look-arounds (RE2 has none)
		if !cardStartOK(text, s) {
			continue
		}
		m := text[s:e]
		if e < len(text) && isDigitOrDash(text[e]) {
			// the greedy match may end in a separator; python backtracks - trim and re-check
			m = strings.TrimRight(m, " -")
			if s+len(m) < len(text) && isDigitOrDash(text[s+len(m)]) {
				continue
			}
		}
		parts := ccSplit.Split(strings.Trim(m, " -"), -1)
		if len(parts) > 1 {
			var g []string
			for _, p := range parts {
				g = append(g, strconv.Itoa(len(p)))
			}
			if !ccGroupsOK[strings.Join(g, ",")] {
				continue
			}
		}
		d := ccSplit.ReplaceAllString(m, "")
		if len(d) >= 13 && len(d) <= 19 && cardBrand(d) != "" && luhnOK(d) && distinct(d) > 1 &&
			!labelledNotCard(text, s, s+len(m)) {
			out = append(out, d)
		}
	}
	return out
}

func distinct(s string) int {
	m := map[rune]bool{}
	for _, r := range s {
		m[r] = true
	}
	return len(m)
}

var ibanRe = regexp.MustCompile(`(?i)\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`)

// IBAN length per country (SWIFT IBAN registry); mirror of dlp/detectors.py IBAN_LENGTHS.
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BI": 27, "BR": 29,
	"BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28, "EE": 20, "EG": 29,
	"ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28,
	"HN": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
	"LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19,
	"MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23, "PK": 24, "PL": 28, "PS": 29,
	"PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24,
	"SM": 27, "SO": 23, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
	"YE": 30,
}

func ibanOK(s string) bool {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if len(s) < 15 || len(s) > 34 || ibanLengths[s[:2]] != len(s) {
		return false
	}
	s = s[4:] + s[:4]
	var num strings.Builder
	for _, c := range s {
		v, err := strconv.ParseInt(string(c), 36, 64)
		if err != nil {
			return false
		}
		num.WriteString(strconv.FormatInt(v, 10))
	}
	n, ok := new(big.Int).SetString(num.String(), 10)
	return ok && new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

func detectIBAN(t string) []string {
	var out []string
	for _, m := range ibanRe.FindAllString(t, -1) {
		if ibanOK(m) {
			out = append(out, strings.ReplaceAll(m, " ", ""))
		}
	}
	return out
}

var ssnRe = regexp.MustCompile(`\b(\d{3})-(\d{2})-(\d{4})\b`)

func detectSSN(t string) []string {
	var out []string
	for _, m := range ssnRe.FindAllStringSubmatch(t, -1) {
		a, g, s := m[1], m[2], m[3]
		if a == "000" || a == "666" || a[0] == '9' || g == "00" || s == "0000" {
			continue
		}
		out = append(out, m[0])
	}
	return out
}

var cnicRe = regexp.MustCompile(`\b([1-7]\d{4})-(\d{7})-(\d)\b`)

func detectCNIC(t string) []string { return cnicRe.FindAllString(t, -1) }

var mykadRe = regexp.MustCompile(`\b(\d{2})(\d{2})(\d{2})-(\d{2})-(\d{4})\b`)
var mykadCompactRe = regexp.MustCompile(`\b(\d{2})(\d{2})(\d{2})(\d{2})(\d{4})\b`)

func mykadPB(n int) bool {
	return (n >= 1 && n <= 16) || (n >= 21 && n <= 68) || n == 71 || n == 72 || (n >= 74 && n <= 79) || (n >= 82 && n <= 99)
}

func mykadValid(yy, mm, dd, pb int) bool {
	if !mykadPB(pb) {
		return false
	}
	for _, c := range []int{1900, 2000} {
		d := time.Date(c+yy, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
		if d.Month() == time.Month(mm) && d.Day() == dd && mm >= 1 && mm <= 12 {
			return true
		}
	}
	return false
}

func detectMyKad(t string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, m := range mykadRe.FindAllStringSubmatch(t, -1) {
		yy, _ := strconv.Atoi(m[1])
		mm, _ := strconv.Atoi(m[2])
		dd, _ := strconv.Atoi(m[3])
		pb, _ := strconv.Atoi(m[4])
		if mykadValid(yy, mm, dd, pb) {
			add(m[0])
		}
	}
	for _, m := range mykadCompactRe.FindAllStringSubmatch(t, -1) {
		yy, _ := strconv.Atoi(m[1])
		mm, _ := strconv.Atoi(m[2])
		dd, _ := strconv.Atoi(m[3])
		pb, _ := strconv.Atoi(m[4])
		if mykadValid(yy, mm, dd, pb) {
			add(m[1] + m[2] + m[3] + "-" + m[4] + "-" + m[5])
		}
	}
	return out
}

var emailRe = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)

func detectEmail(t string) []string { return emailRe.FindAllString(t, -1) }

var (
	track1 = regexp.MustCompile(`%?B(\d{13,19})\^[A-Z0-9 /.'-]{2,26}\^(\d{4})(\d{3})`)
	track2 = regexp.MustCompile(`;?(\d{13,19})=(\d{4})(\d{3})\d*\??`)
	cvvRe  = regexp.MustCompile(`(?i)\b(?:cvv2?|cvc2?|cid|cav2|csc|security\s+code|card\s+verification(?:\s+(?:value|code))?)\b\W{0,5}(?:is\W{0,3})?(\d{3,4})\b`)
	pinRe  = regexp.MustCompile(`(?i)\bpin(?:\s*block)?\b\W{0,5}(?:is\W{0,3})?([0-9A-F]{16}|\d{4,6})\b`)
)

func validPAN(d string) bool { return len(d) >= 13 && len(d) <= 19 && cardBrand(d) != "" && luhnOK(d) }

func detectTrack(t string) []string {
	var out []string
	for _, m := range track1.FindAllStringSubmatch(t, -1) {
		if validPAN(m[1]) {
			out = append(out, m[0])
		}
	}
	for _, loc := range track2.FindAllStringSubmatchIndex(t, -1) {
		s := loc[0]
		if t[s] != ';' && s > 0 && t[s-1] >= '0' && t[s-1] <= '9' { // (?<!\d)
			continue
		}
		if validPAN(t[loc[2]:loc[3]]) {
			out = append(out, t[loc[0]:loc[1]])
		}
	}
	return out
}

var githubTokenRe = regexp.MustCompile(`\b(?:gh[psour]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{80,})\b`)

func detectGitHubToken(t string) []string { return githubTokenRe.FindAllString(t, -1) }

func hasPAN(t string) bool { return len(detectCreditCard(t)) > 0 || len(detectTrack(t)) > 0 }

func detectCVV(t string) []string {
	if !hasPAN(t) {
		return nil
	}
	return cvvRe.FindAllString(t, -1)
}

func detectPIN(t string) []string {
	if !hasPAN(t) {
		return nil
	}
	return pinRe.FindAllString(t, -1)
}

var (
	awsKey       = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	pemRe        = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----`)
	jwtRe        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	secretAsgn   = regexp.MustCompile(`(?i)\b(?:[a-z0-9]+[_.-])*(password|passwd|pwd|secret|api[_-]?key|client[_-]?secret|token)\b\s*[:=]\s*['"]?([^\s'"]{8,})`)
	placeholder  = regexp.MustCompile(`^(?:<[^>]*>[.,;:]?|\$\{[^}]*\}[.,;:]?|\{\{[^}]*\}\}[.,;:]?|%\(?\w+\)?s?)$`)
	placeholders = map[string]bool{"changeme": true, "password": true, "xxxxxxxx": true, "<redacted>": true, "********": true, "example1": true, "your_api_key_here": true}
)

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	f := map[rune]float64{}
	n := 0.0
	for _, r := range s {
		f[r]++
		n++
	}
	e := 0.0
	for _, c := range f {
		p := c / n
		e -= p * math.Log2(p)
	}
	return e
}

func detectCredentials(t string) []string {
	out := append(append(awsKey.FindAllString(t, -1), pemRe.FindAllString(t, -1)...), jwtRe.FindAllString(t, -1)...)
	for _, m := range secretAsgn.FindAllStringSubmatch(t, -1) {
		raw := m[2]
		if placeholder.MatchString(raw) {
			continue
		}
		v := strings.TrimRight(raw, ".,;:)]}")
		if placeholders[strings.ToLower(v)] || strings.Trim(v, "*xX") == "" {
			continue
		}
		if entropy(v) >= 3.0 {
			out = append(out, m[1]+"="+v)
		}
	}
	return out
}

var builtin = map[string]func(string) []string{
	"credit_card": detectCreditCard, "iban": detectIBAN, "us_ssn": detectSSN, "my_mykad": detectMyKad,
	"github_token":  detectGitHubToken,
	"crypto_wallet": detectCryptoWallet,
	"pk_cnic":       detectCNIC, "email_address": detectEmail, "credentials": detectCredentials,
	"track_data": detectTrack, "card_verification": detectCVV, "pin_data": detectPIN,
}

// ---------------------------------------------------------------------------- keywords and EDM
func keywordDetector(words []string) func(string) []string {
	var res []*regexp.Regexp
	for _, w := range words {
		res = append(res, regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(w)+`\b`))
	}
	return func(t string) []string {
		var out []string
		for _, r := range res {
			out = append(out, r.FindAllString(t, -1)...)
		}
		return out
	}
}

var edmToken = regexp.MustCompile(`[A-Za-z0-9-]{6,40}`)
var edmNorm = regexp.MustCompile(`[\s-]`)

func edmNormalize(v string) string { return strings.ToUpper(edmNorm.ReplaceAllString(v, "")) }

const docChunkSize = 4096
const docChunkStep = 512

func docChunkHashes(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	if len(data) <= docChunkSize {
		h := sha256.Sum256(data)
		return []string{hex.EncodeToString(h[:])}
	}
	seen := map[string]bool{}
	var out []string
	end := len(data) - docChunkSize + 1
	if end < 1 {
		end = 1
	}
	for i := 0; i < end; i += docChunkStep {
		slice := data[i : i+docChunkSize]
		h := sha256.Sum256(slice)
		hs := hex.EncodeToString(h[:])
		if !seen[hs] {
			seen[hs] = true
			out = append(out, hs)
		}
	}
	return out
}

func docPartialHits(text string, chunkSet map[string]bool) int {
	raw := []byte(text)
	hits := 0
	for _, h := range docChunkHashes(raw) {
		if chunkSet[h] {
			hits++
		}
	}
	return hits
}

func docFingerprintMatch(text string, chunks []string) bool {
	if text == "" || len(chunks) == 0 {
		return false
	}
	set := map[string]bool{}
	for _, c := range chunks {
		set[c] = true
	}
	hits := docPartialHits(text, set)
	min := 2
	if len(chunks) < min {
		min = 1
	}
	return hits >= min
}

func edmDetector(salt string, hashes []string) func(string) []string {
	set := map[string]bool{}
	for _, h := range hashes {
		set[h] = true
	}
	return func(t string) []string {
		var out []string
		for _, tok := range edmToken.FindAllString(t, -1) {
			h := sha256.Sum256([]byte(salt + edmNormalize(tok)))
			if set[hex.EncodeToString(h[:])] {
				out = append(out, tok)
			}
		}
		return out
	}
}

// ---------------------------------------------------------------------------- identity documents and classifiers
var mrz2 = regexp.MustCompile(`(?m)^([A-Z0-9<]{9})(\d)([A-Z<]{3})(\d{6})(\d)([MF<X])(\d{6})(\d)([A-Z0-9<]{14})([0-9<])(\d)\s*$`)

func mrzCheck(s string) int {
	w := []int{7, 3, 1}
	t := 0
	for i, c := range s {
		v := 0
		switch {
		case c == '<':
		case c >= '0' && c <= '9':
			v = int(c - '0')
		default:
			v = int(c) - 55
		}
		t += v * w[i%3]
	}
	return t % 10
}

func detectMRZ(t string) []string {
	var out []string
	for _, m := range mrz2.FindAllStringSubmatch(strings.ReplaceAll(t, "\r", ""), -1) {
		num, c1, dob, c2, exp, c3, pers, c4, c5 := m[1], m[2], m[4], m[5], m[7], m[8], m[9], m[10], m[11]
		d := func(s string) int { return int(s[0] - '0') }
		if mrzCheck(num) != d(c1) || mrzCheck(dob) != d(c2) || mrzCheck(exp) != d(c3) {
			continue
		}
		if c4 != "<" && mrzCheck(pers) != d(c4) {
			continue
		}
		if mrzCheck(num+c1+dob+c2+exp+c3+pers+c4) != d(c5) {
			continue
		}
		out = append(out, strings.TrimRight(num, "<"))
	}
	return out
}

var codeLine = regexp.MustCompile(`(?m)^\s*(?:def \w+\(|class \w+[(:]|import \w|from [\w.]+ import |#include\s*[<"]|package \w+;?|func \w+\(|` +
	`(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\]]+\s+\w+\(|(?:const|let|var)\s+\w+\s*=|` +
	`function\s+\w+\s*\(|return\b.*;?$|if\s*\(.*\)\s*\{|for\s*\(.*\)\s*\{|\}\s*else\s*\{|` +
	`SELECT\s.+\sFROM\s|CREATE\s+TABLE\s|#!\s*/usr/bin/|using System;|namespace \w+)`)

func detectSourceCode(t string) []string {
	n := 0
	for _, l := range strings.Split(t, "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	var hits []string
	for _, m := range codeLine.FindAllString(t, -1) {
		s := strings.TrimSpace(m)
		if len(s) > 60 {
			s = s[:60]
		}
		hits = append(hits, s)
	}
	if n > 0 && len(hits) >= 5 && float64(len(hits))/float64(n) >= 0.2 {
		return hits
	}
	return nil
}

var (
	payWords = regexp.MustCompile(`(?i)\b(basic\s+(?:pay|salary)|gross\s+(?:pay|salary)|net\s+(?:pay|salary)|salary|` +
		`allowance|overtime|income\s+tax|withholding|eobi|provident\s+fund|payroll|pay\s*slip|deductions?|bonus)\b`)
	amountRe = regexp.MustCompile(`(?i)(?:\b(?:pkr|rs\.?|usd|myr|rm|\$|eur)\s?)?\b\d{1,3}(?:,\d{3})+(?:\.\d{2})?\b|\b\d{4,7}\.\d{2}\b`)
	empID    = regexp.MustCompile(`(?i)\b(?:emp(?:loyee)?\s*(?:id|no|#)|staff\s*(?:id|no))\b|\bE\d{3,6}\b`)
)

func detectPayroll(t string) []string {
	if len(payWords.FindAllString(t, -1)) < 2 {
		return nil
	}
	var out []string
	for _, l := range strings.Split(t, "\n") {
		if amountRe.MatchString(l) && (payWords.MatchString(l) || empID.MatchString(l)) {
			out = append(out, truncate(strings.TrimSpace(l), 80))
		}
	}
	return out
}

var (
	phoneRe = regexp.MustCompile(`(?:^|[^\d])(?:\+?\d{1,3}[ -]?)?\(?\d{2,4}\)?[ -]?\d{3,4}[ -]?\d{3,4}(?:$|[^\d])`)
	dobRe   = regexp.MustCompile(`\b(?:19|20)\d{2}-\d{2}-\d{2}\b|\b\d{2}/\d{2}/(?:19|20)\d{2}\b`)
)

func detectCustomerRecords(t string) []string {
	var out []string
	b := func(x bool) int {
		if x {
			return 1
		}
		return 0
	}
	for _, l := range strings.Split(t, "\n") {
		if len(l) > 2000 {
			continue
		}
		k := b(emailRe.MatchString(l)) + b(phoneRe.MatchString(l)) +
			b(cnicRe.MatchString(l) || ssnRe.MatchString(l) || mykadRe.MatchString(l)) + b(dobRe.MatchString(l))
		if k >= 2 {
			out = append(out, truncate(strings.TrimSpace(l), 80))
		}
	}
	return out
}

func init() {
	builtin["passport_mrz"] = detectMRZ
	builtin["source_code"] = detectSourceCode
	builtin["payroll"] = detectPayroll
	builtin["customer_records"] = detectCustomerRecords
}
