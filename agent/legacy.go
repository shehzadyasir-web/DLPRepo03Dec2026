package main

import (
	"archive/zip"
	"bytes"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf16"
)

var legacyExt = map[string]string{
	".doc": "ole", ".xls": "ole", ".ppt": "ole",
	".rtf": "rtf",
	".odt": "odf", ".ods": "odf", ".odp": "odf",
	".eml": "eml", ".msg": "ole",
}

func legacyExtract(name, ext string, data []byte) (string, bool, string) {
	ext = strings.ToLower(ext)
	kind, ok := legacyExt[ext]
	if !ok {
		return "", false, ""
	}
	if len(data) > 5<<20 {
		return "", false, "legacy document larger than extraction limit"
	}
	switch kind {
	case "rtf":
		return rtfText(data), false, ""
	case "odf":
		t, err := odfText(data)
		if err != nil {
			return "", false, err.Error()
		}
		return t, false, ""
	case "eml":
		t, err := emlText(data)
		if err != nil {
			return "", false, err.Error()
		}
		return t, false, ""
	case "ole":
		if bytes.Contains(data, []byte("Encry")) || bytes.Contains(data, []byte("encryption")) {
			return "", true, ""
		}
		return oleScrapeText(data), false, ""
	}
	return "", false, ""
}

var rtfCtrl = regexp.MustCompile(`\\[a-z]+-?\d* ?|{|}|\\'[0-9a-fA-F]{2}`)

func rtfText(data []byte) string {
	s := string(data)
	if i := strings.Index(s, "\\rtf"); i > 0 {
		s = s[i:]
	}
	s = rtfCtrl.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

func odfText(data []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, "content.xml") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		b, _ := readAllLimit(rc, 2<<20)
		rc.Close()
		sb.WriteString(xmlTagText([]byte(b)))
	}
	return sb.String(), nil
}

func xmlTagText(b []byte) string {
	s := string(b)
	s = regexp.MustCompile(`<[^>]+>`).ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(s), " ")
}

func emlText(data []byte) (string, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	body, _ := readAllLimit(msg.Body, 1<<20)
	return msg.Header.Get("Subject") + "\n" + body, nil
}

func oleScrapeText(data []byte) string {
	if !bytes.HasPrefix(data, []byte{0xD0, 0xCF, 0x11, 0xE0}) {
		return scrapeASCII(data)
	}
	u := utf16LEStrings(data)
	return scrapeASCII(data) + "\n" + u
}

func utf16LEStrings(data []byte) string {
	var runes []uint16
	var out strings.Builder
	for i := 0; i+1 < len(data); i += 2 {
		r := uint16(data[i]) | uint16(data[i+1])<<8
		if r >= 32 && r < 0xd800 {
			runes = append(runes, r)
			if len(runes) > 500 {
				if s := string(utf16.Decode(runes)); strings.ContainsAny(s, "0123456789") {
					out.WriteString(s)
					out.WriteByte('\n')
				}
				runes = runes[:0]
			}
		}
	}
	if len(runes) > 0 {
		out.WriteString(string(utf16.Decode(runes)))
	}
	return out.String()
}

func scrapeASCII(data []byte) string {
	var sb strings.Builder
	cur := make([]byte, 0, 128)
	flush := func() {
		if len(cur) >= 6 {
			sb.Write(cur)
			sb.WriteByte('\n')
		}
		cur = cur[:0]
	}
	for _, c := range data {
		if c >= 32 && c < 127 {
			cur = append(cur, c)
		} else {
			flush()
		}
	}
	flush()
	return sb.String()
}

func readAllLimit(r interface{ Read([]byte) (int, error) }, n int) (string, error) {
	lim := n
	if lim > 64<<10 {
		lim = 64 << 10
	}
	buf := make([]byte, 0, lim)
	for len(buf) < n {
		chunk := make([]byte, 4096)
		k, err := r.Read(chunk)
		buf = append(buf, chunk[:k]...)
		if err != nil {
			break
		}
	}
	return string(buf), nil
}
