package main

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

const testPAN = "4111 1111 1111 1111"

func TestLegacyRTF(t *testing.T) {
	rtf := `{\\rtf1 plain card ` + testPAN + `}`
	tex, enc, why := legacyExtract("a.rtf", ".rtf", []byte(rtf))
	if enc || why != "" || !strings.Contains(tex, "4111") {
		t.Fatalf("rtf: enc=%v why=%q tex=%q", enc, why, tex)
	}
}

func TestLegacyOLE(t *testing.T) {
	data := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0, 0, 0, 0}, []byte("payload "+testPAN+" end")...)
	tex, enc, _ := legacyExtract("a.doc", ".doc", data)
	if enc || !strings.Contains(tex, "4111") {
		t.Fatalf("ole: enc=%v tex=%q", enc, tex)
	}
}

func TestLegacyODF(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("content.xml")
	_, _ = w.Write([]byte(`<text:p>pan ` + testPAN + `</text:p>`))
	_ = zw.Close()
	tex, enc, why := legacyExtract("a.odt", ".odt", buf.Bytes())
	if enc || why != "" || !strings.Contains(tex, testPAN) {
		t.Fatalf("odf: enc=%v why=%q tex=%q", enc, why, tex)
	}
}

func TestLegacyEML(t *testing.T) {
	eml := []byte("Subject: test\r\n\r\nCard " + testPAN + "\r\n")
	tex, enc, why := legacyExtract("a.eml", ".eml", eml)
	if enc || why != "" || !strings.Contains(tex, testPAN) {
		t.Fatalf("eml: enc=%v why=%q tex=%q", enc, why, tex)
	}
}

func TestLegacyPANInExtractBytes(t *testing.T) {
	rtf := `{\\rtf1 ` + testPAN + `}`
	text, enc, _, why := extractBytes("x.rtf", ".rtf", []byte(rtf), 0)
	if enc || why != "" || !strings.Contains(text, "4111") {
		t.Fatalf("extractBytes rtf: enc=%v why=%q text=%q", enc, why, text)
	}
}
