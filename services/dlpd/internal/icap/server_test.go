package icap

import (
	"net"
	"testing"
	"time"
)

const icapPolicy = `
rules:
  - id: R-NET-BLOCK
    enabled: true
    action: block
    channels: [network]
    scope:
      protocols: [https]
`

func TestREQMODAllowsWhenMonitor(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	go func() {
		_ = ListenAndServe(addr, []byte(icapPolicy))
	}()
	time.Sleep(50 * time.Millisecond)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := "REQMOD icap://dlp/reqmod ICAP/1.0\r\n" +
		"Host: upload.example\r\n" +
		"X-HTTP-Method: POST\r\n" +
		"X-HTTP-URL: https://upload.example/post\r\n" +
		"Encapsulated: req-hdr=0, null-body=44\r\n" +
		"\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	resp := string(buf[:n])
	if !contains(resp, "204") {
		t.Fatalf("expected 204 monitor allow, got %q", resp)
	}
}

func TestOPTIONS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	go func() {
		_ = ListenAndServe(addr, nil)
	}()
	time.Sleep(50 * time.Millisecond)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("OPTIONS icap://dlp/reqmod ICAP/1.0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, _ := c.Read(buf)
	if !contains(string(buf[:n]), "REQMOD") {
		t.Fatalf("options missing REQMOD: %q", string(buf[:n]))
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		(len(s) > 0 && (stringIndex(s, sub) >= 0)))
}

func stringIndex(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}