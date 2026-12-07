package icap

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const icapBlockPolicy = `
rules:
  - id: R-NET-BLOCK
    enabled: true
    action: block
    channels: [network]
    scope:
      protocols: [https]
`

func startServer(t *testing.T, policy []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	go func() {
		_ = ListenAndServe(addr, policy)
	}()
	time.Sleep(50 * time.Millisecond)
	return addr
}

func reqmodHTTP(addr string, body []byte, allow204 bool) (string, error) {
	httpPart := "POST /upload HTTP/1.1\r\nHost: files.example.net\r\nContent-Type: text/plain\r\n"
	if body != nil {
		httpPart += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	httpPart += "\r\n"
	enc := "req-hdr=0"
	if body != nil {
		enc += ", req-body=" + strconv.Itoa(len(httpPart))
	} else {
		enc += ", null-body=" + strconv.Itoa(len(httpPart))
	}
	hdr := []string{
		"REQMOD icap://127.0.0.1/reqmod ICAP/1.0",
		"Host: 127.0.0.1",
		"Encapsulated: " + enc,
	}
	if allow204 {
		hdr = append(hdr, "Allow: 204")
	}
	msg := strings.Join(hdr, "\r\n") + "\r\n\r\n" + httpPart
	if body != nil {
		msg += strconv.FormatInt(int64(len(body)), 16) + "\r\n" + string(body) + "\r\n0\r\n\r\n"
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	if _, err := c.Write([]byte(msg)); err != nil {
		return "", err
	}
	buf := make([]byte, 8192)
	n, err := c.Read(buf)
	return string(buf[:n]), err
}

func TestREQMODAllowsWhenMonitor(t *testing.T) {
	addr := startServer(t, []byte(icapBlockPolicy))
	resp, err := reqmodHTTP(addr, []byte("test PAN 4111111111111111"), true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp, "204") {
		t.Fatalf("expected 204 monitor allow, got %q", resp)
	}
}

func TestREQMODAllowsWithoutPANEvenEnforce(t *testing.T) {
	t.Setenv("DLP_ICAP_ENFORCE", "1")
	addr := startServer(t, []byte(icapBlockPolicy))
	resp, err := reqmodHTTP(addr, []byte("benign payload"), true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp, "204") {
		t.Fatalf("expected allow without PAN, got %q", resp)
	}
}

func TestREQMODBlocksPANWhenEnforce(t *testing.T) {
	os.Setenv("DLP_ICAP_ENFORCE", "1")
	t.Cleanup(func() { os.Unsetenv("DLP_ICAP_ENFORCE") })
	addr := startServer(t, []byte(icapBlockPolicy))
	resp, err := reqmodHTTP(addr, []byte("card 4111111111111111"), true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp, "403") && !strings.Contains(resp, "Blocked by data protection") {
		t.Fatalf("expected block page, got %q", resp)
	}
}

func TestOPTIONS(t *testing.T) {
	addr := startServer(t, nil)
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
	if !strings.Contains(string(buf[:n]), "REQMOD") {
		t.Fatalf("options missing REQMOD: %q", string(buf[:n]))
	}
}
