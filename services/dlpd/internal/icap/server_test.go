package icap

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const icapBlockPolicy = `
rules:
  - id: R-PCI-001
    enabled: true
    action: block
    channels: [network]
    when: {identifiers: [pci_card, credit_card], min_matches: 1}
    scope:
      protocols: [https]
      external_only: true
`

func repoPolicy(t *testing.T, name string) []byte {
	t.Helper()
	for _, rel := range []string{
		filepath.Join("..", "..", "..", "..", "policies", name),
		filepath.Join("..", "..", "..", "policies", name),
		filepath.Join("..", "..", "policies", name),
	} {
		b, err := os.ReadFile(rel)
		if err == nil {
			return b
		}
	}
	t.Skip("policies dir not found in checkout")
	return nil
}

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
	return readICAPResponse(c)
}

// readICAPResponse reads the full ICAP reply (block responses are split across Write calls in the handler).
func readICAPResponse(c net.Conn) (string, error) {
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			if err == io.EOF {
				return string(out), nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() && len(out) > 0 {
				return string(out), nil
			}
			if len(out) > 0 {
				return string(out), nil
			}
			return "", err
		}
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	}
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
	t.Setenv("DLP_ICAP_ENFORCE", "1")
	pol := repoPolicy(t, "default.yaml")
	addr := startServer(t, pol)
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
