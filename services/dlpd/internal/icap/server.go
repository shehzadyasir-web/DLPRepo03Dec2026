// Package icap implements a minimal ICAP REQMOD listener for network uploads (Phase 2 dlpd).
package icap

import (
	"bufio"
	"io"
	"log"
	"net"
	"os"
	"strings"

	"dlp.services/dlpd/internal/enforce"
)

const istag = `"dlpd-icap-1"`

// DecideFunc evaluates policy for an HTTP upload observed via REQMOD.
type DecideFunc func(ev enforce.EventAttrs) (action string, ruleIDs []string)

// Server is a TCP ICAP listener.
type Server struct {
	Addr   string
	Policy []byte
	Decide DecideFunc
}

// ListenAndServe accepts connections until error. PolicyYAML may be empty (allow-all).
func ListenAndServe(addr string, policyYAML []byte) error {
	s := &Server{Addr: addr, Policy: policyYAML, Decide: defaultDecide(policyYAML)}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("icap: listening on %s", addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.serve(c)
	}
}

func defaultDecide(policy []byte) DecideFunc {
	return func(ev enforce.EventAttrs) (string, []string) {
		return enforce.Decide(policy, ev)
	}
}

func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) < 3 {
		return
	}
	method, uri := parts[0], parts[1]
	if strings.EqualFold(method, "OPTIONS") {
		_, _ = io.WriteString(conn, "ICAP/1.0 200 OK\r\n"+
			"Methods: REQMOD\r\n"+
			"Service: DLP REQMOD\r\n"+
			"ISTag: "+istag+"\r\n"+
			"Encapsulated: null-body=0\r\n"+
			"Max-Connections: 100\r\n"+
			"\r\n")
		return
	}
	if !strings.EqualFold(method, "REQMOD") {
		_, _ = io.WriteString(conn, "ICAP/1.0 405 Method not allowed for service\r\n\r\n")
		return
	}
	_ = uri
	host, url, encMethod := "", "", "POST"
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			return
		}
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		kl := strings.ToLower(h)
		if strings.HasPrefix(kl, "host:") {
			host = strings.TrimSpace(h[5:])
		}
		if strings.HasPrefix(kl, "x-http-url:") {
			url = strings.TrimSpace(h[11:])
		}
		if strings.HasPrefix(kl, "x-http-method:") {
			encMethod = strings.TrimSpace(h[14:])
		}
	}
	ev := enforce.EventAttrs{
		Channel:   "network",
		EventType: "http_upload",
		Protocol:  "https",
		Attributes: map[string]string{
			"url":    firstNonEmpty(url, host),
			"method": encMethod,
		},
	}
	action, _ := s.Decide(ev)
	if enforceBlock(action) && os.Getenv("DLP_ICAP_ENFORCE") == "1" {
		_, _ = io.WriteString(conn, "ICAP/1.0 200 OK\r\n"+
			"ISTag: "+istag+"\r\n"+
			"Encapsulated: res-hdr=0, res-body=0\r\n"+
			"\r\n"+
			"HTTP/1.1 403 Forbidden\r\n"+
			"Content-Type: text/plain\r\n"+
			"Content-Length: 12\r\n"+
			"\r\n"+
			"Blocked by DLP")
		return
	}
	_, _ = io.WriteString(conn, "ICAP/1.0 204 No Content\r\n"+
		"ISTag: "+istag+"\r\n"+
		"Encapsulated: null-body=0\r\n"+
		"\r\n")
}

func enforceBlock(action string) bool {
	switch strings.ToLower(action) {
	case "block", "quarantine":
		return true
	default:
		return false
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}