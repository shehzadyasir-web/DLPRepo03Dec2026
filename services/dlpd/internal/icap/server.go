// Package icap implements ICAP REQMOD for network uploads (Phase 2 dlpd).
package icap

import (
	"bufio"
	"bytes"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"dlp.services/dlpd/internal/detect"
	"dlp.services/dlpd/internal/enforce"
)

const (
	istag      = `"dlpd-icap-1"`
	maxHeader  = 64 * 1024
	chunkWin   = 64 * 1024
	defaultMax = 10 * 1024 * 1024
)

// DecideFunc evaluates policy for an HTTP upload observed via REQMOD.
type DecideFunc func(ev enforce.EventAttrs) (action string, ruleIDs []string)

// Server is a TCP ICAP listener.
type Server struct {
	Addr    string
	Policy  []byte
	Decide  DecideFunc
	MaxBody int
}

// ListenAndServe accepts connections until error. PolicyYAML may be empty (allow-all).
func ListenAndServe(addr string, policyYAML []byte) error {
	s := &Server{
		Addr:    addr,
		Policy:  policyYAML,
		Decide:  defaultDecide(policyYAML),
		MaxBody: defaultMax,
	}
	if v := strings.TrimSpace(os.Getenv("DLP_ICAP_MAX_BODY")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.MaxBody = n
		}
	}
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

type icapError struct {
	code int
	text string
}

func (e *icapError) Error() string { return e.text }

func readLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(line) > maxHeader+2 {
		return "", &icapError{400, "Bad Request"}
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func readHeaders(br *bufio.Reader) (string, map[string]string, error) {
	first, err := readLine(br)
	if err != nil {
		return "", nil, err
	}
	h := map[string]string{}
	total := len(first) + 2
	for {
		line, err := readLine(br)
		if err != nil {
			return "", nil, err
		}
		total += len(line) + 2
		if total > maxHeader {
			return "", nil, &icapError{400, "Bad Request"}
		}
		if line == "" {
			return first, h, nil
		}
		k, v, _ := strings.Cut(line, ":")
		h[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
}

func readChunks(br *bufio.Reader, limit int) ([]byte, bool, bool, error) {
	var out []byte
	truncated := false
	for {
		sizeLine, err := readLine(br)
		if err != nil {
			return nil, false, false, err
		}
		sizeS, ext, _ := strings.Cut(sizeLine, ";")
		size, err := strconv.ParseInt(strings.TrimSpace(sizeS), 16, 64)
		if err != nil {
			return nil, false, false, &icapError{400, "Bad Request"}
		}
		if size == 0 {
			if _, err := br.ReadString('\n'); err != nil && err != io.EOF {
				return nil, false, false, err
			}
			return out, strings.Contains(strings.ToLower(ext), "ieof"), truncated, nil
		}
		var buf []byte
		remaining := int(size)
		for remaining > 0 {
			n := remaining
			if n > chunkWin {
				n = chunkWin
			}
			chunk := make([]byte, n)
			got, err := io.ReadFull(br, chunk)
			if err != nil {
				return nil, false, false, err
			}
			remaining -= got
			if truncated {
				continue
			}
			if len(out)+len(buf)+got > limit {
				truncated = true
				buf = nil
				continue
			}
			buf = append(buf, chunk...)
		}
		if _, err := br.ReadString('\n'); err != nil && err != io.EOF {
			return nil, false, false, err
		}
		if !truncated {
			out = append(out, buf...)
		}
	}
}

func parseEncapsulated(v string) map[string]int {
	out := map[string]int{}
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		k, n, ok := strings.Cut(part, "=")
		if !ok || k == "" {
			continue
		}
		if off, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			out[strings.TrimSpace(k)] = off
		}
	}
	return out
}

func readEncapsulated(br *bufio.Reader, enc map[string]int, limit int) (map[string][]byte, []byte, bool, bool, string, error) {
	ordered := make([]struct {
		key string
		off int
	}, 0, len(enc))
	for k, off := range enc {
		ordered = append(ordered, struct {
			key string
			off int
		}{k, off})
	}
	for i := 0; i < len(ordered); i++ {
		for j := i + 1; j < len(ordered); j++ {
			if ordered[j].off < ordered[i].off {
				ordered[i], ordered[j] = ordered[j], ordered[i]
			}
		}
	}
	parts := map[string][]byte{}
	var body []byte
	var ieof, truncated bool
	bodyKey := ""
	for i, item := range ordered {
		key := item.key
		var nxt *int
		if i+1 < len(ordered) {
			nxt = &ordered[i+1].off
		}
		switch key {
		case "req-hdr", "res-hdr":
			n := 0
			if nxt != nil {
				n = *nxt - item.off
			}
			if n > 0 {
				buf := make([]byte, n)
				if _, err := io.ReadFull(br, buf); err != nil {
					return nil, nil, false, false, "", err
				}
				parts[key] = buf
			} else {
				parts[key] = nil
			}
		case "req-body", "res-body", "opt-body":
			var err error
			body, ieof, truncated, err = readChunks(br, limit)
			if err != nil {
				return nil, nil, false, false, "", err
			}
			bodyKey = key
		}
	}
	return parts, body, ieof, truncated, bodyKey, nil
}

func parseHTTPReq(hdr []byte) (method, rawURL, host string, reqHdrs map[string]string) {
	reqHdrs = map[string]string{}
	if len(hdr) == 0 {
		return "POST", "", "", reqHdrs
	}
	s := string(hdr)
	line, rest, _ := strings.Cut(s, "\r\n")
	fields := strings.Fields(line)
	if len(fields) >= 2 && !strings.HasPrefix(fields[0], "HTTP/") {
		method, rawURL = fields[0], fields[1]
	}
	for _, l := range strings.Split(rest, "\r\n") {
		if l == "" {
			break
		}
		k, v, ok := strings.Cut(l, ":")
		if ok {
			reqHdrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	host = reqHdrs["host"]
	if rawURL == "" {
		rawURL = "/reqmod"
		if host != "" {
			rawURL = "https://" + host + rawURL
		}
	} else if !strings.Contains(rawURL, "://") && host != "" {
		rawURL = "https://" + host + rawURL
	}
	return method, rawURL, host, reqHdrs
}

func bodyForInspect(body []byte, reqHdrs map[string]string) []byte {
	ct := strings.ToLower(strings.Split(reqHdrs["content-type"], ";")[0])
	if ct == "application/x-www-form-urlencoded" && strings.ToLower(reqHdrs["content-encoding"]) == "" {
		if dec, err := url.QueryUnescape(string(bytes.ReplaceAll(body, []byte("+"), []byte(" ")))); err == nil {
			return []byte(dec)
		}
	}
	return body
}

func blockPage(incident string) []byte {
	ref := ""
	if incident != "" {
		ref = " Reference: " + incident + "."
	}
	return []byte("<!doctype html><title>Blocked by data protection policy</title>" +
		"<h1>Upload blocked</h1><p>This upload contains data that company policy does not allow to leave the " +
		"organization." + ref + " Contact the IT service desk if this is part of your job.</p>")
}

func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		if !s.one(br, conn) {
			return
		}
	}
}

func (s *Server) one(br *bufio.Reader, conn net.Conn) bool {
	first, h, err := readHeaders(br)
	if err != nil {
		return false
	}
	parts := strings.Fields(first)
	if len(parts) < 1 {
		return false
	}
	method := strings.ToUpper(parts[0])
	switch method {
	case "OPTIONS":
		_, _ = io.WriteString(conn, "ICAP/1.0 200 OK\r\n"+
			"Methods: REQMOD\r\n"+
			"Service: DLP REQMOD\r\n"+
			"Allow: 204\r\n"+
			"Preview: 4096\r\n"+
			"ISTag: "+istag+"\r\n"+
			"Encapsulated: null-body=0\r\n"+
			"Max-Connections: 100\r\n"+
			"\r\n")
		return true
	case "REQMOD":
		// continue
	default:
		_, _ = io.WriteString(conn, "ICAP/1.0 405 Method Not Allowed\r\nEncapsulated: null-body=0\r\n\r\n")
		return true
	}
	enc := parseEncapsulated(h["encapsulated"])
	hdrParts, body, ieof, _, bodyKey, err := readEncapsulated(br, enc, s.MaxBody)
	if err != nil {
		return false
	}
	if bodyKey != "" && h["preview"] != "" && !ieof {
		_, _ = io.WriteString(conn, "ICAP/1.0 100 Continue\r\n\r\n")
		more, _, t2, err := readChunks(br, s.MaxBody-len(body))
		if err != nil {
			return false
		}
		body = append(body, more...)
		_ = t2
	}
	reqHdr := hdrParts["req-hdr"]
	httpMethod, httpURL, _, reqHdrs := parseHTTPReq(reqHdr)
	inspectBody := bodyForInspect(body, reqHdrs)
	findings := detect.Scan(inspectBody)

	var action string
	if len(findings) > 0 {
		ev := enforce.EventAttrs{
			Channel:   "network",
			EventType: "http_upload",
			Attributes: map[string]string{
				"url":    firstNonEmpty(h["x-http-url"], httpURL),
				"method": firstNonEmpty(h["x-http-method"], httpMethod),
			},
		}
		enforce.Enrich(&ev)
		action, _ = s.Decide(ev)
	}

	enforceOn := os.Getenv("DLP_ICAP_ENFORCE") == "1"
	if enforceOn && enforceBlock(action) && len(findings) > 0 {
		page := blockPage("")
		blockHdr := []byte("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n" +
			"Cache-Control: no-store\r\nContent-Length: " + strconv.Itoa(len(page)) + "\r\n\r\n")
		chunked := append(blockHdr, []byte(strings.ToLower(strconv.FormatInt(int64(len(page)), 16))+"\r\n")...)
		chunked = append(chunked, page...)
		chunked = append(chunked, []byte("\r\n0\r\n\r\n")...)
		_, _ = io.WriteString(conn, "ICAP/1.0 200 OK\r\nISTag: "+istag+"\r\n"+
			"Encapsulated: res-hdr=0, res-body="+strconv.Itoa(len(blockHdr))+"\r\n\r\n")
		_, _ = conn.Write(chunked)
		return true
	}
	s.allow(conn, h, hdrParts, body, bodyKey)
	return true
}

func (s *Server) allow(conn net.Conn, h map[string]string, parts map[string][]byte, body []byte, bodyKey string) {
	if strings.Contains(h["allow"], "204") || h["preview"] != "" {
		_, _ = io.WriteString(conn, "ICAP/1.0 204 No Content\r\nISTag: "+istag+"\r\nEncapsulated: null-body=0\r\n\r\n")
		return
	}
	hdr := parts["req-hdr"]
	if bodyKey == "req-body" {
		var chunk []byte
		if len(body) > 0 {
			chunk = append([]byte(strings.ToLower(strconv.FormatInt(int64(len(body)), 16))+"\r\n"), body...)
			chunk = append(chunk, []byte("\r\n")...)
		}
		chunk = append(chunk, []byte("0\r\n\r\n")...)
		_, _ = io.WriteString(conn, "ICAP/1.0 200 OK\r\nISTag: "+istag+"\r\n"+
			"Encapsulated: req-hdr=0, req-body="+strconv.Itoa(len(hdr))+"\r\n\r\n")
		_, _ = conn.Write(append(hdr, chunk...))
		return
	}
	_, _ = io.WriteString(conn, "ICAP/1.0 200 OK\r\nISTag: "+istag+"\r\n"+
		"Encapsulated: req-hdr=0, null-body="+strconv.Itoa(len(hdr))+"\r\n\r\n")
	_, _ = conn.Write(hdr)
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
