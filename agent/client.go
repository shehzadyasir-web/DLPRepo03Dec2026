package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type RemoteCommand struct {
	ID               int64          `json:"id"`
	Kind             string         `json:"kind"`
	Payload          map[string]any `json:"payload"`
	ServerAllowHosts []string       `json:"server_allow_hosts"`
}

type ServerConfig struct {
	EndpointMode          string           `json:"endpoint_mode"`
	FailureMode           string           `json:"failure_mode"`
	ApprovedDevices       []ApprovedDevice `json:"approved_devices"`
	Commands              []RemoteCommand  `json:"commands"`
	HeartbeatSeconds      int              `json:"heartbeat_seconds"`
	MaxContentBytes       int64            `json:"max_content_bytes"`
	UninstallPublicKey    string           `json:"uninstall_public_key"`
	ServerTime            string           `json:"server_time"`
	PolicyVersion         any              `json:"policy_version"`
	PolicySerial          int64            `json:"policy_serial"`
	UpdateSerial          int64            `json:"update_serial"`
	ScreenshotOnViolation bool             `json:"screenshot_on_violation"`
	ScreenshotMaxBytes    int64            `json:"screenshot_max_bytes"`
}

type ApprovedDevice struct {
	VID    string   `json:"vid"`
	PID    string   `json:"pid"`
	Serial string   `json:"serial"`
	Users  []string `json:"users"`
}

type Decision struct {
	NativeID        string   `json:"native_id"`
	EventType       string   `json:"event_type"`
	Action          string   `json:"action"`
	EffectiveAction string   `json:"effective_action"`
	Mode            string   `json:"mode"`
	Rules           []string `json:"rules"`
	Incident        string   `json:"incident"`
}

type IngestResult struct {
	Status    string     `json:"status"`
	Buffered  int        `json:"buffered"`
	Decisions []Decision `json:"decisions"`
}

type Client struct {
	base  string
	token string
	http  *http.Client
}

func newClient(c *Config) (*Client, error) {
	tok, err := c.Token()
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt agent credential: %w", err)
	}
	return newClientWithToken(c, tok)
}

func newClientWithToken(c *Config, tok string) (*Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.InsecureSkipTLS && c.Dev} //nolint:gosec
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file contains no certificates")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: tr}
	if c.ClientCertPEM != "" || c.ClientKeyProtected != "" {
		if !strings.HasPrefix(c.ServerURL, "https://") || c.InsecureSkipTLS {
			return nil, errors.New("device mTLS requires verified HTTPS")
		}
		cert, err := deviceKeyPair(c.ClientCertPEM, c.ClientKeyProtected)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
		client.Transport = freshTransport{tr}
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &Client{base: strings.TrimRight(c.ServerURL, "/"), token: tok, http: client}, nil
}

func (c *Client) post(path, ctype string, body []byte, out any) error {
	return c.postContext(context.Background(), path, ctype, body, out)
}

func (c *Client) postContext(ctx context.Context, path, ctype string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, "POST", c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "dlp-agent/"+Version)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != 200 {
		return &httpError{resp.StatusCode, strings.TrimSpace(string(b))}
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

type httpError struct {
	Code int
	Body string
}

func (e *httpError) Error() string { return fmt.Sprintf("server returned HTTP %d", e.Code) }

// Only data rejection permits isolating a single item from the pending queue.
func invalidEvent(err error) bool {
	var he *httpError
	return errors.As(err, &he) && (he.Code == 400 || he.Code == 413 || he.Code == 422)
}

func (c *Client) Heartbeat(ctx context.Context, hb map[string]any) (*ServerConfig, error) {
	b, _ := json.Marshal(hb)
	var sc ServerConfig
	return &sc, c.postContext(ctx, "/api/agent/heartbeat", "application/json", b, &sc)
}

// enroll exchanges a one-time/limited enrollment token for a per-device credential (no bearer needed).
func enroll(cfg *Config, token string, body map[string]any) (map[string]any, error) {
	tmp := *cfg
	tmp.TokenProtected = ""
	c, err := newClientWithToken(&tmp, "")
	if err != nil {
		return nil, err
	}
	body["enrollment_token"] = token
	b, _ := json.Marshal(body)
	var out map[string]any
	if err := c.post("/api/agent/enroll", "application/json", b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

type PolicyResponse struct {
	Bundle        string `json:"bundle"`
	Serial        int64  `json:"serial"`
	PolicyVersion any    `json:"policy_version"`
}

func (c *Client) Policy(ctx context.Context) (*PolicyResponse, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.base+"/api/agent/policy", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "dlp-agent/"+Version)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode != 200 {
		return nil, &httpError{resp.StatusCode, string(b)}
	}
	var pr PolicyResponse
	return &pr, json.Unmarshal(b, &pr)
}

func (c *Client) Outcome(incident, outcome, detail string, justification ...string) error {
	body := map[string]string{"incident": incident, "outcome": outcome, "detail": detail}
	if len(justification) > 0 && strings.TrimSpace(justification[0]) != "" {
		body["justification"] = strings.TrimSpace(justification[0])
	}
	b, _ := json.Marshal(body)
	return c.post("/api/agent/outcome", "application/json", b, nil)
}

func (c *Client) Ingest(events []map[string]any) (*IngestResult, error) {
	return c.ingestContext(context.Background(), events)
}

func (c *Client) ingestContext(ctx context.Context, events []map[string]any) (*IngestResult, error) {
	var buf bytes.Buffer
	for _, e := range events {
		b, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	var r IngestResult
	if err := c.postContext(ctx, "/api/ingest/endpoint", "application/x-ndjson", buf.Bytes(), &r); err != nil {
		return nil, err
	}
	if r.Status == "buffered" && r.Buffered == len(events) {
		return &r, nil
	}
	if r.Status != "ok" || len(r.Decisions) != len(events) {
		return nil, errors.New("incomplete ingest acknowledgement")
	}
	for i, event := range events {
		if id, ok := event["id"].(string); !ok || id == "" || r.Decisions[i].NativeID != id {
			return nil, errors.New("unexpected ingest acknowledgement")
		}
	}
	return &r, nil
}

// ---------------------------------------------------------------------------- offline spool
// Events that cannot be delivered are kept on disk (encrypted with DPAPI on Windows) in order and replayed
// when the server is reachable again. The spool is bounded; dropping events raises a tamper/health event.

type Spool struct {
	drainMu         sync.Mutex // one ordered replay at a time
	inFlightThrough string     // files up to this name are reserved while a batch is being sent
	mu              sync.Mutex
	dir             string
	max             int
	seq             int64
	drop            int
}

func newSpool(dir string, max int) *Spool {
	_ = os.MkdirAll(dir, 0o700)
	return &Spool{dir: dir, max: max, seq: time.Now().UnixNano()}
}

func (s *Spool) files() []string {
	m, _ := filepath.Glob(filepath.Join(s.dir, "*.evt"))
	sort.Strings(m)
	return m
}

func (s *Spool) Depth() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.files()) }

func (s *Spool) Put(ev map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs := s.files()
	evict := sort.Search(len(fs), func(i int) bool { return fs[i] > s.inFlightThrough })
	toEvict := len(fs) - max(s.max, 1) + 1
	if toEvict > len(fs)-evict {
		return errors.New("offline queue full with delivery in progress")
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	enc, err := protectSecret(b)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, "pending-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(enc); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if len(fs) > 0 {
		var last int64
		if _, err := fmt.Sscanf(filepath.Base(fs[len(fs)-1]), "%d.evt", &last); err == nil && last > s.seq {
			s.seq = last
		}
	}
	s.seq++
	if err = os.Rename(f.Name(), filepath.Join(s.dir, fmt.Sprintf("%020d.evt", s.seq))); err != nil {
		return err
	}
	for i := 0; i < toEvict; i++ {
		if err = os.Remove(fs[evict+i]); err != nil {
			return err
		}
		s.drop++
	}
	return nil
}

// Drain sends spooled events in order, in batches; stops at the first transient failure.
func (s *Spool) Drain(ctx context.Context, send func([]map[string]any) error) (int, error) {
	s.drainMu.Lock()
	defer s.drainMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	// The batch is decoded and its files reserved before releasing the queue lock.
	deliver := func(events []map[string]any) error {
		s.mu.Unlock()
		defer s.mu.Lock()
		if err := ctx.Err(); err != nil {
			return err
		}
		return send(events)
	}
	defer func() { s.inFlightThrough = "" }()
	sent := 0
	fs := s.files()
	if len(fs) == 0 {
		return 0, nil
	}
	last := fs[len(fs)-1]
	for len(fs) > 0 {
		// Leave room for the oldest unreserved file to turn over, even on small queues.
		n := min(len(fs), 100, max(1, s.max-1))
		var batch []map[string]any
		var names []string
		for _, f := range fs[:n] {
			if err := ctx.Err(); err != nil {
				return sent, err
			}
			raw, err := os.ReadFile(f)
			if err != nil {
				return sent, err
			}
			b, err := unprotectSecret(raw)
			var ev map[string]any
			if err != nil || json.Unmarshal(b, &ev) != nil || ev == nil {
				if err := os.Rename(f, f+".rejected"); err != nil {
					return sent, err
				}
				s.drop++
				continue
			}
			batch = append(batch, ev)
			names = append(names, f)
		}
		if len(batch) > 0 {
			s.inFlightThrough = names[len(names)-1]
			err := deliver(batch)
			if err != nil {
				if !invalidEvent(err) {
					return sent, err
				}
				// A single invalid item must not discard its valid neighbours.
				for i, ev := range batch {
					err := deliver([]map[string]any{ev})
					if invalidEvent(err) {
						if err := os.Rename(names[i], names[i]+".rejected"); err != nil {
							return sent, err
						}
						s.drop++
						continue
					}
					if err != nil {
						return sent, err
					}
					if err = os.Remove(names[i]); err != nil {
						return sent, err
					}
					sent++
				}
			} else {
				for _, name := range names {
					if err = os.Remove(name); err != nil {
						return sent, err
					}
					sent++
				}
			}
		}
		if n == len(fs) {
			break
		}
		// Concurrent producers can evict unreserved entries or append new ones.
		fs = s.files()
		fs = fs[:sort.Search(len(fs), func(i int) bool { return fs[i] > last })]
	}
	return sent, nil
}

func (s *Spool) TakeDropped() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.drop
	s.drop = 0
	return d
}
