package main

// Browser native-messaging host (Chrome/Edge). Chrome starts `dlp-agent.exe chrome-extension://<id>/` in the
// signed-in user's session and talks over stdin/stdout (4-byte little-endian length + JSON, max 1 MB to the
// browser). The host:
//   1. verifies the signed policy bundle that the service publishes (read-only copy, signature re-checked);
//   2. inspects the prompt / paste / file locally with the same detectors as the agent (works offline);
//   3. returns a verdict BEFORE the browser submits anything: allow | alert | warn | justify | block_override | block;
//   4. records the result (incl. the user's justification or override) in the inbox, from where the SYSTEM
//      service delivers it to the server with the agent's own credential.

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type nmRequest struct {
	Type          string `json:"type"` // inspect | outcome | ping | missed
	ID            string `json:"id"`
	Kind          string `json:"kind"` // ai_prompt | browser_paste | browser_upload | browser_form | clipboard_copy | rdp_clipboard
	URL           string `json:"url"`
	Text          string `json:"text"`
	FileName      string `json:"file_name"`
	FileB64       string `json:"file_b64"`
	ImageB64      string `json:"image_b64"`
	Outcome       string `json:"outcome"` // blocked | allowed_override | completed
	Justification string `json:"justification"`
	OverrideCode  string `json:"override_code"`
	// clipboard component only
	Destination string `json:"destination"`
	App         string `json:"app"`
	Detail      string `json:"detail"`
	LatencyMS   int64  `json:"latency_ms"`
}

type nmResponse struct {
	ID        string       `json:"id"`
	Verdict   string       `json:"verdict"`
	Rules     []LocalMatch `json:"rules,omitempty"`
	Message   string       `json:"message,omitempty"`
	Policy    any          `json:"policy_version,omitempty"`
	Mode      string       `json:"mode,omitempty"`
	OK        bool         `json:"ok"`
	Error     string       `json:"error,omitempty"`
	Inspected bool         `json:"inspected"`
	AIDomains []string     `json:"ai_domains,omitempty"`
}

func readMsg(r io.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return nil, err
	}
	if n > 64<<20 {
		return nil, errors.New("message too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeMsg(w io.Writer, v any) error {
	b, _ := json.Marshal(v)
	if len(b) > 1<<20 {
		return errors.New("response too large")
	}
	if err := binary.Write(w, binary.LittleEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func publicDir() string { return filepath.Join(dataDir(), "public") }

func loadPublicBundle() (*Bundle, error) {
	pub, err := os.ReadFile(filepath.Join(publicDir(), "signing.pub"))
	if err != nil {
		return nil, errors.New("DLP agent policy not available on this PC yet")
	}
	raw, err := os.ReadFile(filepath.Join(publicDir(), "policy.bundle"))
	if err != nil {
		return nil, errors.New("DLP agent policy not available on this PC yet")
	}
	return parseBundle(string(raw), strings.TrimSpace(string(pub)))
}

func hostOf(u string) string {
	s := strings.ToLower(u)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && !strings.Contains(s[i:], "]") {
		s = s[:i]
	}
	return s
}

func isAIDomain(b *Bundle, host string) bool {
	for _, d := range b.AIDomains {
		d = strings.ToLower(d)
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

type nativeHost struct {
	bundle    *Bundle
	pending   map[string]map[string]any // inspect id -> event awaiting the browser's outcome
	user      string
	component string
}

// clipboardKinds come from dlp-clipguard.exe, not from the browser. Destination is set by the component:
// "clipboard:<source app>" (local copy, internal) or "rdp-client:<client name>" (copy inside a remote-desktop
// session with clipboard redirection: the data becomes available on the RDP client device).
var clipboardKinds = []string{"clipboard_copy", "rdp_clipboard"}

func cleanDest(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	b := strings.Builder{}
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return truncate(b.String(), 200)
}

// markSeen records that a user-session component is alive. Under the installed Windows ACLs users can only
// *create* files in public\inbox (public\ itself is read-only for them), so when public\<c>.seen cannot be
// written the heartbeat travels through the inbox instead (rate-limited to one a minute per process). Before
// this, the heartbeat silently failed on Windows and the service reported "user helper not running".
var lastSeenMark = map[string]time.Time{}

func markSeen(component string) {
	now := time.Now()
	if os.WriteFile(filepath.Join(publicDir(), component+".seen"), []byte(now.UTC().Format(time.RFC3339)), 0o644) == nil {
		return
	}
	if now.Sub(lastSeenMark[component]) < time.Minute {
		return
	}
	lastSeenMark[component] = now
	_ = writeInbox(map[string]any{"type": "component_seen", "component": component})
}

func runNativeHost(in io.Reader, out io.Writer) error { return runNativeHostAs(in, out, "nativehost") }

// runNativeHostAs: component is "nativehost" for the browser, "clipguard" for the native C++ clipboard
// component (dlp-clipguard.exe), which speaks the same protocol over a pipe.
func runNativeHostAs(in io.Reader, out io.Writer, component string) error {
	h := &nativeHost{pending: map[string]map[string]any{}, user: currentUserUPN(), component: component}
	markSeen(component)
	for {
		raw, err := readMsg(in)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				h.flushAll("completed", "browser closed before reporting the outcome")
				return nil
			}
			return err
		}
		var req nmRequest
		if json.Unmarshal(raw, &req) != nil {
			_ = writeMsg(out, nmResponse{Error: "bad request"})
			continue
		}
		if err := writeMsg(out, h.handle(req)); err != nil {
			return err
		}
	}
}

func (h *nativeHost) handle(req nmRequest) nmResponse {
	switch req.Type {
	case "ping":
		markSeen(h.component) // long-running clients (dlp-clipguard.exe) ping every minute
		b, err := loadPublicBundle()
		if err != nil {
			return nmResponse{ID: req.ID, OK: false, Error: err.Error()}
		}
		return nmResponse{ID: req.ID, OK: true, Policy: b.PolicyVersion, Mode: b.EndpointMode, AIDomains: b.AIDomains}
	case "inspect":
		return h.inspect(req)
	case "outcome":
		return h.outcome(req)
	case "missed":
		return h.missed(req)
	}
	return nmResponse{ID: req.ID, Error: "unknown request type"}
}

const minJustification = 10

var missedKinds = []string{"browser_upload", "browser_paste", "browser_form", "ai_prompt", "clipboard_copy", "rdp_clipboard"}

func (h *nativeHost) missed(req nmRequest) nmResponse {
	kind := req.Kind
	if !contains(missedKinds, kind) {
		kind = "unknown"
	}
	reason := strings.TrimSpace(req.Detail)
	if reason == "" {
		reason = "host_timeout"
	}
	dest := cleanDest(req.Destination)
	if dest == "" {
		dest = hostOf(req.URL)
	}
	if dest == "" {
		dest = "unknown"
	}
	if err := writeInspectionMissed(h.component, kind, dest, req.App, reason, req.URL); err != nil {
		return nmResponse{ID: req.ID, OK: false, Error: err.Error()}
	}
	return nmResponse{ID: req.ID, OK: true}
}

func writeInspectionMissed(component, kind, dest, app, reason, url string) error {
	if reason == "" {
		reason = "host_timeout"
	}
	if dest == "" {
		dest = "unknown"
	}
	appName := component
	if strings.TrimSpace(app) != "" {
		appName = component + ":" + cleanDest(app)
	}
	ev := map[string]any{
		"type": "inspection_missed", "missed_kind": kind, "miss_reason": reason,
		"destination": dest, "user": currentUserUPN(),
		"ts": time.Now().UTC().Format(time.RFC3339), "app": appName,
		"content_note": "inspection missed: " + reason, "outcome": "completed",
		"outcome_detail": "fail-open: " + reason + " (transfer allowed without inspection)", "size": 0,
	}
	if u := truncate(url, 300); u != "" {
		ev["url"] = u
	}
	return writeInbox(ev)
}

func (h *nativeHost) inspect(req nmRequest) nmResponse {
	b, err := loadPublicBundle()
	if err != nil {
		// no policy: fail open for browsing but say so (the server sees no event either)
		return nmResponse{ID: req.ID, Verdict: "allow", OK: false, Error: err.Error()}
	}
	h.bundle = b
	host := hostOf(req.URL)
	kind := req.Kind
	clip := contains(clipboardKinds, kind)
	switch {
	case clip:
		if h.component != "clipguard" {
			return nmResponse{ID: req.ID, Error: "unknown kind"} // the browser cannot report desktop clipboard events
		}
		host = cleanDest(req.Destination)
		if kind == "clipboard_copy" && !strings.HasPrefix(host, "clipboard:") ||
			kind == "rdp_clipboard" && !strings.HasPrefix(host, "rdp-client:") {
			return nmResponse{ID: req.ID, Error: "bad destination"}
		}
	case kind == "browser_paste" || kind == "browser_upload" || kind == "browser_form" || kind == "ai_prompt":
		if isAIDomain(b, host) && (kind == "browser_paste" || kind == "browser_form") {
			kind = "ai_prompt" // pasting into, or submitting a form on, an AI chat is an AI submission
		}
		if !b.InspectAllUploads && !isAIDomain(b, host) {
			return nmResponse{ID: req.ID, Verdict: "allow", OK: true, Policy: b.PolicyVersion, Mode: b.EndpointMode}
		}
	default:
		return nmResponse{ID: req.ID, Error: "unknown kind"}
	}
	ev := LocalEvent{Type: kind, Destination: host, User: h.user, Groups: userGroups()}
	enrichScopeAttrs(&ev)
	evRec := map[string]any{"type": kind, "destination": host, "url": truncate(req.URL, 300), "user": h.user,
		"ts": time.Now().UTC().Format(time.RFC3339), "app": "browser", "agent_policy_version": fmt.Sprint(b.PolicyVersion)}
	if clip {
		delete(evRec, "url")
		evRec["app"] = "clipguard:" + cleanDest(req.App)
		if req.Detail != "" {
			evRec["channel_detail"] = truncate(req.Detail, 300)
		}
	}
	imgB64 := req.ImageB64
	if imgB64 == "" && req.FileB64 != "" && strings.HasPrefix(strings.ToLower(req.FileName), "paste") {
		imgB64 = req.FileB64
	}
	if imgB64 != "" {
		data, err := base64.StdEncoding.DecodeString(imgB64)
		if err != nil {
			return nmResponse{ID: req.ID, Error: "bad image encoding"}
		}
		oopts := ExtractOptions{EndpointOcr: b.EndpointOcrEnabled, ServerOnline: serverReachable()}
		if len(data) > 5<<20 {
			evRec["content_note"] = "image larger than the server extraction limit"
		} else if shouldDelegateServerOCR(int64(len(data)), oopts.ServerOnline) {
			evRec["image_b64"] = imgB64
			evRec["size"] = len(data)
			evRec["sha256"] = sha256hex(data)
		} else if oopts.EndpointOcr {
			txt, note := agentOCR("clipboard.png", ".png", data)
			evRec["size"] = len(data)
			evRec["sha256"] = sha256hex(data)
			if txt != "" {
				t := truncateUTF8(txt, maxTextBytes)
				ev.Text = &t
				evRec["content"] = t
			} else {
				evRec["content_note"] = note
			}
		} else {
			evRec["content_note"] = "endpoint OCR disabled by policy (PDPA default)"
		}
	}
	if req.FileB64 != "" && imgB64 != req.FileB64 {
		data, err := base64.StdEncoding.DecodeString(req.FileB64)
		if err != nil {
			return nmResponse{ID: req.ID, Error: "bad file encoding"}
		}
		ext := strings.ToLower(filepath.Ext(req.FileName))
		oopts := ExtractOptions{EndpointOcr: b.EndpointOcrEnabled, ServerOnline: serverReachable()}
		txt, enc, labels, reason := extractBytesOpts(req.FileName, ext, data, 0, oopts)
		if labels == nil {
			labels = []string{}
		}
		ev.Encrypted, ev.Labels, ev.Size, ev.SHA256 = enc, labels, int64(len(data)), sha256hex(data)
		evRec["file"], evRec["size"], evRec["sha256"], evRec["encrypted"], evRec["labels"] =
			req.FileName, len(data), ev.SHA256, enc, labels
		if txt != "" || (reason == "" && !enc) {
			t := truncateUTF8(txt, maxTextBytes)
			ev.Text = &t
			evRec["content"] = t
		} else {
			evRec["content_note"] = reason
		}
	} else {
		t := truncateUTF8(req.Text, maxTextBytes)
		ev.Text, ev.Size = &t, int64(len(t))
		evRec["content"], evRec["size"] = t, len(t)
	}
	dec := b.Evaluate(ev)
	verdict := b.Effective(dec)
	resp := nmResponse{ID: req.ID, Verdict: verdict, Rules: dec.Rules, OK: true, Policy: b.PolicyVersion,
		Mode: b.EndpointMode, Inspected: ev.Text != nil || evRec["image_b64"] != nil}
	if len(dec.Rules) == 0 {
		if evRec["image_b64"] != nil {
			evRec["outcome"] = "completed"
			evRec["outcome_detail"] = "image sent for server-side OCR"
			_ = writeInbox(evRec)
		} else if imgB64 != "" && ev.Text != nil && b.EndpointOcrEnabled && !serverReachable() {
			evRec["outcome"] = "completed"
			evRec["outcome_detail"] = "image inspected with endpoint OCR"
			_ = writeInbox(evRec)
		}
		return resp // nothing sensitive locally: no coaching dialog
	}
	names := make([]string, 0, len(dec.Rules))
	for _, r := range dec.Rules {
		names = append(names, r.Name)
	}
	resp.Message = strings.Join(names, "; ")
	evRec["local_rules"] = ruleIDs(dec.Rules)
	evRec["local_verdict"] = verdict
	h.pending[req.ID] = evRec
	return resp
}

func (h *nativeHost) outcome(req nmRequest) nmResponse {
	ev := h.pending[req.ID]
	if ev == nil {
		return nmResponse{ID: req.ID, OK: true}
	}
	delete(h.pending, req.ID)
	verdict, _ := ev["local_verdict"].(string)
	switch req.Outcome {
	case "allowed_override":
		switch verdict {
		case "justify":
			if len(strings.TrimSpace(req.Justification)) < minJustification {
				h.pending[req.ID] = ev
				return nmResponse{ID: req.ID, OK: false, Error: "a business justification of at least 10 characters is required"}
			}
			ev["justification"] = truncate(strings.TrimSpace(req.Justification), 1000)
		case "block_override":
			if err := verifyOverride(req.OverrideCode, h.bundleKey(), h.user, hostName(), time.Now()); err != nil {
				h.pending[req.ID] = ev
				return nmResponse{ID: req.ID, OK: false, Error: err.Error()}
			}
			ev["justification"] = "IT override code " + overrideRef(req.OverrideCode)
		case "block":
			h.pending[req.ID] = ev
			return nmResponse{ID: req.ID, OK: false, Error: "this transfer cannot be overridden"}
		}
		ev["outcome"], ev["outcome_detail"] = "allowed_override", "user continued after "+verdict
	case "blocked":
		ev["outcome"], ev["outcome_detail"] = "blocked", "stopped in the browser before submission ("+verdict+")"
	case "removed_after_write":
		if h.component != "clipguard" {
			return nmResponse{ID: req.ID, OK: false, Error: "unknown outcome"}
		}
		ev["outcome"], ev["outcome_detail"] = "removed_after_write", "removed from the clipboard ("+verdict+")"
	default:
		ev["outcome"], ev["outcome_detail"] = "completed", "submitted (verdict "+verdict+")"
	}
	if h.component == "clipguard" {
		// the C++ component says what actually happened on the clipboard (cleared how fast, history on/off)
		if req.Detail != "" {
			ev["outcome_detail"] = truncate(req.Detail, 300)
		}
		if req.LatencyMS > 0 {
			ev["inspection_ms"] = req.LatencyMS
		}
	}
	if err := writeInbox(ev); err != nil {
		return nmResponse{ID: req.ID, OK: false, Error: "could not record the event: " + err.Error()}
	}
	return nmResponse{ID: req.ID, OK: true}
}

func (h *nativeHost) bundleKey() string {
	b, _ := os.ReadFile(filepath.Join(publicDir(), "signing.pub"))
	return strings.TrimSpace(string(b))
}

func (h *nativeHost) flushAll(outcome, detail string) {
	for id, ev := range h.pending {
		ev["outcome"], ev["outcome_detail"] = outcome, detail
		_ = writeInbox(ev)
		delete(h.pending, id)
	}
}

func writeInbox(ev map[string]any) error {
	dir := filepath.Join(publicDir(), "inbox")
	b, _ := json.Marshal(ev)
	// written in place: on Windows users may only create files in the inbox (no rename/delete); the service
	// skips files younger than 1 s or not yet valid JSON
	name := fmt.Sprintf("%d-%s.evt", time.Now().UnixNano(), newAgentID()[3:11])
	return os.WriteFile(filepath.Join(dir, name), b, 0o600)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---------------------------------------------------------------------------- IT override codes (DLPO1)
type overridePayload struct {
	V     int     `json:"v"`
	User  string  `json:"user"`
	Host  *string `json:"host"`
	Exp   int64   `json:"exp"`
	Nonce string  `json:"nonce"`
	By    string  `json:"by"`
}

func verifyOverride(code, pubB64, user, host string, now time.Time) error {
	parts := strings.Split(strings.TrimSpace(code), ".")
	if len(parts) != 3 || parts[0] != "DLPO1" {
		return errors.New("enter the override code issued by IT")
	}
	if _, err := parseSigned("DLPO1", code, pubB64); err != nil {
		return errors.New("override code is not valid")
	}
	pb, _ := b64uDecode(parts[1])
	var p overridePayload
	if json.Unmarshal(pb, &p) != nil || p.V != 1 {
		return errors.New("override code is not valid")
	}
	if !strings.EqualFold(p.User, user) {
		return errors.New("override code was issued for another user")
	}
	if p.Host != nil && *p.Host != "" && !strings.EqualFold(*p.Host, host) {
		return errors.New("override code was issued for another computer")
	}
	if now.Unix() > p.Exp {
		return errors.New("override code has expired")
	}
	return nil
}

func overrideRef(code string) string {
	parts := strings.Split(code, ".")
	if len(parts) == 3 && len(parts[2]) > 8 {
		return parts[2][:8]
	}
	return "?"
}
