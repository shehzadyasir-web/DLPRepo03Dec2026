package main

// Tests for the native clipboard / RDP channel's agent side (dlp-clipguard.exe talks to `native-host --client
// clipguard`) and for the user-session heartbeat that now travels through the inbox.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testDataDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("DLPAGENT_DIR", root) // simulation layer
	t.Setenv("ProgramData", root)  // Windows: dataDir() = %ProgramData%\DLPAgent
	d := dataDir()
	if err := os.MkdirAll(filepath.Join(d, "public", "inbox"), 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func writeTestBundle(t *testing.T, mode string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	payload := map[string]any{"v": 1, "serial": 1, "policy_version": 7, "issued_at": time.Now().UTC().Format(time.RFC3339),
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "endpoint_mode": mode,
		"internal_domains": []string{"acme.example"},
		"identifiers":      map[string]any{"pci_card": map[string]any{"kind": "builtin", "detector": "credit_card"}},
		"rules": []map[string]any{
			{"id": "R-PCI-001", "name": "card external", "severity": "high", "action": "block", "identifiers": []string{"pci_card"},
				"min_matches": 1, "scope": map[string]any{"external_only": true}},
			{"id": "R-EP-031", "name": "rdp clipboard", "severity": "high", "action": "block_override",
				"identifiers": []string{"pci_card"}, "min_matches": 1, "event_types": []string{"rdp_clipboard"},
				"scope": map[string]any{"external_only": true}},
		}}
	b, _ := json.Marshal(payload)
	p := base64.RawURLEncoding.EncodeToString(b)
	sig := ed25519.Sign(priv, []byte("DLPP1."+p))
	dir := publicDir()
	_ = os.WriteFile(filepath.Join(dir, "policy.bundle"), []byte("DLPP1."+p+"."+base64.RawURLEncoding.EncodeToString(sig)), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "signing.pub"), []byte(base64.RawURLEncoding.EncodeToString(pub)), 0o644)
}

func inboxEvents(t *testing.T) []map[string]any {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(publicDir(), "inbox", "*.evt"))
	var out []map[string]any
	for _, f := range m {
		var ev map[string]any
		b, _ := os.ReadFile(f)
		if json.Unmarshal(b, &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

const card = "4111 1111 1111 1111"

func TestClipboardKindsAreOnlyAcceptedFromClipguard(t *testing.T) {
	testDataDir(t)
	writeTestBundle(t, "enforce")
	browser := &nativeHost{pending: map[string]map[string]any{}, user: "erin@acme.example", component: "nativehost"}
	if r := browser.handle(nmRequest{Type: "inspect", ID: "1", Kind: "rdp_clipboard", Destination: "rdp-client:home-pc", Text: card}); r.Error != "unknown kind" {
		t.Fatalf("browser host accepted a clipboard event: %+v", r)
	}
	h := &nativeHost{pending: map[string]map[string]any{}, user: "erin@acme.example", component: "clipguard"}
	for _, bad := range []nmRequest{
		{Kind: "rdp_clipboard", Destination: "clipboard:notepad.exe"}, // RDP event must name an RDP client
		{Kind: "clipboard_copy", Destination: "rdp-client:x"},
		{Kind: "clipboard_copy", Destination: "chatgpt.com"},
	} {
		bad.Type, bad.ID, bad.Text = "inspect", "b", card
		if r := h.handle(bad); r.Error != "bad destination" {
			t.Errorf("%+v accepted: %+v", bad, r)
		}
	}
	// local copy: the clipboard is on the managed PC -> external_only rules do not fire
	if r := h.handle(nmRequest{Type: "inspect", ID: "2", Kind: "clipboard_copy", Destination: "clipboard:excel.exe", App: "excel.exe", Text: card}); r.Verdict != "allow" || len(r.Rules) != 0 {
		t.Fatalf("local clipboard copy should be internal: %+v", r)
	}
	// copy inside an RDP session reaches the client device -> external
	r := h.handle(nmRequest{Type: "inspect", ID: "3", Kind: "rdp_clipboard", Destination: "RDP-Client:HOME-PC\x07", App: "excel.exe", Text: card})
	if r.Verdict != "block" || len(r.Rules) != 2 {
		t.Fatalf("rdp clipboard verdict: %+v", r)
	}
	if res := h.handle(nmRequest{Type: "outcome", ID: "3", Outcome: "blocked", Detail: "text taken off the clipboard 12 ms after the copy", LatencyMS: 9}); !res.OK {
		t.Fatalf("outcome: %+v", res)
	}
	evs := inboxEvents(t)
	if len(evs) != 1 {
		t.Fatalf("want 1 inbox event, got %v", evs)
	}
	ev := evs[0]
	if ev["type"] != "rdp_clipboard" || ev["destination"] != "rdp-client:home-pc" || ev["outcome"] != "blocked" ||
		ev["app"] != "clipguard:excel.exe" || ev["outcome_detail"] != "text taken off the clipboard 12 ms after the copy" ||
		ev["inspection_ms"] != float64(9) || ev["content"] != card {
		t.Fatalf("inbox event: %v", ev)
	}
	if _, ok := ev["url"]; ok {
		t.Error("clipboard event carries a url")
	}
	// removed_after_write is a clipboard-only outcome
	if res := browser.handle(nmRequest{Type: "outcome", ID: "zz", Outcome: "removed_after_write"}); !res.OK {
		t.Log("unknown id is a no-op for the browser host") // pending id unknown -> ok, nothing written
	}
}

func TestNativeHostMissedWritesInspectionMissed(t *testing.T) {
	testDataDir(t)
	h := &nativeHost{pending: map[string]map[string]any{}, user: "erin@acme.example", component: "nativehost"}
	r := h.handle(nmRequest{Type: "missed", ID: "m1", Kind: "browser_upload", URL: "https://chat.example/c/1",
		Detail: "host_timeout"})
	if !r.OK {
		t.Fatalf("missed: %+v", r)
	}
	evs := inboxEvents(t)
	if len(evs) != 1 || evs[0]["type"] != "inspection_missed" || evs[0]["miss_reason"] != "host_timeout" ||
		evs[0]["missed_kind"] != "browser_upload" || evs[0]["destination"] != "chat.example" {
		t.Fatalf("inbox: %v", evs)
	}
	cg := &nativeHost{pending: map[string]map[string]any{}, user: "erin@acme.example", component: "clipguard"}
	if r := cg.handle(nmRequest{Type: "missed", ID: "m2", Kind: "clipboard_copy", Destination: "clipboard:excel.exe",
		App: "excel.exe", Detail: "host_timeout"}); !r.OK {
		t.Fatalf("clipguard missed: %+v", r)
	}
	var miss map[string]any
	for _, e := range inboxEvents(t) {
		if e["missed_kind"] == "clipboard_copy" {
			miss = e
		}
	}
	if miss == nil || miss["destination"] != "clipboard:excel.exe" || miss["outcome"] != "completed" {
		t.Fatalf("clipguard miss: %v", miss)
	}
	if !contains(inboxEventTypes, "inspection_missed") {
		t.Fatal("inspection_missed must be in inboxEventTypes")
	}
}

func TestClipListenerInspectsCopyAfterCancelledDialog(t *testing.T) {
	seq, text := uint64(1), "first"
	l := &clipListener{seqOf: func() uint64 { return seq }, textOf: func() string { return text }}
	l.inspect = func(got string) {
		if got == "first" {
			l.onUpdate() // nested dialog loop: notice write while busy
		}
	}
	l.onUpdate()
	if l.busy {
		t.Fatal("listener stuck busy after the cancelled dialog")
	}
	seq, text = 2, "second"
	l.onUpdate()
	if len(l.inspected) < 2 || l.inspected[len(l.inspected)-1] != "second" {
		t.Fatalf("second copy after cancel was dropped: %v", l.inspected)
	}
}

func TestWriteInspectionMissedInbox(t *testing.T) {
	testDataDir(t)
	if err := writeInspectionMissed("clipguard", "rdp_clipboard", "rdp-client:home-pc", "excel.exe", "host_timeout", ""); err != nil {
		t.Fatal(err)
	}
	evs := inboxEvents(t)
	if len(evs) != 1 || evs[0]["type"] != "inspection_missed" || evs[0]["miss_reason"] != "host_timeout" {
		t.Fatalf("%v", evs)
	}
}

// Found on the pilot VM: after an approved uninstall relaxed the protection, the next self-check re-locked it, so the
// uninstall failed. While an approved removal is in progress the self-check must leave the protection relaxed.
// It never calls applyProtection: on Windows that applies the real, locked-down ACLs (a first version of this test
// locked its own temp folder that way). An unprotected data dir looks "weakened" on every platform, so without the
// flag the self-check would report tampering and try to re-protect.
func TestApprovedUninstallIsNotUndoneBySelfCheck(t *testing.T) {
	d := testDataDir(t)
	a := &Agent{cfg: &Config{}, dir: d, seen: map[string]time.Time{}, log: log.New(io.Discard, "", 0), now: time.Now}
	weak := false
	for _, ok := range protectionStatus(a.cfg, d) {
		weak = weak || !ok
	}
	if !weak {
		t.Skip("test data dir unexpectedly reports protection")
	}
	a.removing.Store(true) // what processRequests sets for an approved uninstall
	a.selfCheck()
	if len(a.tamper) != 0 {
		t.Fatalf("self-check acted during an approved uninstall: %+v", a.tamper)
	}
}

// Found on the pilot VM: without DC (SERVICE_CHANGE_CONFIG) neither SYSTEM nor the IT group could upgrade the
// service. They must hold it; local Administrators must not.
func TestServiceSDDLLetsSystemAndITReconfigureButNotAdmins(t *testing.T) {
	sd := serviceSDDL([]string{"S-1-5-21-1-2-3-1004"})
	for _, who := range []string{"SY", "S-1-5-21-1-2-3-1004"} {
		if !strings.Contains(sd, "(A;;"+serviceFull+";;;"+who+")") || !strings.Contains(serviceFull, "DC") {
			t.Errorf("%s lacks full control incl. DC: %s", who, sd)
		}
	}
	if strings.Contains(sd, "DC;;;BA") || !sddlProtected(sd, dangerService) {
		t.Errorf("administrators must not be able to reconfigure the service: %s", sd)
	}
}

// Found on the pilot VM: the service raised "user helper not running" one minute after boot, before the helper had
// sent its first heartbeat. The check now waits 10 minutes after the service start / a new sign-in.
func TestHelperMissingAlertWaitsForGracePeriod(t *testing.T) {
	d := testDataDir(t)
	t.Setenv("DLPAGENT_SIM_USER", "erin@acme.example")
	if consoleUser() == "" {
		t.Skip("no signed-in console user on this machine")
	}
	t0 := time.Now()
	now := t0
	a := &Agent{cfg: &Config{MonitorSync: true}, dir: d, seen: map[string]time.Time{}, log: log.New(io.Discard, "", 0),
		now: func() time.Time { return now }}
	a.processInbox()
	now = t0.Add(9 * time.Minute)
	a.processInbox()
	if len(a.tamper) != 0 {
		t.Fatalf("alert inside the grace period: %+v", a.tamper)
	}
	now = t0.Add(11 * time.Minute) // still no heartbeat after the grace period: a real problem
	a.processInbox()
	if len(a.tamper) != 1 || !strings.Contains(a.tamper[0].Detail, "user helper") {
		t.Fatalf("missing helper not reported after the grace period: %+v", a.tamper)
	}
}

func TestMarkSeenUsesInboxWhenPublicIsNotWritable(t *testing.T) {
	d := testDataDir(t)
	lastSeenMark = map[string]time.Time{}
	markSeen("helper") // public writable (simulation): legacy file, no inbox noise
	if readTrim(filepath.Join(d, "public", "helper.seen")) == "" || len(inboxEvents(t)) != 0 {
		t.Fatal("writable public dir: expected helper.seen and an empty inbox")
	}
	// Windows ACLs: users cannot write public\ - simulate an unwritable .seen file
	if err := os.Mkdir(filepath.Join(d, "public", "clipguard.seen"), 0o755); err != nil {
		t.Fatal(err)
	}
	markSeen("clipguard")
	markSeen("clipguard") // rate-limited
	evs := inboxEvents(t)
	if len(evs) != 1 || evs[0]["type"] != "component_seen" || evs[0]["component"] != "clipguard" {
		t.Fatalf("inbox heartbeat: %v", evs)
	}
	// the service turns it into last-seen (file time) and does not forward it to the server
	a := &Agent{cfg: &Config{}, dir: d, seen: map[string]time.Time{}, log: log.New(io.Discard, "", 0),
		now: func() time.Time { return time.Now().Add(3 * time.Second) }}
	a.processInbox()
	if a.lastSeen("clipguard") == "" || len(inboxEvents(t)) != 0 || len(a.tamper) != 0 {
		t.Fatalf("heartbeat not consumed: seen=%v tamper=%v", a.seen, a.tamper)
	}
	st := a.channelStatus()
	if st["clipboard_last_seen"] == "" || st["user_helper_last_seen"] == "" {
		t.Fatalf("channel status: %v", st)
	}
	// unknown component -> tamper, not trusted
	_ = writeInbox(map[string]any{"type": "component_seen", "component": "evil"})
	a.processInbox()
	if len(a.tamper) != 1 {
		t.Fatalf("unknown heartbeat component not reported: %v", a.tamper)
	}
}
