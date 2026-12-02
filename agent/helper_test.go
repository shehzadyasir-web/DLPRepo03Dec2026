package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeRulesBundle(t *testing.T, identifiers map[string]any, rules []map[string]any) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, _ := json.Marshal(map[string]any{"v": 1, "serial": 1, "policy_version": 9,
		"issued_at": time.Now().UTC().Format(time.RFC3339), "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"endpoint_mode": "enforce", "internal_domains": []string{"acme.example"}, "identifiers": identifiers, "rules": rules})
	p := base64.RawURLEncoding.EncodeToString(b)
	sig := ed25519.Sign(priv, []byte("DLPP1."+p))
	_ = os.WriteFile(filepath.Join(publicDir(), "policy.bundle"), []byte("DLPP1."+p+"."+base64.RawURLEncoding.EncodeToString(sig)), 0o644)
	_ = os.WriteFile(filepath.Join(publicDir(), "signing.pub"), []byte(base64.RawURLEncoding.EncodeToString(pub)), 0o644)
}

// Found on the pilot: while a share warning waited for an answer, a blocked file written meanwhile stayed on the
// share until the dialog closed (120 s). The warning is now asked in the background; an unanswered warning is
// recorded as such, not as "acknowledged".
func TestBlockedFileIsRemovedWhileAWarningIsOpen(t *testing.T) {
	testDataDir(t)
	removed := t.TempDir()
	t.Setenv("DLPAGENT_SIM_REMOVED", removed)
	t.Setenv("LOCALAPPDATA", removed)
	writeRulesBundle(t, map[string]any{
		"pci_card": map[string]any{"kind": "builtin", "detector": "credit_card"},
		"us_ssn":   map[string]any{"kind": "builtin", "detector": "us_ssn"}},
		[]map[string]any{
			{"id": "R-B", "name": "card", "severity": "high", "action": "block", "identifiers": []string{"pci_card"}, "min_matches": 1,
				"event_types": []string{"network_share_copy"}, "scope": map[string]any{"external_only": true}},
			{"id": "R-W", "name": "ssn", "severity": "medium", "action": "warn", "identifiers": []string{"us_ssn"}, "min_matches": 1,
				"event_types": []string{"network_share_copy"}, "scope": map[string]any{"external_only": true}},
		})
	share := t.TempDir()
	d := Drive{Root: share, EventType: "network_share_copy", Destination: "fs.other.example"}
	ssn, card := filepath.Join(share, "ssn.txt"), filepath.Join(share, "card.txt")
	_ = os.WriteFile(ssn, []byte("employee SSN 536-22-1987"), 0o644)
	_ = os.WriteFile(card, []byte("card 4111 1111 1111 1111"), 0o644)

	h := newUserHelper()
	release, asked := make(chan struct{}), make(chan struct{}, 1)
	h.ask = func(string, string) (bool, bool) { asked <- struct{}{}; <-release; return false, false }
	h.notify = func(string, string) {}

	done := make(chan struct{})
	go func() { h.handleFile(d, ssn); h.handleFile(d, card); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleFile waited for the open warning")
	}
	<-asked
	if _, err := os.Stat(card); err == nil {
		t.Fatal("blocked file still on the share while the warning is open")
	}
	if evs := inboxEvents(t); len(evs) != 1 || evs[0]["outcome"] != "removed_after_write" {
		t.Fatalf("want the block recorded first: %v", evs)
	}
	close(release) // nobody answered
	select {
	case f := <-h.answers:
		f()
	case <-time.After(5 * time.Second):
		t.Fatal("no answer delivered")
	}
	if _, err := os.Stat(ssn); err != nil {
		t.Fatal("unanswered warning must leave the file in place")
	}
	var warn map[string]any
	for _, e := range inboxEvents(t) {
		if e["file"] == "ssn.txt" {
			warn = e
		}
	}
	if warn == nil || warn["outcome"] != "completed" || !strings.Contains(warn["outcome_detail"].(string), "not answered") {
		t.Fatalf("unanswered warning recorded as: %v", warn)
	}
}

func TestHelperJustifyKeepRequiresTenCharacters(t *testing.T) {
	testDataDir(t)
	removed := t.TempDir()
	t.Setenv("DLPAGENT_SIM_REMOVED", removed)
	t.Setenv("LOCALAPPDATA", removed)
	writeRulesBundle(t, map[string]any{"pci_card": map[string]any{"kind": "builtin", "detector": "credit_card"}},
		[]map[string]any{
			{"id": "R-J", "name": "card", "severity": "high", "action": "justify", "identifiers": []string{"pci_card"},
				"min_matches": 1, "event_types": []string{"network_share_copy"},
				"scope": map[string]any{"external_only": true}},
		})
	share := t.TempDir()
	d := Drive{Root: share, EventType: "network_share_copy", Destination: "fs.other.example"}
	short, long := filepath.Join(share, "short.txt"), filepath.Join(share, "kept.txt")
	_ = os.WriteFile(short, []byte("card 4111 1111 1111 1111"), 0o644)
	_ = os.WriteFile(long, []byte("card 5500 0000 0000 0004"), 0o644)

	h := newUserHelper()
	h.notify = func(string, string) {}
	h.askJustify = func(string, string) (string, bool, bool) { return "too-short", true, true }
	h.handleFile(d, short)
	select {
	case f := <-h.answers:
		f()
	case <-time.After(5 * time.Second):
		t.Fatal("no justify answer")
	}
	if _, err := os.Stat(short); err == nil {
		t.Fatal("Keep with fewer than 10 characters must not leave the file")
	}
	var shortEv map[string]any
	for _, e := range inboxEvents(t) {
		if e["file"] == "short.txt" {
			shortEv = e
		}
	}
	if shortEv == nil || shortEv["outcome"] != "removed_after_write" || shortEv["justification"] != nil {
		t.Fatalf("short justify: %v", shortEv)
	}

	h.askJustify = func(string, string) (string, bool, bool) {
		return "customer refund ticket RF-2211 approved by team lead", true, true
	}
	h.handleFile(d, long)
	select {
	case f := <-h.answers:
		f()
	case <-time.After(5 * time.Second):
		t.Fatal("no justify answer")
	}
	if _, err := os.Stat(long); err != nil {
		t.Fatal("valid justification must keep the file")
	}
	var kept map[string]any
	for _, e := range inboxEvents(t) {
		if e["file"] == "kept.txt" {
			kept = e
		}
	}
	if kept == nil || kept["outcome"] != "allowed_override" ||
		kept["justification"] != "customer refund ticket RF-2211 approved by team lead" {
		t.Fatalf("kept justify: %v", kept)
	}
}

func TestHelperJustifyYesNoWithoutTextIsNotOverride(t *testing.T) {
	testDataDir(t)
	t.Setenv("DLPAGENT_SIM_ANSWER", "yes")
	t.Setenv("DLPAGENT_SIM_JUSTIFICATION", "")
	text, keep, answered := askUserJustify("t", "m")
	if !keep || !answered || text != "" {
		t.Fatalf("sim keep with no text: %q %v %v", text, keep, answered)
	}
}

func TestHelperJustifySimNoIsNotKeep(t *testing.T) {
	testDataDir(t)
	t.Setenv("DLPAGENT_SIM_ANSWER", "no")
	t.Setenv("DLPAGENT_SIM_JUSTIFICATION", "this text must not be used when the user chose No")
	text, keep, answered := askUserJustify("t", "m")
	if keep || !answered || text != "" {
		t.Fatalf("sim no: %q %v %v", text, keep, answered)
	}
}

func TestHelperJustifySimKeepWithText(t *testing.T) {
	testDataDir(t)
	t.Setenv("DLPAGENT_SIM_ANSWER", "yes")
	t.Setenv("DLPAGENT_SIM_JUSTIFICATION", "customer refund ticket RF-2211")
	text, keep, answered := askUserJustify("t", "m")
	if !keep || !answered || text != "customer refund ticket RF-2211" {
		t.Fatalf("sim keep with text: %q %v %v", text, keep, answered)
	}
}
