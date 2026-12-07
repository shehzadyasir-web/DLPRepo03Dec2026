package main

import (
	"encoding/base64"
	"fmt"
	"time"
)

func egressDestKind(kind string) bool {
	return kind == "file_copy" || kind == "cloud_sync_copy" || kind == "network_share_copy"
}

func isBlockingVerdict(v string) bool {
	switch v {
	case "block", "quarantine", "block_override":
		return true
	default:
		return false
	}
}

func screenshotMaxBytes(b *Bundle) int64 {
	if b != nil && b.ScreenshotMaxBytes > 0 {
		return b.ScreenshotMaxBytes
	}
	return 512 * 1024
}

func (a *Agent) postViolationScreenshot(parent map[string]any, incident string, rules []string, png []byte) {
	if len(png) == 0 {
		return
	}
	user, _ := parent["user"].(string)
	name := "violation.png"
	wrapped, err := encryptEgressBytes(png, user+":"+name)
	if err != nil {
		a.log.Printf("screenshot encrypt failed: %v", err)
		return
	}
	ev := map[string]any{
		"type": "violation_screenshot", "id": fmt.Sprintf("%s-shot-%d", a.cfg.AgentID, a.now().UnixNano()),
		"ts": a.now().UTC().Format(time.RFC3339), "user": user, "host": hostName(), "os": osName(),
		"incident": incident, "rules": rules, "attributes": map[string]any{
			"screenshot_b64": base64.StdEncoding.EncodeToString(wrapped),
			"bytes":          len(png),
		},
	}
	if b := a.policy.Current(); b != nil {
		ev["agent_policy_version"] = fmt.Sprint(b.PolicyVersion)
	}
	a.send(ev, nil, "")
}

func (a *Agent) maybeViolationScreenshot(parent map[string]any, d *Decision, drv *Drive) {
	if d == nil {
		return
	}
	if !isBlockingVerdict(d.EffectiveAction) && !isBlockingVerdict(d.Action) {
		return
	}
	incident := d.Incident
	rules := d.Rules
	on := a.screenshotEnabled()
	if !on {
		if b := a.policy.Current(); b != nil {
			on = b.ScreenshotOnViolation
		}
	}
	if !on {
		return
	}
	maxB := int64(512 * 1024)
	if sc := a.srv.Load(); sc != nil && sc.ScreenshotMaxBytes > 0 {
		maxB = sc.ScreenshotMaxBytes
	}
	if b := a.policy.Current(); b != nil {
		maxB = screenshotMaxBytes(b)
	}
	png, err := captureScreenPNG(int(maxB))
	if err != nil || len(png) == 0 {
		return
	}
	a.postViolationScreenshot(parent, incident, rules, png)
}

func (a *Agent) screenshotEnabled() bool {
	if sc := a.srv.Load(); sc != nil && sc.ScreenshotOnViolation {
		return true
	}
	return false
}

func (a *Agent) applyEncryptAtDest(path string, ev map[string]any, d *Decision) string {
	kind, _ := ev["type"].(string)
	if !egressDestKind(kind) {
		return "skipped"
	}
	if !(a.enforcing() && (d.EffectiveAction == "encrypt" || d.Action == "encrypt")) {
		if d.EffectiveAction == "encrypt" || d.Action == "encrypt" {
			a.log.Printf("SIMULATED encrypt of %s (incident %s)", path, d.Incident)
			return "simulated_encrypt"
		}
		return "none"
	}
	user, _ := ev["user"].(string)
	out, err := replaceWithEncryptedContainer(path, user)
	if err != nil {
		a.log.Printf("encrypt egress failed: %v", err)
		if d.Incident != "" {
			a.reportOutcome(d.Incident, "completed", "encrypt failed: "+err.Error())
		}
		return "encrypt_failed"
	}
	if d.Incident != "" {
		a.reportOutcome(d.Incident, "completed", "file replaced with encrypted container at "+out)
	}
	return "encrypted"
}
