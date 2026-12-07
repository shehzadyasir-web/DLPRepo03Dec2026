package main

import (
	"encoding/base64"
	"fmt"
	"time"
)

func (h *userHelper) maybeHelperScreenshot(b *Bundle, rec map[string]any, rules []LocalMatch, path, sha string) {
	if b == nil || !b.ScreenshotOnViolation {
		return
	}
	png, err := captureScreenPNG(int(screenshotMaxBytes(b)))
	if err != nil || len(png) == 0 {
		return
	}
	user, _ := rec["user"].(string)
	if user == "" {
		user = currentUserUPN()
	}
	wrapped, err := encryptEgressBytes(png, user+":violation.png")
	if err != nil {
		return
	}
	rids := make([]string, len(rules))
	for i, r := range rules {
		rids[i] = r.ID
	}
	shot := map[string]any{
		"type": "violation_screenshot", "ts": time.Now().UTC().Format(time.RFC3339),
		"user": user, "host": hostName(), "related_path": path, "related_sha256": sha,
		"rules": rids, "attributes": map[string]any{
			"screenshot_b64": base64.StdEncoding.EncodeToString(wrapped), "bytes": len(png),
		},
		"agent_policy_version": fmt.Sprint(b.PolicyVersion),
	}
	h.deliver(shot)
}
