package enforce

import (
	"strings"

	"dlp.services/dlpd/internal/detect"
)

// ResolveFindings returns explicit findings or scans ContentText when needed.
func ResolveFindings(ev EventAttrs) []string {
	if len(ev.Findings) > 0 {
		return ev.Findings
	}
	text := strings.TrimSpace(ev.ContentText)
	if text == "" {
		return nil
	}
	return detect.Scan([]byte(text))
}
