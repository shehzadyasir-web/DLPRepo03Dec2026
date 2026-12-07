package detect

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"
)

// Scan may delegate to the Python policy engine when DLP_CONTENT_SCAN_URL is set.
func Scan(body []byte) []string {
	if len(body) == 0 {
		return nil
	}
	if base := strings.TrimSpace(os.Getenv("DLP_CONTENT_SCAN_URL")); base != "" {
		if remote := scanRemote(body, base); len(remote) > 0 {
			return remote
		}
	}
	return scanLocal(body)
}

func scanRemote(body []byte, base string) []string {
	url := strings.TrimRight(base, "/") + "/api/internal/content-detect"
	payload, _ := json.Marshal(map[string]string{"text": string(body)})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := strings.TrimSpace(os.Getenv("DLP_CONTENT_SCAN_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode >= 300 {
		return nil
	}
	defer resp.Body.Close()
	var out struct {
		Identifiers []string `json:"identifiers"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return nil
	}
	return out.Identifiers
}
