package mgmt

import (
	"encoding/json"
	"io"
	"net/http"

	"dlp.services/dlpd/internal/enforce"
)

func (s *Server) handleEnforceDecide(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "ingest") && !requirePerm(w, p, "policy.read") {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, `{"error":"bad body"}`, http.StatusBadRequest)
		return
	}
	var ev enforce.EventAttrs
	if err := json.Unmarshal(body, &ev); err != nil {
		http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
		return
	}
	var yamlText string
	err = s.queryRow(r.Context(), `SELECT yaml FROM policy_versions WHERE status = 'active' ORDER BY version DESC LIMIT 1`).
		Scan(&yamlText)
	if err != nil {
		http.Error(w, `{"error":"no active policy"}`, http.StatusServiceUnavailable)
		return
	}
	enforce.Enrich(&ev)
	action, rules := enforce.Decide([]byte(yamlText), ev)
	writeJSON(w, map[string]any{"action": action, "rules": rules, "simulated": false})
}
