package mgmt

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var allowedStatuses = map[string]bool{
	"open": true, "in_progress": true, "resolved": true, "false_positive": true, "accepted_risk": true,
}

func (s *Server) RegisterWrites(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/incidents/{id}/assign", s.handleAssign)
	mux.HandleFunc("POST /api/incidents/{id}/status", s.handleStatus)
	mux.HandleFunc("POST /api/incidents/{id}/comments", s.handleComment)
	mux.HandleFunc("GET /api/agent-releases", s.handleAgentReleases)
	mux.HandleFunc("GET /api/agent-enrollment-tokens", s.handleEnrollmentTokens)
}

func (s *Server) incidentVisible(ctx context.Context, p *Principal, iid string) (int64, error) {
	seq, err := parseIncidentSeq(iid)
	if err != nil {
		return 0, err
	}
	var channel string
	err = s.queryRow(ctx, `SELECT channel FROM incidents WHERE seq = ?`, seq).Scan(&channel)
	if err != nil {
		return 0, err
	}
	if !canSeeChannel(p.Channels, channel) {
		return 0, errNotFound
	}
	return seq, nil
}

var errNotFound = fmtError("not found")

type fmtError string

func (e fmtError) Error() string { return string(e) }

func (s *Server) handleAssign(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "incident.update") {
		return
	}
	iid := r.PathValue("id")
	seq, err := s.incidentVisible(r.Context(), p, iid)
	if err != nil {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	var body struct {
		Assignee string `json:"assignee"`
	}
	if err := readJSON(r, &body); err != nil {
		http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
		return
	}
	if _, err := s.exec(r.Context(), `UPDATE incidents SET assignee = ? WHERE seq = ?`, body.Assignee, seq); err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), p.Username, "incident.assign", iid, map[string]any{"assignee": body.Assignee})
	s.writeIncidentBySeq(w, r, seq)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "incident.update") {
		return
	}
	iid := r.PathValue("id")
	seq, err := s.incidentVisible(r.Context(), p, iid)
	if err != nil {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	var body struct {
		Status     string  `json:"status"`
		Resolution *string `json:"resolution"`
	}
	if err := readJSON(r, &body); err != nil {
		http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
		return
	}
	if !allowedStatuses[body.Status] {
		http.Error(w, `{"error":"invalid status"}`, http.StatusBadRequest)
		return
	}
	closed := body.Status == "resolved" || body.Status == "false_positive" || body.Status == "accepted_risk"
	if closed && (body.Resolution == nil || strings.TrimSpace(*body.Resolution) == "") {
		http.Error(w, `{"error":"resolution required"}`, http.StatusBadRequest)
		return
	}
	res := ""
	if body.Resolution != nil {
		res = *body.Resolution
	}
	if _, err := s.exec(r.Context(), `UPDATE incidents SET status = ?, resolution = ? WHERE seq = ?`, body.Status, res, seq); err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), p.Username, "incident.status", iid, map[string]any{"status": body.Status, "resolution": res})
	s.writeIncidentBySeq(w, r, seq)
}

func (s *Server) handleComment(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "incident.update") {
		return
	}
	iid := r.PathValue("id")
	seq, err := s.incidentVisible(r.Context(), p, iid)
	if err != nil {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	var body struct {
		Body string `json:"body"`
	}
	if err := readJSON(r, &body); err != nil {
		http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
		return
	}
	text := strings.TrimSpace(body.Body)
	if text == "" {
		http.Error(w, `{"error":"comment body required"}`, http.StatusBadRequest)
		return
	}
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z07:00")
	if _, err := s.exec(r.Context(), `INSERT INTO comments (incident_seq, ts, author, body) VALUES (?,?,?,?)`, seq, ts, p.Username, text); err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), p.Username, "incident.comment", iid, nil)
	s.writeIncidentBySeq(w, r, seq)
}

func (s *Server) writeIncidentBySeq(w http.ResponseWriter, r *http.Request, seq int64) {
	row := s.queryRow(r.Context(), `SELECT seq, created_at, event_ts, channel, source, event_type, severity,
		user_id, destination, status, outcome, rules, summary, notes, assignee, resolution, has_pan, has_sad, offline, simulated
		FROM incidents WHERE seq = ?`, seq)
	item, err := scanIncidentRow(row)
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	writeJSON(w, item)
}

func (s *Server) audit(ctx context.Context, actor, action, target string, detail map[string]any) {
	dj, _ := json.Marshal(detail)
	ts := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z07:00")
	prev := strings.Repeat("0", 64)
	var last string
	if err := s.queryRow(ctx, `SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&last); err == nil && last != "" {
		prev = last
	}
	tgt := target
	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%s", prev, ts, actor, action, tgt, string(dj))
	sum := sha256.Sum256([]byte(payload))
	h := hex.EncodeToString(sum[:])
	_, _ = s.exec(ctx, `INSERT INTO audit_log (ts, actor, action, target, detail_json, prev_hash, hash) VALUES (?,?,?,?,?,?,?)`,
		ts, actor, action, tgt, string(dj), prev, h)
}

func readJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func parseIncidentSeq(iid string) (int64, error) {
	m := incidentIDRe.FindStringSubmatch(strings.ToUpper(iid))
	if m == nil {
		return 0, errNotFound
	}
	return strconv.ParseInt(m[1], 10, 64)
}

func (s *Server) handleAgentReleases(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil || !requirePerm(w, p, "agent.manage") {
		if err != nil {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		}
		return
	}
	rows, err := s.query(r.Context(), `SELECT serial, version, ring, notes, created_by, created_at, promoted_by, promoted_at, rollback FROM agent_releases ORDER BY serial DESC LIMIT 50`)
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var serial int
		var version, ring, createdBy, createdAt string
		var notes, promotedBy, promotedAt sql.NullString
		var rollback int
		if err := rows.Scan(&serial, &version, &ring, &notes, &createdBy, &createdAt, &promotedBy, &promotedAt, &rollback); err != nil {
			continue
		}
		m := map[string]any{"serial": serial, "version": version, "ring": ring, "created_by": createdBy, "created_at": createdAt, "rollback": rollback != 0}
		if notes.Valid {
			m["notes"] = notes.String
		}
		items = append(items, m)
	}
	writeJSON(w, map[string]any{"items": items})
}

func (s *Server) handleEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil || !requirePerm(w, p, "agent.manage") {
		if err != nil {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		}
		return
	}
	rows, err := s.query(r.Context(), `SELECT label, device_group, uses_left, expires_at, created_by, created_at, revoked FROM enrollment_tokens ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var label, createdBy, createdAt string
		var deviceGroup, expiresAt sql.NullString
		var usesLeft, revoked int
		if err := rows.Scan(&label, &deviceGroup, &usesLeft, &expiresAt, &createdBy, &createdAt, &revoked); err != nil {
			continue
		}
		m := map[string]any{"label": label, "uses_left": usesLeft, "created_by": createdBy, "created_at": createdAt, "revoked": revoked != 0}
		if deviceGroup.Valid {
			m["device_group"] = deviceGroup.String
		}
		if expiresAt.Valid {
			m["expires_at"] = expiresAt.String
		}
		items = append(items, m)
	}
	writeJSON(w, map[string]any{"items": items})
}
