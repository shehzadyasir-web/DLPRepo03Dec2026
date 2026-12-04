package mgmt

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Server struct {
	db       *sql.DB
	dialect  string
	auth     *Auth
	accounts *Accounts
	dev      bool
}

func NewServer(db *DB) *Server {
	s := &Server{db: db.DB, dialect: db.Dialect, auth: NewAuth(db.DB), dev: os.Getenv("DLP_DEV_MODE") == "1"}
	s.accounts = NewAccounts(db.DB)
	return s
}

func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/me", s.handleMe)
	mux.HandleFunc("GET /api/incidents", s.handleIncidents)
	mux.HandleFunc("GET /api/incidents/{id}", s.handleIncident)
	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("GET /api/overview/risk", s.handleOverviewRisk)
	mux.HandleFunc("GET /api/overview/compliance-rate", s.handleOverviewComplianceRate)
	mux.HandleFunc("GET /api/overview/kpis", s.handleOverviewKpis)
	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/agents", s.handleAgents)
	mux.HandleFunc("GET /api/audit", s.handleAudit)
	mux.HandleFunc("GET /api/policy/versions", s.handlePolicyVersions)
	mux.HandleFunc("GET /api/policy/versions/{ver}", s.handlePolicyVersion)
	mux.HandleFunc("GET /api/policy/custom-rules", s.handleCustomRules)
	mux.HandleFunc("POST /api/enforce/decide", s.handleEnforceDecide)
	s.RegisterWrites(mux)
	if s.accounts != nil {
		s.accounts.Register(mux)
	}
}

func (s *Server) handleCustomRules(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "policy.read") {
		return
	}
	rows, err := s.query(r.Context(), `SELECT id, name, enabled, rule_type, severity, action, channels_json,
		spec_json, scope_json, compliance_json, min_matches, updated_at, updated_by FROM custom_rules ORDER BY id`)
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, name, ruleType, severity, action, channelsJ, specJ, scopeJ, compJ, updatedAt, updatedBy string
		var enabled bool
		var minMatches int
		if err := rows.Scan(&id, &name, &enabled, &ruleType, &severity, &action, &channelsJ, &specJ, &scopeJ, &compJ,
			&minMatches, &updatedAt, &updatedBy); err != nil {
			continue
		}
		item := map[string]any{"id": id, "name": name, "enabled": enabled, "rule_type": ruleType, "severity": severity,
			"action": action, "min_matches": minMatches, "updated_at": updatedAt, "updated_by": updatedBy}
		var ch []string
		_ = json.Unmarshal([]byte(channelsJ), &ch)
		item["channels"] = ch
		var spec, scope map[string]any
		_ = json.Unmarshal([]byte(specJ), &spec)
		_ = json.Unmarshal([]byte(scopeJ), &scope)
		item["spec"] = spec
		item["scope"] = scope
		var compliance []string
		_ = json.Unmarshal([]byte(compJ), &compliance)
		item["compliance"] = compliance
		items = append(items, item)
	}
	writeJSON(w, map[string]any{"items": items})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	perms := permList(p.Roles)
	ch := p.Channels
	if len(ch) == 0 {
		ch = []string{"network", "email", "endpoint", "cloud"}
	}
	writeJSON(w, map[string]any{
		"username": p.Username, "roles": p.Roles, "channels": ch, "permissions": perms,
		"simulated_enforcement": false, "scope_enforcement": true, "dev_mode": s.dev,
		"auth_method": p.AuthMethod, "mfa": p.MFA, "step_up_seconds": 900,
	})
}

func permList(roles []string) []string {
	seen := map[string]bool{}
	for _, r := range roles {
		for p := range rolePerms[r] {
			seen[p] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	// sort for stable tests
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "incident.read") {
		return
	}
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, e := strconv.Atoi(v); e == nil {
			limit = n
		}
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 500 {
		limit = 500
	}
	cursor := r.URL.Query().Get("cursor")
	args := []any{}
	where := "WHERE 1=1"
	if len(p.Channels) > 0 {
		where += channelIn("channel", p.Channels, &args)
	}
	if cursor != "" {
		if seq, e := strconv.Atoi(cursor); e == nil {
			where += " AND seq < ?"
			args = append(args, seq)
		}
	}
	args = append(args, limit+1)
	q := `SELECT seq, created_at, event_ts, channel, source, event_type, severity, user_id, destination,
		status, outcome, rules, summary, notes, assignee, resolution, has_pan, has_sad, offline, simulated
		FROM incidents ` + where + ` ORDER BY seq DESC LIMIT ?`
	rows, err := s.query(r.Context(), q, args...)
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var item map[string]any
		if item, err = scanIncident(rows); err != nil {
			http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
			return
		}
		if ch, _ := item["channel"].(string); !canSeeChannel(p.Channels, ch) {
			continue
		}
		items = append(items, item)
	}
	var next any = nil
	if len(items) > limit {
		next = items[limit-1]["seq"]
		items = items[:limit]
	}
	writeJSON(w, map[string]any{"items": items, "next_cursor": next})
}

var incidentIDRe = regexp.MustCompile(`^INC-(\d+)$`)

func (s *Server) handleIncident(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "incident.read") {
		return
	}
	id := r.PathValue("id")
	m := incidentIDRe.FindStringSubmatch(strings.ToUpper(id))
	if m == nil {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	seq, _ := strconv.ParseInt(m[1], 10, 64)
	row := s.queryRow(r.Context(), `SELECT seq, created_at, event_ts, channel, source, event_type, severity,
		user_id, destination, status, outcome, rules, summary, notes, assignee, resolution, has_pan, has_sad, offline, simulated
		FROM incidents WHERE seq = ?`, seq)
	item, err := scanIncidentRow(row)
	if err == sql.ErrNoRows {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	if ch, _ := item["channel"].(string); !canSeeChannel(p.Channels, ch) {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	writeJSON(w, item)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "incident.read") {
		return
	}
	args := []any{}
	where := ""
	if len(p.Channels) > 0 {
		where = " WHERE channel IN (" + placeholders(len(p.Channels)) + ")"
		for _, c := range p.Channels {
			args = append(args, c)
		}
	}
	cut24 := time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02T15:04:05Z07:00")
	var new24 int
	_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM incidents`+where+` AND created_at >= ?`, append(args, cut24)...).Scan(&new24)
	openWhere := " WHERE status IN ('open','in_progress')"
	if len(p.Channels) > 0 {
		openWhere += " AND channel IN (" + placeholders(len(p.Channels)) + ")"
	}
	var openTotal int
	_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM incidents`+openWhere, args...).Scan(&openTotal)
	out := map[string]any{"new_24h": new24, "open_total": openTotal}
	if p.Can("agent.manage") {
		var total, active, stale int
		cutoff := time.Now().UTC().Add(-15 * time.Minute).Format("2006-01-02T15:04:05Z07:00")
		_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM agents`).Scan(&total)
		_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM agents WHERE status = 'active'`).Scan(&active)
		_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM agents WHERE status = 'active' AND (last_seen IS NULL OR last_seen < ?)`, cutoff).Scan(&stale)
		out["agents"] = map[string]any{"total": total, "active": active, "stale": stale, "healthy": active - stale,
			"enrolled": total}
	}
	writeJSON(w, out)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "incident.read") {
		return
	}
	writeJSON(w, map[string]any{"note": "stats delegated to Flask until full port"})
}

func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "agent.manage") {
		return
	}
	rows, err := s.query(r.Context(), `SELECT agent_id, host, os, arch, version, last_user, first_seen, last_seen,
		status, queue_depth, tamper_count, last_tamper, protection FROM agents ORDER BY host LIMIT 5000`)
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	cutoff := time.Now().UTC().Add(-15 * time.Minute)
	for rows.Next() {
		var aid, host, osn, arch, ver, lastUser, firstSeen, lastSeen, status, protection sql.NullString
		var queue, tamper int
		var lastTamper sql.NullString
		if err := rows.Scan(&aid, &host, &osn, &arch, &ver, &lastUser, &firstSeen, &lastSeen, &status, &queue, &tamper, &lastTamper,
			&protection); err != nil {
			continue
		}
		m := map[string]any{
			"agent_id": aid.String, "host": host.String, "os": osn.String, "arch": arch.String, "version": ver.String,
			"last_user": lastUser.String, "first_seen": firstSeen.String, "last_seen": lastSeen.String, "status": status.String,
			"queue_depth": queue, "tamper_count": tamper,
		}
		if lastTamper.Valid {
			m["last_tamper"] = lastTamper.String
		}
		m["protection"] = parseJSONObj(protection.String)
		m["channels"] = map[string]any{}
		stale := status.String == "active"
		if t, e := time.Parse(time.RFC3339, lastSeen.String); e == nil {
			stale = stale && t.Before(cutoff)
		}
		m["stale"] = stale
		m["pending_requests"] = []any{}
		items = append(items, m)
	}
	writeJSON(w, map[string]any{"items": items, "summary": agentSummary(items)})
}

func agentSummary(items []map[string]any) map[string]any {
	active, stale := 0, 0
	for _, a := range items {
		if a["status"] == "active" {
			active++
			if b, _ := a["stale"].(bool); b {
				stale++
			}
		}
	}
	return map[string]any{"total": len(items), "active": active, "stale": stale, "healthy": active - stale}
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "audit.read") {
		return
	}
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, e := strconv.Atoi(v); e == nil {
			limit = n
		}
	}
	if limit > 1000 {
		limit = 1000
	}
	action := r.URL.Query().Get("action")
	args := []any{}
	sql := "SELECT seq, ts, actor, action, target, detail_json FROM audit_log WHERE 1=1"
	if action != "" {
		sql += " AND action = ?"
		args = append(args, action)
	}
	sql += " ORDER BY seq DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.query(r.Context(), sql, args...)
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	entries := []map[string]any{}
	for rows.Next() {
		var seq int64
		var ts, actor, act, target, detail string
		if err := rows.Scan(&seq, &ts, &actor, &act, &target, &detail); err != nil {
			continue
		}
		entries = append(entries, map[string]any{
			"seq": seq, "ts": ts, "actor": actor, "action": act, "target": target,
			"detail": parseJSONObj(detail),
		})
	}
	writeJSON(w, map[string]any{"entries": entries})
}

func (s *Server) handlePolicyVersions(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "policy.read") {
		return
	}
	rows, err := s.query(r.Context(), `SELECT version, status, author, created_at, comment, approved_by,
		activated_at, parent_version, pilot_groups, pilot_by, pilot_at, pilot_ended_at FROM policy_versions ORDER BY version DESC`)
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	versions := []map[string]any{}
	var activeVer any = nil
	for rows.Next() {
		var version int
		var status, author, created, comment, approved, activated, parent, pilotGroups, pilotBy, pilotAt, pilotEnd sql.NullString
		if err := rows.Scan(&version, &status, &author, &created, &comment, &approved, &activated, &parent, &pilotGroups,
			&pilotBy, &pilotAt, &pilotEnd); err != nil {
			continue
		}
		if status.String == "active" {
			activeVer = version
		}
		m := map[string]any{
			"version": version, "status": status.String, "author": author.String, "created_at": created.String,
			"comment": comment.String,
		}
		if approved.Valid {
			m["approved_by"] = approved.String
		}
		if activated.Valid {
			m["activated_at"] = activated.String
		}
		if parent.Valid {
			m["parent_version"] = parent.String
		}
		if pilotGroups.Valid && pilotGroups.String != "" {
			m["pilot_groups"] = parseJSONAny(pilotGroups.String)
		}
		versions = append(versions, m)
	}
	writeJSON(w, map[string]any{"versions": versions, "active": activeVer})
}

func (s *Server) handlePolicyVersion(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "policy.read") {
		return
	}
	ver, _ := strconv.Atoi(r.PathValue("ver"))
	var yamlText, status, author, created, comment string
	err = s.queryRow(r.Context(), `SELECT yaml, status, author, created_at, comment FROM policy_versions WHERE version = ?`, ver).
		Scan(&yamlText, &status, &author, &created, &comment)
	if err == sql.ErrNoRows {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, `{"error":"database"}`, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"version": ver, "status": status, "author": author, "created_at": created, "comment": comment, "yaml": yamlText})
}

func scanIncident(rows *sql.Rows) (map[string]any, error) {
	return scanIncidentRow(rows)
}

type scannable interface {
	Scan(dest ...any) error
}

func scanIncidentRow(row scannable) (map[string]any, error) {
	var seq int64
	var created, eventTs, channel, source, eventType, severity, userID, dest, status, outcome, rules, summary, notes, assignee, resolution sql.NullString
	var hasPan, hasSad, offline, simulated int
	if err := row.Scan(&seq, &created, &eventTs, &channel, &source, &eventType, &severity, &userID, &dest, &status, &outcome,
		&rules, &summary, &notes, &assignee, &resolution, &hasPan, &hasSad, &offline, &simulated); err != nil {
		return nil, err
	}
	item := map[string]any{
		"seq": seq, "id": fmt.Sprintf("INC-%08d", seq), "created_at": created.String, "event_ts": eventTs.String,
		"channel": channel.String, "source": source.String, "event_type": eventType.String, "severity": severity.String,
		"user": userID.String, "destination": dest.String, "status": status.String, "outcome": outcome.String,
		"rules": parseJSONAny(rules.String), "summary": parseJSONAny(summary.String), "notes": parseJSONAny(notes.String),
		"has_pan": hasPan != 0, "has_sad": hasSad != 0, "offline": offline != 0, "simulated": simulated != 0,
	}
	if assignee.Valid {
		item["assignee"] = assignee.String
	}
	if resolution.Valid {
		item["resolution"] = resolution.String
	}
	return item, nil
}

func channelIn(col string, chans []string, args *[]any) string {
	parts := placeholders(len(chans))
	for _, c := range chans {
		*args = append(*args, c)
	}
	return fmt.Sprintf(" AND %s IN (%s)", col, parts)
}

func placeholders(n int) string {
	if n <= 0 {
		return "?"
	}
	s := make([]string, n)
	for i := range s {
		s[i] = "?"
	}
	return strings.Join(s, ",")
}

func parseJSONAny(s string) any {
	if s == "" {
		return nil
	}
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return s
	}
	return v
}

func parseJSONObj(s string) map[string]any {
	v := parseJSONAny(s)
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}