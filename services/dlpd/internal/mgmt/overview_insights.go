package mgmt

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

var defaultRiskWeights = map[string]float64{
	"open_severity":    0.22,
	"critical_age":     0.14,
	"would_block":      0.12,
	"data_exposure":    0.14,
	"agents_unhealthy": 0.13,
	"mfa_gap":          0.10,
	"compliance_fail":  0.15,
}

var sevPoints = map[string]float64{
	"critical": 100, "high": 70, "medium": 40, "low": 15,
}

func loadRiskWeights() map[string]float64 {
	out := map[string]float64{}
	for k, v := range defaultRiskWeights {
		out[k] = v
	}
	raw := os.Getenv("DLP_RISK_WEIGHTS")
	if raw == "" {
		return out
	}
	var patch map[string]float64
	if json.Unmarshal([]byte(raw), &patch) != nil {
		return out
	}
	for k, v := range patch {
		if _, ok := out[k]; ok {
			out[k] = v
		}
	}
	return out
}

func riskBand(score float64) string {
	switch {
	case score <= 39:
		return "low"
	case score <= 69:
		return "medium"
	case score <= 89:
		return "high"
	default:
		return "critical"
	}
}

func adaptiveLevel(score float64) string {
	if score >= 70 {
		return "elevated"
	}
	if score >= 40 {
		return "moderate"
	}
	return "minor"
}

func entityScore(points float64) float64 {
	s := points / 2.0
	if s > 100 {
		s = 100
	}
	return round1(s)
}

func (s *Server) ensureOverviewSnapshots() {
	_, _ = s.db.Exec(`CREATE TABLE IF NOT EXISTS overview_daily_snapshots (
		day TEXT PRIMARY KEY, risk_score REAL NOT NULL,
		risk_components_json TEXT NOT NULL DEFAULT '{}',
		compliance_json TEXT NOT NULL DEFAULT '{}', recorded_at TEXT NOT NULL)`)
}

func (s *Server) handleOverviewRisk(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "incident.read") {
		return
	}
	s.ensureOverviewSnapshots()
	days := clampDays(r.URL.Query().Get("days"))
	comp := s.riskComponents(r, p)
	wmap := loadRiskWeights()
	score := 0.0
	for k, wt := range wmap {
		score += comp[k] * wt
	}
	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}
	today := time.Now().UTC().Format("2006-01-02")
	s.upsertRiskSnapshot(today, score, comp, nil)
	trend := s.riskTrend(days)
	out := map[string]any{
		"score": round1(score), "band": riskBand(score), "weights": wmap,
		"components":          roundComponents(comp),
		"delta_7d":            s.riskDelta(score, 7),
		"delta_30d":           s.riskDelta(score, 30),
		"trend":               trend,
		"top_risky_users":     s.topRiskyUsers(r, p),
		"top_risky_endpoints": s.topRiskyEndpoints(r, p),
		"generated_at":        time.Now().UTC().Format(time.RFC3339),
	}
	writeJSON(w, out)
}

func (s *Server) handleOverviewKpis(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "incident.read") {
		return
	}
	out := s.extraKPIs(r, p)
	out["generated_at"] = time.Now().UTC().Format(time.RFC3339)
	writeJSON(w, out)
}

func (s *Server) handleOverviewComplianceRate(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.Principal(r)
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if !requirePerm(w, p, "compliance.read") {
		return
	}
	s.ensureOverviewSnapshots()
	days := clampDays(r.URL.Query().Get("days"))
	today := time.Now().UTC().Format("2006-01-02")
	var compJSON, riskComp string
	var riskScore float64
	_ = s.queryRow(r.Context(), `SELECT risk_score, risk_components_json, compliance_json FROM overview_daily_snapshots WHERE day = ?`,
		today).Scan(&riskScore, &riskComp, &compJSON)
	frameworks := map[string]any{}
	if compJSON != "" && compJSON != "{}" {
		_ = json.Unmarshal([]byte(compJSON), &frameworks)
	}
	if len(frameworks) == 0 {
		frameworks = map[string]any{
			"pci":  map[string]any{"pct": 0.0, "pass": 0, "action": 0, "fail": 0, "info": 0},
			"rmit": map[string]any{"pct": 0.0, "pass": 0, "action": 0, "fail": 0, "info": 0},
			"pdpa": map[string]any{"pct": 0.0, "pass": 0, "action": 0, "fail": 0, "info": 0},
		}
	}
	overall := 0.0
	n := 0
	for _, v := range frameworks {
		if m, ok := v.(map[string]any); ok {
			if pct, ok2 := m["pct"].(float64); ok2 {
				overall += pct
				n++
			}
		}
	}
	if n > 0 {
		overall = round1(overall / float64(n))
	}
	out := map[string]any{
		"overall_pct":  overall,
		"frameworks":   frameworks,
		"trend":        s.complianceTrend(days),
		"generated_at": time.Now().UTC().Format(time.RFC3339),
	}
	_ = riskComp
	writeJSON(w, out)
}

func clampDays(raw string) int {
	d := 90
	if raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			d = n
		}
	}
	if d < 7 {
		d = 7
	}
	if d > 90 {
		d = 90
	}
	return d
}

func (s *Server) riskComponents(r *http.Request, p *Principal) map[string]float64 {
	wh, args := channelWhere(p.Channels)
	out := map[string]float64{}

	rows, err := s.query(r.Context(), `SELECT severity, COUNT(*) AS n FROM incidents WHERE status IN ('open','in_progress')`+wh+` GROUP BY severity`, args...)
	if err == nil {
		defer rows.Close()
		sev := 0.0
		for rows.Next() {
			var sevName string
			var n int
			if rows.Scan(&sevName, &n) == nil {
				pt := sevPoints[sevName]
				if pt == 0 {
					pt = 20
				}
				sev += pt * float64(n)
			}
		}
		open := sev / 2.0
		if open > 100 {
			open = 100
		}
		out["open_severity"] = open
	}

	ageSQL := `SELECT AVG((julianday('now') - julianday(created_at)) * 24) FROM incidents WHERE severity = 'critical' AND status IN ('open','in_progress')` + wh
	if s.dialect == "postgresql" {
		ageSQL = `SELECT AVG(EXTRACT(EPOCH FROM (NOW() AT TIME ZONE 'UTC' - created_at::timestamptz)) / 3600) FROM incidents WHERE severity = 'critical' AND status IN ('open','in_progress')` + wh
	}
	var hours sql.NullFloat64
	_ = s.queryRow(r.Context(), ageSQL, args...).Scan(&hours)
	age := 0.0
	if hours.Valid {
		age = hours.Float64 / 168.0 * 100.0
		if age > 100 {
			age = 100
		}
	}
	out["critical_age"] = age

	start := time.Now().UTC().Add(-30 * 24 * time.Hour).Format("2006-01-02")
	var would int
	_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM incidents WHERE created_at >= ?`+wh+
		` AND mode = 'monitor' AND desired_action IN ('block','quarantine')`,
		append([]any{start}, args...)...).Scan(&would)
	wb := float64(would) * 4.0
	if wb > 100 {
		wb = 100
	}
	out["would_block"] = wb

	var active, stale int
	cutoff := time.Now().UTC().Add(-15 * time.Minute).Format("2006-01-02T15:04:05Z07:00")
	_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM agents WHERE status = 'active'`).Scan(&active)
	_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM agents WHERE status = 'active' AND (last_seen IS NULL OR last_seen < ?)`, cutoff).Scan(&stale)
	ah := 0.0
	if active > 0 {
		ah = float64(stale) / float64(active) * 100.0
		if ah > 100 {
			ah = 100
		}
	}
	out["agents_unhealthy"] = ah
	var nUsers, mfaEnrolled int
	_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM console_users WHERE COALESCE(disabled, 0) = 0`).Scan(&nUsers)
	if nUsers > 0 {
		_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM console_users WHERE COALESCE(disabled, 0) = 0 AND mfa_enrolled_at IS NOT NULL AND mfa_enrolled_at != ''`).Scan(&mfaEnrolled)
		out["mfa_gap"] = 100.0 - (float64(mfaEnrolled) / float64(nUsers) * 100.0)
	} else {
		out["mfa_gap"] = 0.0
	}
	out["compliance_fail"] = 0.0
	panSad := `(has_pan = 1 OR has_sad = 1)`
	if s.dialect == "postgresql" {
		panSad = `(has_pan IS TRUE OR has_sad IS TRUE)`
	}
	var exp int
	_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM incidents WHERE created_at >= ?`+wh+` AND `+panSad,
		append([]any{start}, args...)...).Scan(&exp)
	de := float64(exp) * 2.5
	if de > 100 {
		de = 100
	}
	out["data_exposure"] = de
	return out
}

func channelWhere(channels []string) (string, []any) {
	if len(channels) == 0 {
		return "", nil
	}
	args := make([]any, len(channels))
	for i, c := range channels {
		args[i] = c
	}
	return " AND channel IN (" + placeholders(len(channels)) + ")", args
}

func (s *Server) topRiskyUsers(r *http.Request, p *Principal) []map[string]any {
	wh, args := channelWhere(p.Channels)
	rows, err := s.query(r.Context(),
		`SELECT user_id, severity, COUNT(*) AS n FROM incidents WHERE status IN ('open','in_progress') AND user_id IS NOT NULL AND user_id != ''`+wh+` GROUP BY user_id, severity`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	scores := map[string]float64{}
	counts := map[string]int{}
	for rows.Next() {
		var uid, sev string
		var n int
		if rows.Scan(&uid, &sev, &n) != nil {
			continue
		}
		pt := sevPoints[sev]
		if pt == 0 {
			pt = 15
		}
		scores[uid] += pt * float64(n)
		counts[uid] += n
	}
	type kv struct {
		k string
		v float64
	}
	var list []kv
	for k, v := range scores {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].v > list[j].v })
	limit := 8
	if len(list) < limit {
		limit = len(list)
	}
	out := make([]map[string]any, 0, limit)
	for i := 0; i < limit; i++ {
		k := list[i].k
		sc := entityScore(list[i].v)
		out = append(out, map[string]any{
			"key": k, "score": sc, "band": riskBand(sc), "adaptive_level": adaptiveLevel(sc),
			"incidents": counts[k], "sparkline": []map[string]any{},
		})
	}
	return out
}

func (s *Server) topRiskyEndpoints(r *http.Request, p *Principal) []map[string]any {
	wh, args := channelWhere(p.Channels)
	rows, err := s.query(r.Context(),
		`SELECT COALESCE(NULLIF(destination,''), 'unknown') AS ep, severity, COUNT(*) AS n FROM incidents WHERE status IN ('open','in_progress')`+wh+` GROUP BY ep, severity`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	scores := map[string]float64{}
	counts := map[string]int{}
	for rows.Next() {
		var ep, sev string
		var n int
		if rows.Scan(&ep, &sev, &n) != nil || ep == "" || ep == "unknown" {
			continue
		}
		pt := sevPoints[sev]
		if pt == 0 {
			pt = 15
		}
		scores[ep] += pt * float64(n)
		counts[ep] += n
	}
	type kv struct {
		k string
		v float64
	}
	var list []kv
	for k, v := range scores {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].v > list[j].v })
	limit := 8
	if len(list) < limit {
		limit = len(list)
	}
	out := make([]map[string]any, 0, limit)
	for i := 0; i < limit; i++ {
		k := list[i].k
		sc := entityScore(list[i].v)
		out = append(out, map[string]any{
			"key": k, "score": sc, "band": riskBand(sc), "adaptive_level": adaptiveLevel(sc),
			"incidents": counts[k], "sparkline": []map[string]any{},
		})
	}
	return out
}

func (s *Server) extraKPIs(r *http.Request, p *Principal) map[string]any {
	wh, args := channelWhere(p.Channels)
	start := time.Now().UTC().Add(-30 * 24 * time.Hour).Format("2006-01-02")
	actions := map[string]int{"block": 0, "warn": 0, "audit": 0}
	rows, err := s.query(r.Context(),
		`SELECT effective_action, COUNT(*) AS n FROM incidents WHERE created_at >= ?`+wh+` GROUP BY effective_action`,
		append([]any{start}, args...)...)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var act sql.NullString
			var n int
			if rows.Scan(&act, &n) != nil {
				continue
			}
			a := strings.ToLower(act.String)
			if a == "block" || a == "quarantine" {
				actions["block"] += n
			} else if a == "warn" || a == "alert" {
				actions["warn"] += n
			} else {
				actions["audit"] += n
			}
		}
	}
	var active, stale int
	cutoff := time.Now().UTC().Add(-15 * time.Minute).Format("2006-01-02T15:04:05Z07:00")
	_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM agents WHERE status = 'active'`).Scan(&active)
	_ = s.queryRow(r.Context(), `SELECT COUNT(*) FROM agents WHERE status = 'active' AND (last_seen IS NULL OR last_seen < ?)`, cutoff).Scan(&stale)
	var policyCov any
	if active > 0 {
		policyCov = round1(float64(active-stale) / float64(active) * 100.0)
	}
	return map[string]any{
		"mttr_hours":             nil,
		"mttc_hours":             nil,
		"actions":                actions,
		"by_channel":             map[string]any{},
		"by_data_type":           map[string]int{"pan": 0, "nric_mykad": 0, "credentials": 0, "pii": 0},
		"false_positive_rate":    nil,
		"top_triggered_policies": []map[string]any{},
		"policy_coverage_pct":    policyCov,
		"mfa_coverage_pct":       nil,
	}
}

func (s *Server) upsertRiskSnapshot(day string, score float64, comp map[string]float64, compliance any) {
	now := time.Now().UTC().Format(time.RFC3339)
	cj, _ := json.Marshal(comp)
	var compJSON []byte
	if compliance != nil {
		compJSON, _ = json.Marshal(compliance)
	} else {
		compJSON = []byte("{}")
	}
	_, _ = s.db.Exec(`INSERT INTO overview_daily_snapshots(day, risk_score, risk_components_json, compliance_json, recorded_at)
		VALUES (?,?,?,?,?) ON CONFLICT(day) DO UPDATE SET risk_score = excluded.risk_score,
		risk_components_json = excluded.risk_components_json, recorded_at = excluded.recorded_at`,
		day, score, string(cj), string(compJSON), now)
}

func (s *Server) riskTrend(days int) []map[string]any {
	start := time.Now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	rows, err := s.query(context.Background(), `SELECT day, risk_score FROM overview_daily_snapshots WHERE day >= ? ORDER BY day`, start)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var day string
		var sc float64
		if rows.Scan(&day, &sc) == nil {
			out = append(out, map[string]any{"day": day, "score": round1(sc)})
		}
	}
	return out
}

func (s *Server) complianceTrend(days int) []map[string]any {
	start := time.Now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	rows, err := s.query(context.Background(), `SELECT day, compliance_json FROM overview_daily_snapshots WHERE day >= ? ORDER BY day`, start)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var day, cj string
		if rows.Scan(&day, &cj) != nil || cj == "" {
			continue
		}
		var fw map[string]map[string]any
		if json.Unmarshal([]byte(cj), &fw) != nil {
			continue
		}
		sum := 0.0
		n := 0
		row := map[string]any{"day": day}
		for k, v := range fw {
			if pct, ok := v["pct"].(float64); ok {
				sum += pct
				n++
				row[k+"_pct"] = pct
			}
		}
		if n > 0 {
			row["overall_pct"] = round1(sum / float64(n))
		}
		out = append(out, row)
	}
	return out
}

func (s *Server) riskDelta(current float64, back int) any {
	day := time.Now().UTC().AddDate(0, 0, -back).Format("2006-01-02")
	var sc float64
	err := s.queryRow(context.Background(), `SELECT risk_score FROM overview_daily_snapshots WHERE day = ?`, day).Scan(&sc)
	if err != nil {
		return nil
	}
	return round1(current - sc)
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}

func roundComponents(m map[string]float64) map[string]float64 {
	out := map[string]float64{}
	for k, v := range m {
		out[k] = round1(v)
	}
	return out
}
