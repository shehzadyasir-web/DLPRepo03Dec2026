package mgmt

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

type Principal struct {
	Username   string
	Roles      []string
	Channels   []string
	AuthMethod string
	MFA        bool
}

func (p Principal) Can(perm string) bool { return can(p.Roles, perm) }

func tokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

type staticUser struct {
	username string
	roles    []string
	channels []string
	tokenSha string
}

func loadStaticUsers(path string) ([]staticUser, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseUsersYAML(raw)
}

func parseUsersYAML(raw []byte) ([]staticUser, error) {
	type row struct {
		Roles       []string `yaml:"roles"`
		Channels    []string `yaml:"channels"`
		TokenSHA256 string   `yaml:"token_sha256"`
	}
	var doc struct {
		Users map[string]row `yaml:"users"`
	}
	if err := yamlUnmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make([]staticUser, 0, len(doc.Users))
	for u, r := range doc.Users {
		out = append(out, staticUser{username: u, roles: r.Roles, channels: r.Channels, tokenSha: r.TokenSHA256})
	}
	return out, nil
}

// yamlUnmarshal is filled in yaml.go
func yamlUnmarshal(data []byte, v any) error { return yamlDecode(data, v) }

type Auth struct {
	db           *sql.DB
	idleMinutes  int
	staticHumans bool
	staticUsers  []staticUser
}

func NewAuth(db *sql.DB) *Auth {
	idle := 15
	if v := os.Getenv("DLP_SESSION_IDLE_MINUTES"); v != "" {
		fmt.Sscanf(v, "%d", &idle)
	}
	dev := os.Getenv("DLP_DEV_MODE") == "1"
	static := dev && os.Getenv("DLP_ALLOW_STATIC_HUMAN_TOKENS") == "1"
	var su []staticUser
	if path := os.Getenv("DLP_USERS_FILE"); path != "" {
		if u, err := loadStaticUsers(path); err == nil {
			su = u
		}
	}
	return &Auth{db: db, idleMinutes: idle, staticHumans: static, staticUsers: su}
}

func (a *Auth) Principal(r *http.Request) (*Principal, error) {
	tok := bearer(r)
	if tok == "" {
		return nil, fmt.Errorf("unauthorized")
	}
	if strings.HasPrefix(tok, "dlps_") {
		return a.sessionPrincipal(tok)
	}
	if p := a.staticPrincipal(tok); p != nil {
		return p, nil
	}
	return nil, fmt.Errorf("unauthorized")
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
}

func (a *Auth) staticPrincipal(tok string) *Principal {
	h := tokenHash(tok)
	for _, u := range a.staticUsers {
		if u.tokenSha != h {
			continue
		}
		human := false
		for _, r := range u.roles {
			if r != "ingest_service" {
				human = true
				break
			}
		}
		if human && !a.staticHumans {
			return nil
		}
		return &Principal{Username: u.username, Roles: u.roles, Channels: u.channels, AuthMethod: "static", MFA: false}
	}
	return nil
}

func (a *Auth) sessionPrincipal(tok string) (*Principal, error) {
	if a.db == nil {
		return nil, fmt.Errorf("no database")
	}
	hash := tokenHash(tok)
	row := a.db.QueryRowContext(context.Background(),
		`SELECT s.kind, s.expires_at, s.last_seen, u.username, u.roles, u.channels, u.disabled
		 FROM console_sessions s JOIN console_users u ON u.username = s.username WHERE s.token_hash = ?`, hash)
	var kind, expires, lastSeen, username, rolesJSON, channelsJSON string
	var disabled int
	if err := row.Scan(&kind, &expires, &lastSeen, &username, &rolesJSON, &channelsJSON, &disabled); err != nil {
		return nil, fmt.Errorf("unauthorized")
	}
	if kind != "full" || disabled != 0 {
		return nil, fmt.Errorf("unauthorized")
	}
	now := time.Now().UTC()
	if t, err := time.Parse(time.RFC3339, expires); err == nil && !t.After(now) {
		return nil, fmt.Errorf("unauthorized")
	}
	if t, err := time.Parse(time.RFC3339, lastSeen); err == nil && now.Sub(t) > time.Duration(a.idleMinutes)*time.Minute {
		return nil, fmt.Errorf("unauthorized")
	}
	var roles, channels []string
	_ = json.Unmarshal([]byte(rolesJSON), &roles)
	_ = json.Unmarshal([]byte(channelsJSON), &channels)
	return &Principal{Username: username, Roles: roles, Channels: channels, AuthMethod: "local-mfa", MFA: true}, nil
}

func requirePerm(w http.ResponseWriter, p *Principal, perm string) bool {
	if p == nil || !p.Can(perm) {
		http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
		return false
	}
	return true
}