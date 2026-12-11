package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config is written once by `dlp-agent install` into the protected data directory
// (%ProgramData%\DLPAgent\config.json). The service token is stored encrypted with DPAPI (machine scope).
type Config struct {
	ClientCertPEM           string   `json:"client_cert_pem,omitempty"`
	ClientKeyProtected      string   `json:"client_key_protected,omitempty"`
	AgentID                 string   `json:"agent_id"`
	ServerURL               string   `json:"server_url"`
	TokenProtected          string   `json:"token_protected"`      // base64(DPAPI(token))
	CAFile                  string   `json:"ca_file,omitempty"`    // extra CA (PEM) for a private PKI
	AuthorizedGroups        []string `json:"authorized_groups"`    // e.g. ACME\Domain Admins (display)
	AuthorizedSIDs          []string `json:"authorized_sids"`      // resolved at install time, used in ACLs
	UninstallPubKey         string   `json:"uninstall_public_key"` // Ed25519, base64url raw 32 bytes
	EnforcementLocal        bool     `json:"enforcement_allowed"`  // local opt-in; server mode must also be enforce
	MaxContentBytes         int64    `json:"max_content_bytes"`    // files larger than this: metadata + hash only
	HeartbeatSeconds        int      `json:"heartbeat_seconds"`
	SpoolMaxEvents          int      `json:"spool_max_events"`
	InsecureSkipTLS         bool     `json:"insecure_skip_tls_verify,omitempty"` // dev only; refused for https in prod
	Dev                     bool     `json:"dev,omitempty"`
	Enrolled                bool     `json:"enrolled"` // TokenProtected holds a per-device credential
	DeviceGroup             string   `json:"device_group,omitempty"`
	MonitorShares           bool     `json:"monitor_network_shares"` // mapped drives / UNC targets (opt-in)
	MonitorSync             bool     `json:"monitor_cloud_sync"`     // OneDrive/Dropbox/Box/iCloud folders
	MonitorPrint            bool     `json:"monitor_printing"`       // spooler job audit (metadata)
	BrowserExtension        bool     `json:"browser_extension"`      // native-messaging host registered
	VdiMode                 bool     `json:"vdi_mode,omitempty"`     // non-persistent desktop; server dedupes agent_id
	GoldenImageID           string   `json:"golden_image_id,omitempty"`
	MinifilterScanTimeoutMs uint32   `json:"minifilter_scan_timeout_ms,omitempty"`
	MinifilterFailOpen      *bool    `json:"minifilter_fail_open,omitempty"`
}

func defaultConfig() *Config {
	return &Config{MaxContentBytes: 20 << 20, HeartbeatSeconds: 60, SpoolMaxEvents: 20000}
}

func newAgentID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "ag-" + hex.EncodeToString(b)
}

func (c *Config) Validate() error {
	var p []string
	if !strings.HasPrefix(c.ServerURL, "https://") && !(c.Dev && strings.HasPrefix(c.ServerURL, "http://")) {
		p = append(p, "server_url must be https:// (http:// only with --dev)")
	}
	if len(c.AgentID) < 8 {
		p = append(p, "agent_id missing")
	}
	if c.TokenProtected == "" {
		p = append(p, "agent credential missing (enroll with --enroll-token)")
	}
	if c.UninstallPubKey != "" {
		if b, err := b64uDecode(c.UninstallPubKey); err != nil || len(b) != 32 {
			p = append(p, "uninstall_public_key must be a base64url Ed25519 public key")
		}
	}
	if c.InsecureSkipTLS && !c.Dev {
		p = append(p, "insecure_skip_tls_verify is only allowed with --dev")
	}
	if len(p) > 0 {
		return errors.New(strings.Join(p, "; "))
	}
	return nil
}

func loadConfig(dir string) (*Config, []byte, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, nil, err
	}
	c := defaultConfig()
	if err := json.Unmarshal(raw, c); err != nil {
		return nil, nil, fmt.Errorf("config.json: %w", err)
	}
	return c, raw, c.Validate()
}

func saveConfig(dir string, c *Config) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := filepath.Join(dir, "config.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "config.json"))
}

func (c *Config) Token() (string, error) {
	blob, err := base64.StdEncoding.DecodeString(c.TokenProtected)
	if err != nil {
		return "", err
	}
	t, err := unprotectSecret(blob)
	return string(t), err
}

func (c *Config) SetToken(t string) error {
	blob, err := protectSecret([]byte(t))
	if err != nil {
		return err
	}
	c.TokenProtected = base64.StdEncoding.EncodeToString(blob)
	return nil
}

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func b64uDecode(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	return base64.RawURLEncoding.DecodeString(s)
}
