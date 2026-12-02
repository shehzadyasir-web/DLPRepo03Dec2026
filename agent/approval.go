package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Approval codes are issued by the DLP console after a two-person approval (dlp/agents.py):
//   DLPA1.<base64url(payload JSON)>.<base64url(Ed25519 signature over "DLPA1.<payload>")>
// The agent holds only the public key, so a code cannot be forged on the PC.

type Approval struct {
	V       int    `json:"v"`
	Req     string `json:"req"`
	AgentID string `json:"agent_id"`
	Host    string `json:"host"`
	Action  string `json:"action"`
	Exp     int64  `json:"exp"`
	Nonce   string `json:"nonce"`
	By      string `json:"by"`
}

var errBadCode = errors.New("invalid approval code")

// parseSigned verifies "<prefix>.<payload>.<sig>" with the pinned Ed25519 key and returns the payload bytes.
func parseSigned(prefix, code, pubB64 string) ([]byte, error) {
	pub, err := b64uDecode(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("no valid pinned key")
	}
	parts := strings.Split(strings.TrimSpace(code), ".")
	if len(parts) != 3 || parts[0] != prefix {
		return nil, errBadCode
	}
	sig, err := b64uDecode(parts[2])
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errBadCode
	}
	return b64uDecode(parts[1])
}

func verifyApproval(code, pubB64, agentID, host, action string, now time.Time, used *usedNonces) (*Approval, error) {
	pub, err := b64uDecode(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("agent has no valid uninstall public key configured")
	}
	parts := strings.Split(strings.TrimSpace(code), ".")
	if len(parts) != 3 || parts[0] != "DLPA1" {
		return nil, errBadCode
	}
	sig, err := b64uDecode(parts[2])
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errBadCode
	}
	pb, err := b64uDecode(parts[1])
	if err != nil {
		return nil, errBadCode
	}
	var a Approval
	if json.Unmarshal(pb, &a) != nil || a.V != 1 {
		return nil, errBadCode
	}
	switch {
	case a.AgentID != agentID:
		return nil, errors.New("code was issued for a different agent")
	case !strings.EqualFold(a.Host, host):
		return nil, errors.New("code was issued for a different computer")
	case a.Action != action:
		return nil, errors.New("code was issued for action " + a.Action)
	case now.Unix() > a.Exp:
		return nil, errors.New("code has expired")
	}
	if used != nil && !used.claim(a.Nonce) {
		return nil, errors.New("code was already used")
	}
	return &a, nil
}

// usedNonces persists consumed codes so a code works once, even across restarts.
type usedNonces struct {
	mu   sync.Mutex
	path string
	set  map[string]int64
}

func loadUsedNonces(dir string) *usedNonces {
	u := &usedNonces{path: filepath.Join(dir, "used-codes.json"), set: map[string]int64{}}
	if b, err := os.ReadFile(u.path); err == nil {
		_ = json.Unmarshal(b, &u.set)
	}
	return u
}

func (u *usedNonces) claim(n string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if n == "" {
		return false
	}
	if _, ok := u.set[n]; ok {
		return false
	}
	u.set[n] = time.Now().Unix()
	cut := time.Now().Add(-48 * time.Hour).Unix()
	for k, v := range u.set {
		if v < cut {
			delete(u.set, k)
		}
	}
	b, _ := json.Marshal(u.set)
	_ = os.WriteFile(u.path, b, 0o600)
	return true
}
