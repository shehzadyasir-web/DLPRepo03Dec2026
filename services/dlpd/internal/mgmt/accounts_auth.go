package mgmt

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/fernet/fernet-go"
)

const (
	lockMinutes     = 30
	maxFailures     = 5
	pendingMinutes  = 5
	enrollMinutes   = 10
	sessionMaxHours = 12
)

type Accounts struct {
	db          *sql.DB
	idleMinutes int
}

func NewAccounts(db *sql.DB) *Accounts {
	idle := 15
	if v := os.Getenv("DLP_SESSION_IDLE_MINUTES"); v != "" {
		fmt.Sscanf(v, "%d", &idle)
	}
	return &Accounts{db: db, idleMinutes: idle}
}

func (a *Accounts) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/login", a.handleLogin)
	mux.HandleFunc("POST /api/auth/mfa/enroll/start", a.handleEnrollStart)
	mux.HandleFunc("POST /api/auth/mfa/enroll/finish", a.handleEnrollFinish)
	mux.HandleFunc("POST /api/auth/mfa/verify", a.handleVerify)
	mux.HandleFunc("GET /api/auth/config", a.handleAuthConfig)
}

func (a *Accounts) handleAuthConfig(w http.ResponseWriter, r *http.Request) {
	dev := os.Getenv("DLP_DEV_MODE") == "1"
	writeJSON(w, map[string]any{
		"local_accounts": true,
		"require_mfa":    true,
		"static_tokens":  dev && os.Getenv("DLP_ALLOW_STATIC_HUMAN_TOKENS") == "1",
	})
}

func (a *Accounts) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		NewPassword string `json:"new_password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	ip := r.RemoteAddr
	username := strings.ToLower(strings.TrimSpace(body.Username))
	u, loadErr := a.loadUser(username)
	if loadErr != nil || u == nil || !verifyScryptPassword(body.Password, u.passwordHash) {
		a.recordFailure(u, "bad_password", ip)
		http.Error(w, `{"error":"invalid username, password or code"}`, http.StatusUnauthorized)
		return
	}
	if err := a.checkUsable(u); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), 423)
		return
	}
	if u.mustChange {
		if body.NewPassword == "" {
			writeJSON(w, map[string]any{"status": "password_change_required"})
			return
		}
		if probs := passwordProblems(body.NewPassword, username); len(probs) > 0 {
			http.Error(w, fmt.Sprintf(`{"error":"new password rejected: %s"}`, strings.Join(probs, "; ")), http.StatusBadRequest)
			return
		}
		if passwordReuse(body.NewPassword, u.passwordHash, u.passwordHistory) {
			http.Error(w, `{"error":"new password rejected: must not reuse recent passwords"}`, http.StatusBadRequest)
			return
		}
		newHash, err := hashPassword(body.NewPassword)
		if err != nil {
			http.Error(w, `{"error":"password hash failed"}`, http.StatusInternalServerError)
			return
		}
		hist := append([]string{u.passwordHash}, u.passwordHistory...)
		if len(hist) > passwordHistoryN-1 {
			hist = hist[:passwordHistoryN-1]
		}
		histJSON, _ := json.Marshal(hist)
		now := time.Now().UTC().Format(time.RFC3339)
		_, _ = a.db.ExecContext(r.Context(), `UPDATE console_users SET password_hash = ?, must_change_password = 0,
			password_history = ?, updated_at = ? WHERE username = ?`, newHash, string(histJSON), now, u.username)
		a.audit(u.username, "user.password_change", u.username, map[string]any{"forced": true})
		u, _ = a.loadUser(u.username)
	}
	if !u.mfaEnrolled {
		tok := a.newSession(u.username, "enroll", enrollMinutes, ip, nil)
		writeJSON(w, map[string]any{"status": "enroll_required", "enroll_token": tok})
		return
	}
	tok := a.newSession(u.username, "pending_mfa", pendingMinutes, ip, nil)
	writeJSON(w, map[string]any{"status": "mfa_required", "mfa_token": tok})
}

func (a *Accounts) handleEnrollStart(w http.ResponseWriter, r *http.Request) {
	s, err := a.session(r, "enroll")
	if err != nil {
		http.Error(w, `{"error":"session expired; sign in again"}`, http.StatusUnauthorized)
		return
	}
	secret := newTOTPSecret()
	enc, err := fernetEncrypt(secret)
	if err != nil {
		http.Error(w, `{"error":"encryption unavailable"}`, http.StatusServiceUnavailable)
		return
	}
	_, _ = a.db.ExecContext(r.Context(), `UPDATE console_users SET totp_pending_enc = ? WHERE username = ?`, enc, s.username)
	uri := otpauthURI(s.username, secret)
	writeJSON(w, map[string]any{"secret": secret, "otpauth_uri": uri, "qr_svg": nil})
}

func (a *Accounts) handleEnrollFinish(w http.ResponseWriter, r *http.Request) {
	s, err := a.session(r, "enroll")
	if err != nil {
		http.Error(w, `{"error":"session expired; sign in again"}`, http.StatusUnauthorized)
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	u, err := a.loadUser(s.username)
	if err != nil {
		http.Error(w, `{"error":"invalid username, password or code"}`, http.StatusUnauthorized)
		return
	}
	if u.totpPending == "" {
		http.Error(w, `{"error":"start enrollment first"}`, http.StatusBadRequest)
		return
	}
	secret, err := fernetDecrypt(u.totpPending)
	if err != nil {
		http.Error(w, `{"error":"invalid username, password or code"}`, http.StatusUnauthorized)
		return
	}
	step, ok := verifyTOTP(secret, body.Code, nil, time.Now().UTC(), 1)
	if !ok {
		a.recordFailure(u, "bad_enroll_code", r.RemoteAddr)
		http.Error(w, `{"error":"code did not match; check the device clock and try again"}`, http.StatusUnauthorized)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	codes := recoveryCodes(10)
	hashes, _ := json.Marshal(recoveryHashes(codes))
	_, _ = a.db.ExecContext(r.Context(), `UPDATE console_users SET totp_secret_enc = ?, totp_pending_enc = NULL,
		totp_last_step = ?, mfa_enrolled_at = ?, recovery_hashes = ? WHERE username = ?`,
		u.totpPending, step, now, string(hashes), u.username)
	a.dropSession(s.tokenHash)
	a.audit(u.username, "user.mfa_enrolled", u.username, map[string]any{"method": "totp"})
	tok := a.issueFull(u.username, r.RemoteAddr)
	writeJSON(w, map[string]any{"session_token": tok, "recovery_codes": codes})
}

func (a *Accounts) handleVerify(w http.ResponseWriter, r *http.Request) {
	s, err := a.session(r, "pending_mfa")
	if err != nil {
		http.Error(w, `{"error":"session expired; sign in again"}`, http.StatusUnauthorized)
		return
	}
	var body struct {
		Code         string `json:"code"`
		RecoveryCode string `json:"recovery_code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	u, err := a.loadUser(s.username)
	if err != nil || a.checkSecondFactor(u, body.Code, body.RecoveryCode, r.RemoteAddr) != nil {
		http.Error(w, `{"error":"invalid username, password or code"}`, http.StatusUnauthorized)
		return
	}
	a.dropSession(s.tokenHash)
	tok := a.issueFull(u.username, r.RemoteAddr)
	writeJSON(w, map[string]any{"session_token": tok})
}

type consoleUser struct {
	username        string
	passwordHash    string
	passwordHistory []string
	disabled        bool
	mustChange      bool
	mfaEnrolled     bool
	totpSecret      string
	totpPending     string
	totpLastStep    sql.NullInt64
	recoveryJSON    string
	failed          int
	lockedUntil     sql.NullString
}

func (a *Accounts) loadUser(username string) (*consoleUser, error) {
	row := a.db.QueryRowContext(context.Background(), `SELECT username, password_hash, disabled, must_change_password,
		mfa_enrolled_at, totp_secret_enc, totp_pending_enc, totp_last_step, recovery_hashes, failed_attempts, locked_until,
		COALESCE(password_history, '[]')
		FROM console_users WHERE username = ?`, username)
	var u consoleUser
	var disabled, must int
	var mfaAt sql.NullString
	var totpSec, totpPend sql.NullString
	var histJSON string
	if err := row.Scan(&u.username, &u.passwordHash, &disabled, &must, &mfaAt, &totpSec, &totpPend, &u.totpLastStep,
		&u.recoveryJSON, &u.failed, &u.lockedUntil, &histJSON); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(histJSON), &u.passwordHistory)
	u.disabled = disabled != 0
	u.mustChange = must != 0
	u.mfaEnrolled = mfaAt.Valid && mfaAt.String != ""
	if totpSec.Valid {
		u.totpSecret = totpSec.String
	}
	if totpPend.Valid {
		u.totpPending = totpPend.String
	}
	return &u, nil
}

func (a *Accounts) checkUsable(u *consoleUser) error {
	if u == nil || u.disabled {
		return fmt.Errorf("invalid username, password or code")
	}
	if u.lockedUntil.Valid {
		if t, err := time.Parse(time.RFC3339, u.lockedUntil.String); err == nil && t.After(time.Now().UTC()) {
			return fmt.Errorf("account temporarily locked after repeated failures; try later or ask an administrator")
		}
	}
	return nil
}

func (a *Accounts) recordFailure(u *consoleUser, reason, ip string) {
	if u == nil {
		a.audit("anonymous", "auth.failure", "", map[string]any{"reason": reason, "ip": ip})
		return
	}
	n := u.failed + 1
	var locked *string
	if n >= maxFailures {
		lu := time.Now().UTC().Add(lockMinutes * time.Minute).Format(time.RFC3339)
		locked = &lu
		n = 0
	}
	_, _ = a.db.ExecContext(context.Background(), `UPDATE console_users SET failed_attempts = ?, locked_until = ? WHERE username = ?`,
		n, locked, u.username)
	a.audit(u.username, "auth.failure", u.username, map[string]any{"reason": reason, "ip": ip, "attempt": u.failed + 1})
	if locked != nil {
		_, _ = a.db.ExecContext(context.Background(), `DELETE FROM console_sessions WHERE username = ?`, u.username)
		a.audit("system", "auth.lockout", u.username, map[string]any{"minutes": lockMinutes})
	}
}

func (a *Accounts) checkSecondFactor(u *consoleUser, code, recovery string, ip string) error {
	if recovery != "" {
		return a.useRecovery(u, recovery, ip)
	}
	if u.totpSecret == "" {
		return fmt.Errorf("no totp")
	}
	plain, err := fernetDecrypt(u.totpSecret)
	if err != nil {
		return err
	}
	var last *int64
	if u.totpLastStep.Valid {
		last = &u.totpLastStep.Int64
	}
	step, ok := verifyTOTP(plain, code, last, time.Now().UTC(), 1)
	if !ok {
		a.recordFailure(u, "bad_totp", ip)
		return fmt.Errorf("bad")
	}
	res, err := a.db.ExecContext(context.Background(), `UPDATE console_users SET totp_last_step = ? WHERE username = ? AND (totp_last_step IS NULL OR totp_last_step < ?)`,
		step, u.username, step)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		a.recordFailure(u, "totp_replay", ip)
		return fmt.Errorf("replay")
	}
	return nil
}

func (a *Accounts) useRecovery(u *consoleUser, code, ip string) error {
	h := sha256Hex(code)
	var hashes []string
	_ = json.Unmarshal([]byte(u.recoveryJSON), &hashes)
	found := -1
	for i, x := range hashes {
		if x == h {
			found = i
			break
		}
	}
	if found < 0 {
		a.recordFailure(u, "bad_recovery_code", ip)
		return fmt.Errorf("bad")
	}
	hashes = append(hashes[:found], hashes[found+1:]...)
	js, _ := json.Marshal(hashes)
	_, _ = a.db.ExecContext(context.Background(), `UPDATE console_users SET recovery_hashes = ? WHERE username = ?`, string(js), u.username)
	a.audit(u.username, "auth.recovery_code_used", u.username, map[string]any{"remaining": len(hashes), "ip": ip})
	return nil
}

type sess struct {
	tokenHash string
	username  string
	kind      string
}

func (a *Accounts) session(r *http.Request, kind string) (*sess, error) {
	tok := bearer(r)
	if !strings.HasPrefix(tok, "dlps_") {
		return nil, fmt.Errorf("bad")
	}
	hash := sha256Hex(tok)
	row := a.db.QueryRowContext(r.Context(), `SELECT token_hash, username, kind, expires_at FROM console_sessions WHERE token_hash = ?`, hash)
	var s sess
	var exp string
	if err := row.Scan(&s.tokenHash, &s.username, &s.kind, &exp); err != nil {
		return nil, err
	}
	if s.kind != kind {
		return nil, fmt.Errorf("bad kind")
	}
	if t, err := time.Parse(time.RFC3339, exp); err != nil || !t.After(time.Now().UTC()) {
		return nil, fmt.Errorf("expired")
	}
	return &s, nil
}

func (a *Accounts) newSession(username, kind string, minutes int, ip string, mfaAt *time.Time) string {
	tok := sessionToken()
	now := time.Now().UTC()
	exp := now.Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339)
	var mfaS sql.NullString
	if mfaAt != nil {
		mfaS.String = mfaAt.Format(time.RFC3339)
		mfaS.Valid = true
	}
	_, _ = a.db.ExecContext(context.Background(), `INSERT INTO console_sessions(token_hash, username, kind, created_at, expires_at, last_seen, mfa_at, ip)
		VALUES (?,?,?,?,?,?,?,?)`, sha256Hex(tok), username, kind, now.Format(time.RFC3339), exp, now.Format(time.RFC3339), mfaS, ip)
	return tok
}

func (a *Accounts) issueFull(username, ip string) string {
	now := time.Now().UTC()
	_, _ = a.db.ExecContext(context.Background(), `UPDATE console_users SET failed_attempts = 0, locked_until = NULL, last_login_at = ? WHERE username = ?`,
		now.Format(time.RFC3339), username)
	a.audit(username, "auth.login", username, map[string]any{"method": "password+totp", "ip": ip})
	return a.newSession(username, "full", sessionMaxHours*60, ip, &now)
}

func (a *Accounts) dropSession(hash string) {
	_, _ = a.db.ExecContext(context.Background(), `DELETE FROM console_sessions WHERE token_hash = ?`, hash)
}

func sessionToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return "dlps_" + base64.RawURLEncoding.EncodeToString(b)
}

func recoveryCodes(n int) []string {
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = randHex(4) + "-" + randHex(4)
	}
	return out
}

func recoveryHashes(codes []string) []string {
	out := make([]string, len(codes))
	for i, c := range codes {
		out[i] = sha256Hex(c)
	}
	return out
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func otpauthURI(user, secret string) string {
	return fmt.Sprintf("otpauth://totp/DLP%%20Console:%s?secret=%s&issuer=DLP+Console&algorithm=SHA1&digits=6&period=30", user, secret)
}

func (a *Accounts) audit(actor, action, target string, detail map[string]any) {
	js, _ := json.Marshal(detail)
	_, _ = a.db.ExecContext(context.Background(), `INSERT INTO audit_log(ts, actor, action, target, detail_json) VALUES (?,?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339), actor, action, target, string(js))
}

func fernetEncrypt(plain string) (string, error) {
	keys, err := fernetKeys()
	if err != nil || len(keys) == 0 {
		return "", fmt.Errorf("no keys")
	}
	tok, err := fernet.EncryptAndSign([]byte(plain), keys[0])
	if err != nil {
		return "", err
	}
	return string(tok), nil
}