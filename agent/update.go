package main

// Signed self-update with staged rollout and automatic rollback.
//
//  1. The heartbeat answer carries update_serial (the newest release for this device's ring).
//  2. If it is higher than the last applied serial, the agent fetches the DLPU1 manifest, verifies the Ed25519
//     signature with the key pinned at install, and refuses a serial it has already applied (anti-replay and
//     anti-downgrade; a rollback is a newer, signed release that carries an older build).
//  3. The binary for this architecture is downloaded from the DLP server only, size- and SHA-256-checked
//     against the signed manifest, written next to the running executable, then swapped in:
//     dlp-agent.exe -> dlp-agent.prev.exe, new -> dlp-agent.exe (Windows allows renaming a running image).
//  4. The service exits with a service-specific error so the Service Control Manager's failure actions start
//     the new binary.
//  5. Health: the new build must complete a heartbeat. Every start before that counts a boot; after
//     maxUpdateBoots unhealthy starts the agent puts dlp-agent.prev.exe back and restarts into it, then
//     reports "rolled_back". A build that crashes before main() cannot roll itself back: Intune/SCCM
//     redeploy is the recovery path for that case (documented in docs/AGENT.md).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxUpdateBoots = 3

// set at build time (-ldflags "-X main.testBrokenBuild=1") only to produce a deliberately broken build for the
// rollback test; release builds leave it empty.
var testBrokenBuild = ""

type UpdateFile struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type UpdateManifest struct {
	V        int                   `json:"v"`
	Serial   int64                 `json:"serial"`
	Version  string                `json:"version"`
	Ring     string                `json:"ring"`
	Rollback bool                  `json:"rollback"`
	Files    map[string]UpdateFile `json:"files"`
}

type PendingUpdate struct {
	Serial    int64     `json:"serial"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Boots     int       `json:"boots"`
	Since     time.Time `json:"since"`
	Clipguard bool      `json:"clipguard,omitempty"` // dlp-clipguard.exe was replaced too (restored on rollback)
}

// clipguardPath: the native C++ clipboard component installed next to the agent (optional).
func clipguardPath(exe string) string { return filepath.Join(filepath.Dir(exe), "dlp-clipguard.exe") }

// clearSlot makes room for p. A file that cannot be deleted because it is a running image (found on the pilot VM:
// after an update the signed-in user's helper and native-host processes still run the previous build, now named
// dlp-agent.prev.exe) is renamed aside - Windows allows renaming a running image - and deleted by a later
// cleanupOld once those processes have exited.
func clearSlot(p string) {
	if err := os.Remove(p); err == nil || !fileExists(p) {
		return
	}
	_ = os.Rename(p, fmt.Sprintf("%s.%d.old", p, time.Now().UnixNano()))
}

// cleanupOld deletes set-aside images that are no longer running (those still in use stay until next time).
func cleanupOld(dir string) {
	m, _ := filepath.Glob(filepath.Join(dir, "*.old"))
	for _, f := range m {
		_ = os.Remove(f)
	}
}

// swapIn replaces dst with src, keeping the old dst as prev (when there was one).
func swapIn(src, dst, prev string) error {
	clearSlot(prev)
	had := fileExists(dst)
	if had {
		if err := os.Rename(dst, prev); err != nil {
			return err
		}
	}
	if err := os.Rename(src, dst); err != nil {
		if had {
			_ = os.Rename(prev, dst)
		}
		return err
	}
	return nil
}

// restorePrev puts prev back in place of path, keeping the failed file as path.bad.
func restorePrev(path, prev string) error {
	bad := path + ".bad"
	clearSlot(bad)
	if fileExists(path) {
		if err := os.Rename(path, bad); err != nil {
			return err
		}
	}
	if err := os.Rename(prev, path); err != nil {
		_ = os.Rename(bad, path)
		return err
	}
	return nil
}

type UpdateReport struct {
	Serial int64  `json:"serial"`
	Status string `json:"status"` // downloaded | applied | healthy | rolled_back | failed
	Detail string `json:"detail,omitempty"`
}

type UpdateState struct {
	AppliedSerial int64          `json:"applied_serial"`
	FailedSerial  int64          `json:"failed_serial,omitempty"`
	Pending       *PendingUpdate `json:"pending,omitempty"`
	Report        *UpdateReport  `json:"report,omitempty"`
}

func updateStatePath(dir string) string { return filepath.Join(dir, "update.json") }

func loadUpdateState(dir string) *UpdateState {
	st := &UpdateState{}
	if b, err := os.ReadFile(updateStatePath(dir)); err == nil {
		_ = json.Unmarshal(b, st)
	}
	return st
}

func (s *UpdateState) save(dir string) error {
	b, _ := json.MarshalIndent(s, "", " ")
	tmp := updateStatePath(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, updateStatePath(dir))
}

func updateArch() string {
	switch runtime.GOARCH {
	case "386":
		return "x86"
	case "arm64":
		return "arm64"
	}
	return "x64"
}

// clipguardArch is the native C++ component build for this agent. There is no ARM64 build of it: Windows 11
// on ARM runs the x64 build under emulation, so an arm64 agent uses clipguard-x64.
func clipguardArch() string {
	if runtime.GOARCH == "386" {
		return "x86"
	}
	return "x64"
}

func prevPath(exe string) string {
	ext := filepath.Ext(exe)
	return strings.TrimSuffix(exe, ext) + ".prev" + ext
}

// preflightUpdate runs first at every start, before anything that could fail. It returns true when the caller
// must exit at once so the service manager restarts into the restored previous binary.
func preflightUpdate(dir, exe string, logf func(string, ...any)) bool {
	st := loadUpdateState(dir)
	p := st.Pending
	if p == nil {
		return false
	}
	if Version != p.To {
		// the running binary is not the one we installed (manual reinstall or an earlier rollback)
		st.Pending = nil
		st.Report = &UpdateReport{p.Serial, "failed", fmt.Sprintf("running %s, expected %s after update", Version, p.To)}
		_ = st.save(dir)
		return false
	}
	p.Boots++
	if p.Boots <= maxUpdateBoots {
		_ = st.save(dir)
		return false
	}
	prev := prevPath(exe)
	if _, err := os.Stat(prev); err != nil {
		st.Pending = nil
		st.Report = &UpdateReport{p.Serial, "failed", "unhealthy after update and no previous binary to restore"}
		_ = st.save(dir)
		return false
	}
	if err := restorePrev(exe, prev); err != nil {
		logf("rollback: cannot restore the previous binary: %v", err)
		return false
	}
	detail := fmt.Sprintf("%s did not reach a healthy heartbeat in %d starts; restored %s", p.To, maxUpdateBoots, p.From)
	if cg := clipguardPath(exe); p.Clipguard && fileExists(prevPath(cg)) {
		if err := restorePrev(cg, prevPath(cg)); err != nil {
			detail += "; dlp-clipguard.exe NOT restored: " + err.Error()
		} else {
			detail += " (and the previous dlp-clipguard.exe)"
		}
	}
	st.Pending = nil
	st.Report = &UpdateReport{p.Serial, "rolled_back", detail}
	_ = st.save(dir)
	logf("update %d (%s) rolled back to %s", p.Serial, p.To, p.From)
	return true
}

// markUpdateHealthy is called after a successful heartbeat.
func (a *Agent) markUpdateHealthy() {
	st := loadUpdateState(a.dir)
	if st.Pending == nil || st.Pending.To != Version {
		return
	}
	st.Report = &UpdateReport{st.Pending.Serial, "healthy", fmt.Sprintf("%s -> %s after %d start(s)",
		st.Pending.From, Version, st.Pending.Boots)}
	st.Pending = nil
	_ = st.save(a.dir)
	a.log.Printf("update to %s healthy", Version)
}

// updateReport is attached to every heartbeat (idempotent on the server).
func (a *Agent) updateReport() *UpdateReport { return loadUpdateState(a.dir).Report }

var errUpdateRejected = errors.New("update rejected")

// checkUpdate downloads, verifies and installs an offered release. It returns true when the agent must restart.
func (a *Agent) checkUpdate(offered int64) bool {
	st := loadUpdateState(a.dir)
	if offered <= st.AppliedSerial || offered == st.FailedSerial || st.Pending != nil || !a.cfg.Enrolled {
		return false
	}
	fail := func(serial int64, format string, args ...any) bool {
		st.FailedSerial = serial
		st.Report = &UpdateReport{serial, "failed", fmt.Sprintf(format, args...)}
		_ = st.save(a.dir)
		a.log.Printf("update %d: %s", serial, st.Report.Detail)
		return false
	}
	off, err := a.client.Update(a.ctx)
	if err != nil || off.Serial == 0 {
		return false // transient; retried next heartbeat
	}
	raw, err := parseSigned("DLPU1", off.Manifest, a.cfg.UninstallPubKey)
	if err != nil {
		a.addTamper("update_rejected", "update manifest signature invalid (not signed by the pinned key)", "", "")
		return fail(off.Serial, "manifest signature invalid")
	}
	var m UpdateManifest
	if json.Unmarshal(raw, &m) != nil || m.V != 1 {
		return fail(off.Serial, "manifest unreadable")
	}
	if m.Serial <= st.AppliedSerial {
		return fail(off.Serial, "manifest serial %d not newer than applied %d (replay/downgrade refused)", m.Serial, st.AppliedSerial)
	}
	if m.Version == Version && !m.Rollback {
		st.AppliedSerial = m.Serial
		st.Report = &UpdateReport{m.Serial, "healthy", "already running " + Version}
		_ = st.save(a.dir)
		return false
	}
	f, ok := m.Files[updateArch()]
	if !ok {
		return fail(m.Serial, "release has no %s build", updateArch())
	}
	exe := a.exePath
	if exe == "" {
		return fail(m.Serial, "cannot locate the running executable")
	}
	cleanupOld(filepath.Dir(exe))
	newPath := exe + ".new"
	if err := a.client.DownloadRelease(a.ctx, m.Serial, updateArch(), newPath, f); err != nil {
		_ = os.Remove(newPath)
		if errors.Is(err, errUpdateRejected) {
			a.addTamper("update_rejected", err.Error(), "", "")
			return fail(m.Serial, "%v", err)
		}
		a.log.Printf("update download failed (will retry): %v", err)
		return false
	}
	// optional native component: downloaded and verified BEFORE anything is swapped, replaced only if it differs
	cg := clipguardPath(exe)
	cgNew := cg + ".new"
	cgKey := "clipguard-" + clipguardArch()
	cgFile, cgInRelease := m.Files[cgKey]
	cgSwap := cgInRelease && fileSHA256(cg) != cgFile.SHA256
	if cgSwap {
		if err := a.client.DownloadRelease(a.ctx, m.Serial, cgKey, cgNew, cgFile); err != nil {
			_ = os.Remove(newPath)
			_ = os.Remove(cgNew)
			if errors.Is(err, errUpdateRejected) {
				a.addTamper("update_rejected", "dlp-clipguard: "+err.Error(), "", "")
				return fail(m.Serial, "dlp-clipguard: %v", err)
			}
			a.log.Printf("update download failed (will retry): %v", err)
			return false
		}
	}
	if a.ctx.Err() != nil {
		_ = os.Remove(newPath)
		if cgSwap {
			_ = os.Remove(cgNew)
		}
		return false
	}
	prev := prevPath(exe)
	if err := swapIn(newPath, exe, prev); err != nil {
		_ = os.Remove(newPath)
		_ = os.Remove(cgNew)
		return fail(m.Serial, "cannot install the new binary: %v", err)
	}
	if cgSwap {
		// Windows allows renaming a running image. The new service process then restarts clipguard
		// and the user helper in existing sessions (refreshUserSessionComponents); next logon is the fallback.
		if err := swapIn(cgNew, cg, prevPath(cg)); err != nil {
			_ = os.Remove(cgNew)
			if rerr := restorePrev(exe, prev); rerr == nil {
				_ = os.Remove(exe + ".bad")
			}
			return fail(m.Serial, "cannot install dlp-clipguard.exe: %v (agent binary left as it was)", err)
		}
	}
	a.exeHash = f.SHA256 // our own replacement is not tampering
	st.AppliedSerial = m.Serial
	st.Pending = &PendingUpdate{Serial: m.Serial, From: Version, To: m.Version, Since: a.now().UTC(), Clipguard: cgSwap}
	st.Report = &UpdateReport{m.Serial, "applied", fmt.Sprintf("%s -> %s (ring %s%s%s)", Version, m.Version, m.Ring,
		map[bool]string{true: ", rollback", false: ""}[m.Rollback],
		map[bool]string{true: ", dlp-clipguard updated", false: ""}[cgSwap])}
	if err := st.save(a.dir); err != nil {
		a.log.Printf("update: cannot record state: %v", err)
	}
	a.log.Printf("update %d installed: %s -> %s; restarting", m.Serial, Version, m.Version)
	return true
}

type UpdateOffer struct {
	Serial   int64  `json:"serial"`
	Manifest string `json:"manifest"`
}

func (c *Client) Update(ctx context.Context) (*UpdateOffer, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.base+"/api/agent/update", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "dlp-agent/"+Version)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return nil, &httpError{resp.StatusCode, string(b)}
	}
	var o UpdateOffer
	return &o, json.Unmarshal(b, &o)
}

func (c *Client) DownloadRelease(ctx context.Context, serial int64, arch, dst string, want UpdateFile) error {
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/api/agent/update/%d/%s", c.base, serial, arch), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "dlp-agent/"+Version)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return &httpError{resp.StatusCode, "download"}
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(resp.Body, want.Size+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != want.Size {
		return fmt.Errorf("%w: size %d, manifest says %d", errUpdateRejected, n, want.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want.SHA256 {
		return fmt.Errorf("%w: sha256 mismatch (%s), not the signed build", errUpdateRejected, got[:12])
	}
	return nil
}
