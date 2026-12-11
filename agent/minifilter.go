package main

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var errMinifilterNotInstalled = errors.New("minifilter driver not installed")

const (
	minifilterStateNotInstalled = "not_installed"
	minifilterStateConnected    = "connected"
	minifilterStateDisconnected = "disconnected"
)

type minifilterRuntime struct {
	state        atomic.Value // string
	lastError    atomic.Value // string
	scans        atomic.Uint64
	blocks       atomic.Uint64
	allowDevices atomic.Uint64
	lastSync     atomic.Value // time.Time
	seq          atomic.Uint32
	portMu       sync.Mutex
	port         uintptr // windows.Handle while connected
}

func (m *minifilterRuntime) setPort(h uintptr) {
	m.portMu.Lock()
	m.port = h
	m.portMu.Unlock()
}

func (m *minifilterRuntime) clearPort() {
	m.portMu.Lock()
	m.port = 0
	m.portMu.Unlock()
}

func (m *minifilterRuntime) getPort() uintptr {
	m.portMu.Lock()
	defer m.portMu.Unlock()
	return m.port
}

func newMinifilterRuntime() *minifilterRuntime {
	m := &minifilterRuntime{}
	m.state.Store(minifilterStateNotInstalled)
	m.lastSync.Store(time.Time{})
	return m
}

func (m *minifilterRuntime) setState(s string) { m.state.Store(s) }

func (m *minifilterRuntime) getState() string {
	if v := m.state.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return minifilterStateNotInstalled
}

func (m *minifilterRuntime) setErr(err error) {
	if err == nil {
		m.lastError.Store("")
		return
	}
	m.lastError.Store(err.Error())
}

func (m *minifilterRuntime) status() map[string]any {
	out := map[string]any{
		"state":  m.getState(),
		"scans":  m.scans.Load(),
		"blocks": m.blocks.Load(),
	}
	if t, ok := m.lastSync.Load().(time.Time); ok && !t.IsZero() {
		out["policy_synced_at"] = t.UTC().Format(time.RFC3339)
	}
	if e, ok := m.lastError.Load().(string); ok && e != "" {
		out["last_error"] = e
	}
	return out
}

func (a *Agent) minifilterPolicyMessages() (minifilterConfig, []minifilterDeviceRule) {
	cfg := minifilterConfig{
		ServicePID:    currentProcessID(),
		ScanTimeoutMs: 5000,
		FailOpen:      true,
	}
	rules := []minifilterDeviceRule{}
	b := a.policy.Current()
	sc := a.srv.Load()
	if b != nil {
		if b.FailureMode == "fail_closed" {
			cfg.FailOpen = false
		}
		if b.EndpointMode == "enforce" {
			cfg.DefaultDenyUnlisted = true
		}
		for _, ad := range b.ApprovedDevices {
			rules = append(rules, minifilterDeviceRule{
				Device: Device{VID: ad.VID, PID: ad.PID, Serial: ad.Serial, Kind: "usb_mass_storage"},
				Allow:  true,
			})
		}
	}
	if sc != nil && sc.FailureMode == "fail_closed" {
		cfg.FailOpen = false
	}
	if sc != nil && sc.EndpointMode == "enforce" {
		cfg.DefaultDenyUnlisted = true
	}
	if ms := a.cfg.MinifilterScanTimeoutMs; ms > 0 {
		cfg.ScanTimeoutMs = ms
	}
	if a.cfg.MinifilterFailOpen != nil {
		cfg.FailOpen = *a.cfg.MinifilterFailOpen
	}
	return cfg, rules
}

func (a *Agent) pushMinifilterPolicy() {
	if a.mf == nil || a.mf.getState() != minifilterStateConnected {
		return
	}
	cfg, rules := a.minifilterPolicyMessages()
	seq := a.mf.seq.Add(1)
	if err := a.mfSendConfig(seq, cfg); err != nil {
		a.mf.setErr(err)
		a.log.Printf("minifilter config: %v", err)
		return
	}
	seq = a.mf.seq.Add(1)
	if err := a.mfSendDeviceList(seq, rules); err != nil {
		a.mf.setErr(err)
		a.log.Printf("minifilter device list: %v", err)
		return
	}
	a.mf.lastSync.Store(a.now())
	a.mf.setErr(nil)
}

func (a *Agent) handleMinifilterScan(req minifilterScanRequest) (uint32, uint32) {
	a.mf.scans.Add(1)
	b := a.policy.Current()
	if b != nil && !deviceAllowedByRules(req.Device, b) && b.EndpointMode == "enforce" {
		a.recordMinifilterBlock(req, nil, "device_not_approved", dwusbfltReasonDeviceDenied)
		return dwusbfltVerdictBlock, dwusbfltReasonDeviceDenied
	}
	if req.Operation == dwusbfltOpCreate && len(req.Preview) == 0 && req.FileSize == 0 {
		return dwusbfltVerdictAllow, dwusbfltReasonNone
	}
	ext := strings.ToLower(filepath.Ext(req.Path))
	opts := ExtractOptions{ServerOnline: serverReachable()}
	if b != nil {
		opts.EndpointOcr = b.EndpointOcrEnabled
	}
	fi := inspectPreview(req.Path, ext, req.Preview, a.maxContent(), opts)
	dec := a.evaluateMinifilterEvent(req, fi, b)
	effective := "allow"
	if b != nil {
		effective = b.Effective(dec)
	} else {
		effective = dec.Action
	}
	if isBlockingVerdict(effective) || (a.enforcing() && isBlockingVerdict(dec.Action)) {
		a.recordMinifilterBlock(req, &fi, effective, dwusbfltReasonPolicyBlock)
		a.mf.blocks.Add(1)
		return dwusbfltVerdictBlock, dwusbfltReasonPolicyBlock
	}
	return dwusbfltVerdictAllow, dwusbfltReasonNone
}

func deviceAllowedByRules(dev Device, b *Bundle) bool {
	if b == nil {
		return true
	}
	if b.EndpointMode != "enforce" {
		return true
	}
	return b.deviceApproved(&dev, consoleUser())
}

func inspectPreview(path, ext string, preview []byte, maxBytes int64, opts ExtractOptions) fileInfo {
	fi := fileInfo{Size: int64(len(preview))}
	if len(preview) == 0 {
		fi.Reason = "no write preview"
		return fi
	}
	h := sha256hex(preview)
	fi.SHA256 = h
	if int64(len(preview)) > maxBytes {
		fi.Reason = "preview larger than content limit"
		return fi
	}
	txt, enc, labels, reason := extractBytesOpts(filepath.Base(path), ext, preview, 0, opts)
	fi.Encrypted, fi.Labels, fi.Reason = enc, labels, reason
	if txt != "" || (reason == "" && !enc) {
		t := truncateUTF8(txt, maxTextBytes)
		fi.Text = &t
	}
	return fi
}

func (a *Agent) evaluateMinifilterEvent(req minifilterScanRequest, fi fileInfo, b *Bundle) LocalDecision {
	ev := LocalEvent{
		Type:      "file_copy",
		Labels:    fi.Labels,
		SHA256:    fi.SHA256,
		Size:      fi.Size,
		Encrypted: fi.Encrypted,
		Device:    &req.Device,
		User:      consoleUser(),
		Groups:    userGroups(),
	}
	if fi.Text != nil {
		ev.Text = fi.Text
	}
	if b == nil {
		return LocalDecision{Action: "allow"}
	}
	enrichScopeAttrs(&ev)
	return b.Evaluate(ev)
}

func (a *Agent) recordMinifilterBlock(req minifilterScanRequest, fi *fileInfo, detail string, reason uint32) {
	ev := a.baseEvent("file_copy", Drive{Root: filepath.VolumeName(req.Path), Device: req.Device})
	ev["dst_path"] = filepath.ToSlash(req.Path)
	ev["enforcement_layer"] = "minifilter"
	ev["pre_write_blocked"] = true
	ev["outcome"] = "blocked_pre_write"
	ev["minifilter_reason"] = reason
	ev["outcome_detail"] = detail
	ev["size"] = req.FileSize
	if fi != nil {
		ev["sha256"] = fi.SHA256
		ev["labels"] = fi.Labels
		ev["encrypted"] = fi.Encrypted
		if fi.Text != nil {
			ev["content"] = *fi.Text
		} else if fi.Reason != "" {
			ev["content_note"] = fi.Reason
		}
	}
	ev["src_path"] = nil
	a.send(ev, nil, "")
}

// minifilterFailOpenVerdict is shared test/logic for driver timeout behavior.
func minifilterFailOpenVerdict(failOpen bool, timedOut bool) uint32 {
	if !timedOut {
		return dwusbfltVerdictAllow
	}
	if failOpen {
		return dwusbfltVerdictAllow
	}
	return dwusbfltVerdictBlock
}

// minifilterPIDExempt reports whether the current operation should bypass interception.
func minifilterPIDExempt(servicePID, callerPID uint32) bool {
	return servicePID != 0 && callerPID == servicePID
}
