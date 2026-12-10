package main

// Signed, versioned endpoint policy (dlp/agents.py policy_bundle):
//   DLPP1.<base64url(payload JSON)>.<base64url(Ed25519 signature over "DLPP1.<payload>")>
// The agent verifies the signature with the key pinned at install, refuses bundles older than the one it
// has (serial = activation time on the server, so a rollback on the server is still a newer serial), and
// refuses expired bundles for enforcement after BUNDLE_TTL. Local evaluation is used for pre-submit browser
// decisions and while the server is unreachable.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type BundleRule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Action      string   `json:"action"`
	Identifiers []string `json:"identifiers"`
	MinMatches  int      `json:"min_matches"`
	EventTypes  []string `json:"event_types"`
	NotEvents   []string `json:"not_event_types"`
	BytesOutGt  *int64   `json:"bytes_out_gt"`
	Visibility  *string  `json:"visibility"`
	Scope       struct {
		ExternalOnly          bool     `json:"external_only"`
		UnapprovedDevicesOnly bool     `json:"unapproved_devices_only"`
		OutsideCDE            bool     `json:"outside_cde"`
		Destinations          []string `json:"destinations"`
		ExcludeDestinations   []string `json:"exclude_destinations"`
		Users                 []string `json:"users"`
		ExcludeUsers          []string `json:"exclude_users"`
		Groups                []string `json:"groups"`
		ExcludeGroups         []string `json:"exclude_groups"`
		Classifications       []string `json:"classifications"`
		Devices               []string `json:"devices"`
		DataDirections        []string `json:"data_directions"`
		DeviceTypes           []string `json:"device_types"`
		Protocols             []string `json:"protocols"`
		EncryptionStates      []string `json:"encryption_states"`
		ShadowAIOnly          bool     `json:"shadow_ai_only"`
	} `json:"scope"`
}

type BundleIdentifier struct {
	Kind        string   `json:"kind"`
	Detector    string   `json:"detector"`
	Keywords    []string `json:"keywords"`
	Labels      []string `json:"labels"`
	Salt        string   `json:"salt"`
	Hashes      []string `json:"hashes"`
	SHA256      []string `json:"sha256"`
	ChunkHashes []string `json:"chunk_hashes"`
	AllowValues []string `json:"allow_values"`
}

type Bundle struct {
	V                        int                         `json:"v"`
	Serial                   int64                       `json:"serial"`
	PolicyVersion            any                         `json:"policy_version"`
	IssuedAt                 string                      `json:"issued_at"`
	ExpiresAt                string                      `json:"expires_at"`
	AgentID                  *string                     `json:"agent_id"`
	DeviceGroup              *string                     `json:"device_group"`
	EndpointMode             string                      `json:"endpoint_mode"`
	FailureMode              string                      `json:"failure_mode"`
	ApprovedDevices          []ApprovedDevice            `json:"approved_devices"`
	InternalDomains          []string                    `json:"internal_domains"`
	ApprovedDestinations     []string                    `json:"approved_destinations"`
	SanctionedCloud          []string                    `json:"sanctioned_cloud"`
	CDEDevicePatterns        []string                    `json:"cde_device_patterns"`
	AIDomains                []string                    `json:"ai_domains"`
	SanctionedAIDomains      []string                    `json:"sanctioned_ai_domains"`
	InspectAllUploads        bool                        `json:"browser_inspect_all_uploads"`
	ClipboardImageOcrEnabled bool                        `json:"clipboard_image_ocr_enabled"`
	EndpointOcrEnabled       bool                        `json:"endpoint_ocr_enabled"`
	LogMonitorEnabled        bool                        `json:"log_monitor_enabled"`
	LogIntegrityEnabled      bool                        `json:"log_integrity_enabled"`
	LogMonitorPaths          []string                    `json:"log_monitor_paths"`
	LogMonitorExcludes       []string                    `json:"log_monitor_excludes"`
	ScreenshotOnViolation    bool                        `json:"screenshot_on_violation"`
	ShadowCopyOnViolation    bool                        `json:"shadow_copy_on_violation"`
	ScreenshotMaxBytes       int64                       `json:"screenshot_max_bytes"`
	Identifiers              map[string]BundleIdentifier `json:"identifiers"`
	Rules                    []BundleRule                `json:"rules"`

	raw     string
	compile sync.Once
	dets    map[string]func(string) []string
}

var errStaleBundle = errors.New("bundle is older than the cached one")

func parseBundle(signed, pubB64 string) (*Bundle, error) {
	pub, err := b64uDecode(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("no valid pinned signing key")
	}
	parts := strings.Split(strings.TrimSpace(signed), ".")
	if len(parts) != 3 || parts[0] != "DLPP1" {
		return nil, errors.New("not a policy bundle")
	}
	sig, err := b64uDecode(parts[2])
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errors.New("policy bundle signature invalid")
	}
	pb, err := b64uDecode(parts[1])
	if err != nil {
		return nil, err
	}
	var b Bundle
	if err := json.Unmarshal(pb, &b); err != nil || b.V != 1 {
		return nil, errors.New("policy bundle malformed")
	}
	b.raw = signed
	return &b, nil
}

func (b *Bundle) Expired(now time.Time) bool {
	t, err := time.Parse(time.RFC3339, b.ExpiresAt)
	return err != nil || now.After(t)
}

func (b *Bundle) Age(now time.Time) time.Duration {
	t, err := time.Parse(time.RFC3339, b.IssuedAt)
	if err != nil {
		return 0
	}
	return now.Sub(t)
}

// ---------------------------------------------------------------------------- persistence
type PolicyStore struct {
	mu      sync.RWMutex
	dir     string
	pub     string
	bundle  *Bundle
	fetched time.Time
}

func newPolicyStore(dir, pub string) *PolicyStore {
	ps := &PolicyStore{dir: dir, pub: pub}
	if raw, err := os.ReadFile(filepath.Join(dir, "policy.bundle")); err == nil {
		if b, err := parseBundle(string(raw), pub); err == nil { // re-verified on every load
			ps.bundle = b
			if st, err := os.Stat(filepath.Join(dir, "policy.bundle")); err == nil {
				ps.fetched = st.ModTime()
			}
		}
	}
	return ps
}

func (ps *PolicyStore) Current() *Bundle { ps.mu.RLock(); defer ps.mu.RUnlock(); return ps.bundle }

// Install verifies and stores a new bundle. Older serials are refused (anti-rollback).
func (ps *PolicyStore) Install(signed string, publicCopy string) (*Bundle, error) {
	b, err := parseBundle(signed, ps.pub)
	if err != nil {
		return nil, err
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.bundle != nil && b.Serial < ps.bundle.Serial {
		return nil, errStaleBundle
	}
	if err := os.WriteFile(filepath.Join(ps.dir, "policy.bundle.tmp"), []byte(signed), 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(filepath.Join(ps.dir, "policy.bundle.tmp"), filepath.Join(ps.dir, "policy.bundle")); err != nil {
		return nil, err
	}
	if publicCopy != "" { // read-only copy for the per-user browser native host (signature re-verified there)
		_ = os.MkdirAll(publicCopy, 0o755)
		_ = os.WriteFile(filepath.Join(publicCopy, "policy.bundle"), []byte(signed), 0o644)
		_ = os.WriteFile(filepath.Join(publicCopy, "signing.pub"), []byte(ps.pub), 0o644)
	}
	ps.bundle, ps.fetched = b, time.Now()
	return b, nil
}

func (ps *PolicyStore) Status() map[string]any {
	b := ps.Current()
	if b == nil {
		return map[string]any{"serial": 0, "version": nil, "fetched_at": nil}
	}
	return map[string]any{"serial": b.Serial, "version": b.PolicyVersion, "fetched_at": ps.fetched.UTC().Format(time.RFC3339),
		"issued_at": b.IssuedAt, "expired": b.Expired(time.Now())}
}

// ---------------------------------------------------------------------------- local evaluation
type LocalEvent struct {
	Type            string
	Text            *string
	Labels          []string
	SHA256          string
	Size            int64
	Encrypted       bool
	Destination     string // domain, share://host/path, sync:<provider>, device id, printer
	Device          *Device
	User            string
	Groups          []string
	DataDirection   string
	DeviceType      string
	Protocol        string
	EncryptionState string
}

type LocalMatch struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Action   string `json:"action"`
	Count    int    `json:"count"`
}

type LocalDecision struct {
	Action        string       `json:"action"`
	Rules         []LocalMatch `json:"rules"`
	Detectors     []string     `json:"detectors"`
	PolicySerial  int64        `json:"policy_serial"`
	PolicyVersion any          `json:"policy_version"`
	Reason        string       `json:"reason,omitempty"`
}

var actionRank = map[string]int{"allow": 0, "alert": 1, "warn": 2, "justify": 3, "encrypt": 4, "block_override": 5, "quarantine": 6, "block": 7}

// enrichScopeAttrs sets policy scope attributes for local evaluation (mirrors dlp/event_scope.py).
func enrichScopeAttrs(ev *LocalEvent) {
	switch ev.Type {
	case "file_copy":
		ev.DeviceType = "usb_mass_storage"
		ev.Protocol = "usb"
		ev.DataDirection = "outbound"
	case "browser_upload", "browser_paste", "browser_form", "ai_prompt":
		ev.Protocol = "https"
		ev.DeviceType = "browser"
		ev.DataDirection = "outbound"
	case "clipboard_copy", "rdp_clipboard":
		ev.Protocol = "clipboard"
		ev.DeviceType = "desktop"
		ev.DataDirection = "internal"
	case "print_job":
		ev.Protocol = "print"
		ev.DeviceType = "printer"
		ev.DataDirection = "outbound"
	case "network_share_copy":
		ev.Protocol = "smb"
		ev.DeviceType = "server"
		ev.DataDirection = "outbound"
	case "cloud_sync_copy":
		ev.Protocol = "https"
		ev.DeviceType = "sync_client"
		ev.DataDirection = "outbound"
	}
	if ev.EncryptionState == "" {
		if ev.Encrypted {
			ev.EncryptionState = "encrypted"
		} else if ev.Text != nil || ev.SHA256 != "" {
			ev.EncryptionState = "unencrypted"
		}
	}
}

func (b *Bundle) detectors() map[string]func(string) []string {
	b.compile.Do(func() {
		b.dets = map[string]func(string) []string{}
		for id, spec := range b.Identifiers {
			allow := map[string]bool{}
			for _, v := range spec.AllowValues {
				allow[v] = true
			}
			var fn func(string) []string
			switch spec.Kind {
			case "builtin":
				fn = builtin[spec.Detector]
			case "keywords":
				fn = keywordDetector(spec.Keywords)
			case "exact_match":
				fn = edmDetector(spec.Salt, spec.Hashes)
			}
			if fn == nil {
				continue
			}
			f := fn
			b.dets[id] = func(t string) []string {
				var out []string
				for _, h := range f(t) {
					if !allow[edmNormalize(h)] {
						out = append(out, h)
					}
				}
				return out
			}
		}
	})
	return b.dets
}

// shellMatch is Python's fnmatch, which is what dlp/policy.py uses. path.Match is not: its '*' stops at
// '/', so a sanctioned prefix such as s3://acme-* was internal on the server and external on the agent
// for s3://acme-logs/reports.
func shellMatch(pattern, name string) bool {
	for {
		if pattern == "" {
			return name == ""
		}
		switch pattern[0] {
		case '*':
			pattern = pattern[1:]
			if pattern == "" {
				return true
			}
			for i := 0; i <= len(name); i++ {
				if shellMatch(pattern, name[i:]) {
					return true
				}
			}
			return false
		case '?':
			if name == "" {
				return false
			}
			pattern, name = pattern[1:], name[1:]
		default:
			if name == "" || name[0] != pattern[0] {
				return false
			}
			pattern, name = pattern[1:], name[1:]
		}
	}
}

func globAny(v string, pats []string) bool {
	v = strings.ToLower(v)
	host := v
	if i := strings.LastIndex(v, "@"); i >= 0 {
		host = v[i+1:]
	}
	for _, p := range pats {
		p = strings.ToLower(p)
		if shellMatch(p, v) || shellMatch(p, host) {
			return true
		}
	}
	return false
}

// internal mirrors dlp/policy.py OrgContext.is_internal exactly.
func (b *Bundle) internal(dest string) bool {
	d := strings.ToLower(dest)
	if d == "anyone" || d == "public" || strings.HasPrefix(d, "device:") || strings.HasPrefix(d, "rdp-client:") {
		return false
	}
	if strings.HasPrefix(d, "clipboard:") { // still on this managed PC: the paste destination is not known yet
		return true
	}
	if strings.HasPrefix(d, "saas:") || strings.HasPrefix(d, "sync:") || strings.Contains(d, "://") {
		for _, p := range b.SanctionedCloud {
			if shellMatch(strings.ToLower(p), d) {
				return true
			}
		}
		return false
	}
	host := d
	if i := strings.LastIndex(d, "@"); i >= 0 {
		host = d[i+1:]
	}
	for _, dom := range b.InternalDomains {
		dom = strings.ToLower(dom)
		if host == dom || strings.HasSuffix(host, "."+dom) {
			return true
		}
	}
	return false
}

func (b *Bundle) deviceApproved(dev *Device, user string) bool {
	if dev == nil {
		return false
	}
	for _, a := range b.ApprovedDevices {
		if a.VID != "" && !strings.EqualFold(a.VID, dev.VID) || a.PID != "" && !strings.EqualFold(a.PID, dev.PID) ||
			a.Serial != "" && a.Serial != dev.Serial {
			continue
		}
		if len(a.Users) > 0 {
			ok := false
			for _, u := range a.Users {
				ok = ok || strings.EqualFold(u, user)
			}
			if !ok {
				continue
			}
		}
		return true
	}
	return false
}

// Evaluate applies the bundle's endpoint rules to one event, like dlp/policy.py Engine (endpoint subset).
func (b *Bundle) Evaluate(ev LocalEvent) LocalDecision {
	dets := b.detectors()
	hits := map[string]int{}
	if ev.Text != nil {
		for id, fn := range dets {
			if n := len(fn(*ev.Text)); n > 0 {
				hits[id] = n
			}
		}
	}
	for id, spec := range b.Identifiers {
		switch spec.Kind {
		case "labels":
			for _, l := range ev.Labels {
				for _, want := range spec.Labels {
					if strings.EqualFold(l, want) {
						hits[id]++
					}
				}
			}
		case "fingerprint":
			for _, h := range spec.SHA256 {
				if ev.SHA256 != "" && h == ev.SHA256 {
					hits[id]++
				}
			}
		case "doc_fingerprint":
			if ev.Text != nil && docFingerprintMatch(*ev.Text, spec.ChunkHashes) {
				hits[id]++
			}
		}
	}
	vis := "content"
	if ev.Encrypted {
		vis = "uninspectable"
	} else if ev.Text == nil {
		vis = "metadata_only"
	}
	dec := LocalDecision{Action: "allow", PolicySerial: b.Serial, PolicyVersion: b.PolicyVersion}
	for _, r := range b.Rules {
		if contains(r.NotEvents, ev.Type) || len(r.EventTypes) > 0 && !contains(r.EventTypes, ev.Type) {
			continue
		}
		if r.Visibility != nil && *r.Visibility != vis {
			continue
		}
		if r.BytesOutGt != nil && ev.Size <= *r.BytesOutGt {
			continue
		}
		count := 0
		if len(r.Identifiers) > 0 {
			for _, id := range r.Identifiers {
				count += hits[id]
			}
			min := r.MinMatches
			if min < 1 {
				min = 1
			}
			if count < min {
				continue
			}
		}
		sc := r.Scope
		if len(sc.Users) > 0 && !containsFold(sc.Users, ev.User) || containsFold(sc.ExcludeUsers, ev.User) {
			continue
		}
		if len(sc.Groups) > 0 && !anyFold(sc.Groups, ev.Groups) || anyFold(sc.ExcludeGroups, ev.Groups) {
			continue
		}
		if len(sc.Classifications) > 0 && !anyFold(sc.Classifications, ev.Labels) {
			continue
		}
		if len(sc.Devices) > 0 && (ev.Device == nil || !globAny(ev.Device.ID(), sc.Devices)) {
			continue
		}
		if len(sc.Destinations) > 0 && !globAny(ev.Destination, sc.Destinations) || globAny(ev.Destination, sc.ExcludeDestinations) {
			continue
		}
		if sc.ExternalOnly {
			if ev.Device != nil { // removable media: approved device = internal
				if b.deviceApproved(ev.Device, ev.User) {
					continue
				}
			} else if b.internal(ev.Destination) {
				continue
			}
		}
		if sc.UnapprovedDevicesOnly && (ev.Device == nil || b.deviceApproved(ev.Device, ev.User)) {
			continue
		}
		if sc.OutsideCDE && ev.Device != nil && globAny(ev.Device.ID(), b.CDEDevicePatterns) {
			continue
		}
		if sc.ShadowAIOnly && !containsFold(ev.Labels, "shadow_ai") {
			continue
		}
		if len(sc.DataDirections) > 0 {
			d := strings.ToLower(strings.TrimSpace(ev.DataDirection))
			if d != "" && !containsFold(sc.DataDirections, d) {
				continue
			}
		}
		if len(sc.DeviceTypes) > 0 {
			dt := strings.ToLower(strings.TrimSpace(ev.DeviceType))
			if dt != "" && !containsFold(sc.DeviceTypes, dt) {
				continue
			}
		}
		if len(sc.Protocols) > 0 {
			p := strings.ToLower(strings.TrimSpace(ev.Protocol))
			if p != "" && !containsFold(sc.Protocols, p) {
				continue
			}
		}
		if len(sc.EncryptionStates) > 0 {
			enc := strings.ToLower(strings.TrimSpace(ev.EncryptionState))
			if enc == "" {
				if ev.Encrypted {
					enc = "encrypted"
				} else {
					enc = "unencrypted"
				}
			}
			if !containsFold(sc.EncryptionStates, enc) {
				continue
			}
		}
		dec.Rules = append(dec.Rules, LocalMatch{r.ID, r.Name, r.Severity, r.Action, count})
		if actionRank[r.Action] > actionRank[dec.Action] {
			dec.Action = r.Action
		}
	}
	for id := range hits {
		dec.Detectors = append(dec.Detectors, id)
	}
	sort.Strings(dec.Detectors)
	sort.Slice(dec.Rules, func(i, j int) bool { return dec.Rules[i].ID < dec.Rules[j].ID })
	if len(dec.Rules) > 0 && dec.Action == "allow" {
		dec.Action = "alert"
	}
	return dec
}

// Effective applies the endpoint channel mode: monitor -> alert (record only), enforce -> the rule action.
func (b *Bundle) Effective(d LocalDecision) string {
	if d.Action == "allow" {
		return "allow"
	}
	if b.EndpointMode != "enforce" {
		return "alert"
	}
	return d.Action
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func anyFold(xs, ys []string) bool {
	for _, y := range ys {
		if containsFold(xs, y) {
			return true
		}
	}
	return false
}

func containsFold(xs []string, v string) bool {
	for _, x := range xs {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}
