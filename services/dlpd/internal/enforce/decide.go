// Package enforce evaluates monitor/enforce decisions from the active policy YAML (management plane).
package enforce

import (
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// EventAttrs mirrors ingest attributes used by Phase 1 scope fields.
type EventAttrs struct {
	Channel         string            `json:"channel"`
	EventType       string            `json:"event_type"`
	DataDirection   string            `json:"data_direction"`
	DeviceType      string            `json:"device_type"`
	Protocol        string            `json:"protocol"`
	EncryptionState string            `json:"encryption_state"`
	Attributes      map[string]string `json:"attributes"`
	ContentText     string            `json:"content_text"`
	Findings        []string          `json:"findings"`
	Visibility      string            `json:"visibility"`
	BytesOut        int               `json:"bytes_out"`
}

type whenClause struct {
	Identifiers   []string `yaml:"identifiers"`
	MinMatches    int      `yaml:"min_matches"`
	EventTypes    []string `yaml:"event_types"`
	NotEventTypes []string `yaml:"not_event_types"`
	Visibility    string   `yaml:"visibility"`
	BytesOutGt    *int     `yaml:"bytes_out_gt"`
}

type scope struct {
	DataDirections   []string `yaml:"data_directions"`
	DeviceTypes      []string `yaml:"device_types"`
	Protocols        []string `yaml:"protocols"`
	EncryptionStates []string `yaml:"encryption_states"`
	EventTypes       []string `yaml:"event_types"`
	ExternalOnly     bool     `yaml:"external_only"`
}

type rule struct {
	ID       string     `yaml:"id"`
	Enabled  *bool      `yaml:"enabled"`
	Action   string     `yaml:"action"`
	Channels []string   `yaml:"channels"`
	Scope    scope      `yaml:"scope"`
	When     whenClause `yaml:"when"`
}

func (r *rule) isEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

type policyDoc struct {
	Org   orgBlock `yaml:"org"`
	Rules []rule   `yaml:"rules"`
}

func findingSet(findings []string) map[string]bool {
	m := map[string]bool{}
	for _, f := range findings {
		m[strings.ToLower(strings.TrimSpace(f))] = true
	}
	return m
}

func identifierHits(when whenClause, findings []string) int {
	if len(when.Identifiers) == 0 {
		return 0
	}
	fs := findingSet(findings)
	n := 0
	for _, id := range when.Identifiers {
		if identifierMatch(fs, id) {
			n++
		}
	}
	return n
}

var findingAliases = map[string][]string{
	"credit_card": {"credit_card", "pci_card"},
	"pci_card":    {"pci_card", "credit_card"},
}

func identifierMatch(fs map[string]bool, id string) bool {
	keys := []string{strings.ToLower(strings.TrimSpace(id))}
	if al, ok := findingAliases[strings.ToLower(id)]; ok {
		keys = al
	}
	for _, k := range keys {
		if fs[k] {
			return true
		}
	}
	return false
}

// Decide returns the strongest action among enabled rules whose scope matches (simplified Phase 1 evaluator).
func Decide(policyYAML []byte, ev EventAttrs) (action string, ruleIDs []string) {
	var doc policyDoc
	if err := yaml.Unmarshal(policyYAML, &doc); err != nil {
		return "allow", nil
	}
	rank := map[string]int{
		"allow": 0, "monitor": 0,
		"alert": 1, "warn": 2, "justify": 3, "block_override": 4, "quarantine": 5, "block": 6,
	}
	best := "allow"
	attrs := ev.Attributes
	if attrs == nil {
		attrs = map[string]string{}
	}
	ddir := first(ev.DataDirection, attrs["data_direction"])
	dtyp := first(ev.DeviceType, attrs["device_type"])
	prot := first(ev.Protocol, attrs["protocol"])
	enc := first(ev.EncryptionState, attrs["encryption_state"])
	findings := ResolveFindings(ev)
	hasContent := strings.TrimSpace(ev.ContentText) != "" || len(findings) > 0
	vis := strings.ToLower(strings.TrimSpace(ev.Visibility))
	internalDomains := make([]string, 0, len(doc.Org.InternalDomains))
	for _, d := range doc.Org.InternalDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			internalDomains = append(internalDomains, d)
		}
	}
	for _, r := range doc.Rules {
		if !r.isEnabled() || !channelOK(r.Channels, ev.Channel) {
			continue
		}
		evTypes := r.When.EventTypes
		if len(evTypes) == 0 {
			evTypes = r.Scope.EventTypes
		}
		if len(evTypes) > 0 && !contains(evTypes, ev.EventType) {
			continue
		}
		if len(r.When.NotEventTypes) > 0 && contains(r.When.NotEventTypes, ev.EventType) {
			continue
		}
		if !listOK(r.Scope.DataDirections, ddir) || !listOK(r.Scope.DeviceTypes, dtyp) ||
			!listOK(r.Scope.Protocols, prot) || !listOK(r.Scope.EncryptionStates, enc) {
			continue
		}
		if r.Scope.ExternalOnly && !externalDestination(ev, internalDomains) {
			continue
		}
		if w := strings.ToLower(strings.TrimSpace(r.When.Visibility)); w != "" {
			if vis != w {
				continue
			}
		}
		if r.When.BytesOutGt != nil && ev.BytesOut <= *r.When.BytesOutGt {
			continue
		}
		if len(r.When.Identifiers) > 0 {
			min := r.When.MinMatches
			if min < 1 {
				min = 1
			}
			if !hasContent {
				continue
			}
			if identifierHits(r.When, findings) < min {
				continue
			}
		}
		ruleIDs = append(ruleIDs, r.ID)
		act := strings.ToLower(strings.TrimSpace(r.Action))
		if act == "monitor" {
			act = "allow"
		}
		if rank[act] > rank[best] {
			best = act
		}
	}
	return best, ruleIDs
}

func channelOK(chs []string, ch string) bool {
	if len(chs) == 0 {
		return true
	}
	for _, c := range chs {
		if strings.EqualFold(c, ch) {
			return true
		}
	}
	return false
}

func listOK(list []string, v string) bool {
	if len(list) == 0 {
		return true
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return false
	}
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func first(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// Enrich sets default scope attrs per channel (matches dlp/event_scope.py).
func Enrich(ev *EventAttrs) {
	switch ev.EventType {
	case "file_copy":
		set(&ev.DeviceType, "usb_mass_storage")
		set(&ev.Protocol, "usb")
		set(&ev.DataDirection, "outbound")
	case "http_upload", "browser_upload", "browser_paste", "browser_form", "ai_prompt":
		set(&ev.Protocol, "https")
		set(&ev.DeviceType, "browser")
		set(&ev.DataDirection, "outbound")
	case "clipboard_copy", "rdp_clipboard":
		set(&ev.Protocol, "clipboard")
		set(&ev.DeviceType, "desktop")
		set(&ev.DataDirection, "internal")
	case "print_job":
		set(&ev.Protocol, "print")
		set(&ev.DeviceType, "printer")
		set(&ev.DataDirection, "outbound")
	case "cloud_sync_copy":
		set(&ev.Protocol, "https")
		set(&ev.DeviceType, "sync_client")
		set(&ev.DataDirection, "outbound")
	}
	if ev.Channel == "email" {
		set(&ev.Protocol, "smtp")
		set(&ev.DeviceType, "mail_gateway")
	}
	if ev.EncryptionState == "" {
		ev.EncryptionState = "unknown"
	}
	_ = time.Now() // reserved for time_windows in a later pass
}

func set(dst *string, v string) {
	if *dst == "" {
		*dst = v
	}
}
