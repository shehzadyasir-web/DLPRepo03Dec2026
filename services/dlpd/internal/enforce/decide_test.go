package enforce

import "testing"

const testPolicy = `
rules:
  - id: R-USB
    enabled: true
    action: block
    channels: [endpoint]
    when: {event_types: [file_copy]}
    scope:
      protocols: [usb]
      data_directions: [outbound]
  - id: R-CLIP
    enabled: true
    action: warn
    channels: [endpoint]
    when: {event_types: [clipboard_copy]}
    scope:
      protocols: [clipboard]
`

func TestDecideUSBBlock(t *testing.T) {
	ev := EventAttrs{Channel: "endpoint", EventType: "file_copy"}
	Enrich(&ev)
	act, ids := Decide([]byte(testPolicy), ev)
	if act != "block" || len(ids) != 1 || ids[0] != "R-USB" {
		t.Fatalf("got %s %#v", act, ids)
	}
}

func TestDecideClipboardWarn(t *testing.T) {
	ev := EventAttrs{Channel: "endpoint", EventType: "clipboard_copy"}
	Enrich(&ev)
	act, _ := Decide([]byte(testPolicy), ev)
	if act != "warn" {
		t.Fatalf("got %s", act)
	}
}

func TestDecideEnabledDefaultsTrue(t *testing.T) {
	pol := `
rules:
  - id: R-DEF
    action: block
    channels: [network]
    when: {identifiers: [pci_card], min_matches: 1}
    scope:
      protocols: [https]
`
	ev := EventAttrs{Channel: "network", EventType: "http_upload", Protocol: "https"}
	act, ids := Decide([]byte(pol), ev)
	if act != "allow" || len(ids) != 0 {
		t.Fatalf("empty content should not block, got %s %#v", act, ids)
	}
	ev.Findings = []string{"pci_card"}
	act, ids = Decide([]byte(pol), ev)
	if act != "block" || len(ids) != 1 {
		t.Fatalf("with findings got %s %#v", act, ids)
	}
}

func TestDecideMonitorMapsAllow(t *testing.T) {
	pol := `
rules:
  - id: R-MON
    action: monitor
    channels: [network]
    scope:
      protocols: [https]
`
	ev := EventAttrs{Channel: "network", EventType: "http_upload", Protocol: "https"}
	act, _ := Decide([]byte(pol), ev)
	if act != "allow" {
		t.Fatalf("got %s", act)
	}
}

func TestEnrichHTTPUpload(t *testing.T) {
	ev := EventAttrs{Channel: "network", EventType: "http_upload"}
	Enrich(&ev)
	if ev.Protocol != "https" || ev.DeviceType != "browser" || ev.DataDirection != "outbound" {
		t.Fatalf("enrich: %+v", ev)
	}
}
