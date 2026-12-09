package enforce

import "testing"

const extPolicy = `
org:
  internal_domains: [acme.example, corp.acme.example]
rules:
  - id: R-PCI
    action: block
    channels: [network]
    when: {identifiers: [pci_card, credit_card], min_matches: 1}
    scope: {protocols: [https], external_only: true}
`

func TestExternalDestinationQueryStringBypass(t *testing.T) {
	ev := EventAttrs{
		Channel: "network", EventType: "http_upload", Protocol: "https",
		Findings: []string{"pci_card"},
		Attributes: map[string]string{
			"url": "http://upload.partner-ext.net/upload?next=acme.example",
		},
	}
	act, ids := Decide([]byte(extPolicy), ev)
	if act != "block" || len(ids) == 0 {
		t.Fatalf("expected block for external host with acme in query, got %s %#v", act, ids)
	}
}

func TestExternalDestinationPathSegmentNotInternal(t *testing.T) {
	ev := EventAttrs{
		Channel: "network", EventType: "http_upload", Protocol: "https",
		Findings:   []string{"pci_card"},
		Attributes: map[string]string{"url": "https://partner-ext.net/path/acme.example/file"},
	}
	act, _ := Decide([]byte(extPolicy), ev)
	if act != "block" {
		t.Fatalf("got %s", act)
	}
}

func TestInternalDestinationHostSuffix(t *testing.T) {
	ev := EventAttrs{
		Channel: "network", EventType: "http_upload", Protocol: "https",
		Findings:   []string{"pci_card"},
		Attributes: map[string]string{"url": "https://ws.fin.corp.acme.example/upload"},
	}
	act, ids := Decide([]byte(extPolicy), ev)
	if act != "allow" || len(ids) != 0 {
		t.Fatalf("corp suffix should be internal, got %s %#v", act, ids)
	}
}

func TestEvilAcmeExampleNotInternal(t *testing.T) {
	ev := EventAttrs{
		Channel: "network", EventType: "http_upload", Protocol: "https",
		Findings:   []string{"pci_card"},
		Attributes: map[string]string{"url": "https://evil-acme.example/upload"},
	}
	act, _ := Decide([]byte(extPolicy), ev)
	if act != "block" {
		t.Fatalf("evil-acme.example is external, got %s", act)
	}
}

func TestUserinfoDoesNotMarkInternal(t *testing.T) {
	ev := EventAttrs{
		Channel: "network", EventType: "http_upload", Protocol: "https",
		Findings:   []string{"pci_card"},
		Attributes: map[string]string{"url": "http://user%40acme.example@evil.net/upload"},
	}
	act, _ := Decide([]byte(extPolicy), ev)
	if act != "block" {
		t.Fatalf("host evil.net should be external, got %s", act)
	}
}

func TestCreditCardAliasMatchesPciFinding(t *testing.T) {
	pol := `
rules:
  - id: R-PCI
    action: block
    channels: [network]
    when: {identifiers: [credit_card], min_matches: 1}
    scope: {protocols: [https]}
`
	ev := EventAttrs{Channel: "network", EventType: "http_upload", Protocol: "https", Findings: []string{"pci_card"}}
	act, ids := Decide([]byte(pol), ev)
	if act != "block" || len(ids) != 1 {
		t.Fatalf("credit_card rule should match pci_card finding, got %s %#v", act, ids)
	}
}
