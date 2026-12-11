package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
	"unsafe"
)

func TestMinifilterProtocolSizes(t *testing.T) {
	var id dwusbfltDeviceID
	if unsafe.Sizeof(id) != sizeofDeviceID {
		t.Fatalf("device id size %d want %d", unsafe.Sizeof(id), sizeofDeviceID)
	}
	hdr := make([]byte, sizeofMsgHeader)
	if len(encodeHeader(dwusbfltMsgHeader{Magic: dwusbfltMagic, Version: dwusbfltProtocolVersion})) != sizeofMsgHeader {
		t.Fatal("header encode size")
	}
	_ = hdr
	check := func(label string, got, want uintptr) {
		if got != want {
			t.Fatalf("%s offset/size %d want %d", label, got, want)
		}
	}
	type scanFixed struct {
		Operation         uint32
		CreateDisposition uint32
		FileSize          uint64
		PathChars         uint32
		PreviewLen        uint32
		WriteOffset       uint32
		Reserved          uint32
		Device            dwusbfltDeviceID
	}
	check("scan request", unsafe.Sizeof(scanFixed{}), sizeofScanRequest)
}

func TestMinifilterScanRoundTrip(t *testing.T) {
	req := minifilterScanRequest{
		Operation: dwusbfltOpWrite,
		Path:      `E:\reports\pan.txt`,
		Preview:   []byte("4111111111111111"),
		Device:    Device{VID: "1234", PID: "abcd", Serial: "SN-1", Kind: "usb_mass_storage"},
		Sequence:  42,
	}
	frame, err := encodeScanRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	h, body, err := parseFilterPayload(frame)
	if err != nil || h.Type != dwusbfltMsgScanRequest || h.Sequence != 42 {
		t.Fatalf("header %+v err=%v", h, err)
	}
	got, err := decodeScanRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Path != req.Path || string(got.Preview) != string(req.Preview) || got.Device.ID() != req.Device.ID() {
		t.Fatalf("round trip mismatch %+v", got)
	}
	reply := encodeScanReply(42, dwusbfltVerdictBlock, dwusbfltReasonPolicyBlock)
	h2, body2, err := parseFilterPayload(reply)
	if err != nil || h2.Type != dwusbfltMsgScanReply {
		t.Fatal(err)
	}
	v, r, err := decodeScanReply(body2)
	if err != nil || v != dwusbfltVerdictBlock || r != dwusbfltReasonPolicyBlock {
		t.Fatalf("reply decode v=%d r=%d err=%v", v, r, err)
	}
}

func TestMinifilterDeviceListAndConfig(t *testing.T) {
	cfg := minifilterConfig{ServicePID: 4242, ScanTimeoutMs: 1500, FailOpen: false, DefaultDenyUnlisted: true}
	frame := encodeConfig(1, cfg)
	_, body, err := parseFilterPayload(frame)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeConfig(body)
	if err != nil || got.ServicePID != 4242 || got.ScanTimeoutMs != 1500 || got.FailOpen || !got.DefaultDenyUnlisted {
		t.Fatalf("config %+v err=%v", got, err)
	}
	rules := []minifilterDeviceRule{{Device: Device{VID: "08", PID: "01", Serial: "X"}, Allow: true}}
	listFrame := encodeDeviceList(2, rules)
	_, lbody, err := parseFilterPayload(listFrame)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := decodeDeviceList(lbody)
	if err != nil || len(dec) != 1 || !dec[0].Allow || dec[0].Device.VID != "08" {
		t.Fatalf("device list %+v err=%v", dec, err)
	}
}

func TestMinifilterDeviceAllowDeny(t *testing.T) {
	b := &Bundle{EndpointMode: "enforce", ApprovedDevices: []ApprovedDevice{{VID: "1111", PID: "2222", Serial: "OK"}}}
	devOk := Device{VID: "1111", PID: "2222", Serial: "OK", Kind: "usb_mass_storage"}
	devBad := Device{VID: "9999", PID: "0000", Serial: "NO", Kind: "usb_mass_storage"}
	if !deviceAllowedByRules(devOk, b) || deviceAllowedByRules(devBad, b) {
		t.Fatal("device allow/deny mismatch")
	}
}

func installSignedBundle(t *testing.T, a *Agent, payload map[string]any) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	b, _ := json.Marshal(payload)
	p := base64.RawURLEncoding.EncodeToString(b)
	sig := ed25519.Sign(priv, []byte("DLPP1."+p))
	signed := "DLPP1." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
	a.cfg.UninstallPubKey = pubB64
	a.policy.pub = pubB64
	if _, err := a.policy.Install(signed, ""); err != nil {
		t.Fatal(err)
	}
}

func TestMinifilterContentBlockAllow(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.AgentID, cfg.Dev, cfg.ServerURL = "ag-mf-test", true, "http://127.0.0.1:9"
	_ = cfg.SetToken("x")
	if err := saveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	a, err := newAgent(dir)
	if err != nil {
		t.Fatal(err)
	}
	installSignedBundle(t, a, map[string]any{
		"v": 1, "serial": 2, "policy_version": 1, "issued_at": time.Now().UTC().Format(time.RFC3339),
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "endpoint_mode": "enforce",
		"approved_devices": []map[string]any{{"vid": "1111", "pid": "2222", "serial": "OK"}},
		"identifiers":      map[string]any{"pci_card": map[string]any{"kind": "builtin", "detector": "credit_card"}},
		"rules": []map[string]any{{"id": "R1", "severity": "high", "action": "block", "identifiers": []string{"pci_card"},
			"min_matches": 1, "event_types": []string{"file_copy"}}},
	})
	blockReq := minifilterScanRequest{
		Operation: dwusbfltOpWrite,
		Path:      `E:\secret\cards.txt`,
		Preview:   []byte("card 4111111111111111"),
		Device:    Device{VID: "1111", PID: "2222", Serial: "OK", Kind: "usb_mass_storage"},
	}
	v, _ := a.handleMinifilterScan(blockReq)
	if v != dwusbfltVerdictBlock {
		t.Fatalf("want block got %d", v)
	}
	allowReq := blockReq
	allowReq.Preview = []byte("hello world")
	v, _ = a.handleMinifilterScan(allowReq)
	if v != dwusbfltVerdictAllow {
		t.Fatalf("want allow got %d", v)
	}
}

func TestMinifilterFailModeAndPID(t *testing.T) {
	if minifilterFailOpenVerdict(true, true) != dwusbfltVerdictAllow {
		t.Fatal("fail-open timeout")
	}
	if minifilterFailOpenVerdict(false, true) != dwusbfltVerdictBlock {
		t.Fatal("fail-closed timeout")
	}
	if !minifilterPIDExempt(100, 100) || minifilterPIDExempt(100, 99) {
		t.Fatal("pid exempt")
	}
}

func TestMinifilterStatusHonest(t *testing.T) {
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.AgentID, cfg.Dev, cfg.ServerURL = "ag-mf-status", true, "http://127.0.0.1:9"
	_ = cfg.SetToken("x")
	if err := saveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	a, err := newAgent(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := a.mf.status()
	if st["state"] != minifilterStateNotInstalled {
		t.Fatalf("state %v", st["state"])
	}
	a.mf.setState(minifilterStateConnected)
	st = a.mf.status()
	if st["state"] != minifilterStateConnected {
		t.Fatal("must not report connected unless set")
	}
}
