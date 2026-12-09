package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sign(t *testing.T, priv ed25519.PrivateKey, a Approval) string {
	t.Helper()
	b, _ := json.Marshal(a)
	p := base64.RawURLEncoding.EncodeToString(b)
	sig := ed25519.Sign(priv, []byte("DLPA1."+p))
	return "DLPA1." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestApprovalCodes(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	now := time.Now()
	ok := Approval{V: 1, Req: "AR-1", AgentID: "ag-123456789", Host: "WS-ERIN", Action: "uninstall", Exp: now.Add(time.Hour).Unix(), Nonce: "n1", By: "bob"}
	used := loadUsedNonces(t.TempDir())
	if _, err := verifyApproval(sign(t, priv, ok), pubB64, "ag-123456789", "ws-erin", "uninstall", now, used); err != nil {
		t.Fatalf("valid code rejected: %v", err)
	}
	if _, err := verifyApproval(sign(t, priv, ok), pubB64, "ag-123456789", "ws-erin", "uninstall", now, used); err == nil {
		t.Fatal("code accepted twice")
	}
	cases := map[string]func(a *Approval){
		"other agent":  func(a *Approval) { a.AgentID = "ag-other0000" },
		"other host":   func(a *Approval) { a.Host = "WS-BOB" },
		"other action": func(a *Approval) { a.Action = "stop" },
		"expired":      func(a *Approval) { a.Exp = now.Add(-time.Minute).Unix() },
	}
	for name, mut := range cases {
		a := ok
		a.Nonce = name
		mut(&a)
		if _, err := verifyApproval(sign(t, priv, a), pubB64, "ag-123456789", "WS-ERIN", "uninstall", now, used); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader) // forged with another key
	a := ok
	a.Nonce = "forged"
	if _, err := verifyApproval(sign(t, other, a), pubB64, "ag-123456789", "WS-ERIN", "uninstall", now, used); err != errBadCode {
		t.Errorf("forged code: %v", err)
	}
	code := sign(t, priv, Approval{V: 1, AgentID: "ag-123456789", Host: "WS-ERIN", Action: "uninstall", Exp: now.Add(time.Hour).Unix(), Nonce: "tamper"})
	parts := strings.Split(code, ".")
	evil, _ := json.Marshal(Approval{V: 1, AgentID: "ag-123456789", Host: "WS-ERIN", Action: "uninstall", Exp: now.Add(99 * time.Hour).Unix(), Nonce: "tamper"})
	if _, err := verifyApproval(parts[0]+"."+base64.RawURLEncoding.EncodeToString(evil)+"."+parts[2], pubB64, "ag-123456789", "WS-ERIN", "uninstall", now, used); err != errBadCode {
		t.Errorf("modified payload accepted: %v", err)
	}
	for _, junk := range []string{"", "DLPA1", "DLPA1.x.y", "XYZ.a.b"} {
		if _, err := verifyApproval(junk, pubB64, "ag-123456789", "WS-ERIN", "uninstall", now, used); err == nil {
			t.Errorf("junk %q accepted", junk)
		}
	}
}

func TestSDDLChecks(t *testing.T) {
	sids := []string{"S-1-5-21-1-2-3-512"}
	if !sddlProtected(serviceSDDL(sids), dangerService) {
		t.Error("protected service SDDL reported unprotected")
	}
	if sddlProtected(serviceSDDLRelaxed, dangerService) {
		t.Error("default service DACL (admins can stop/delete) reported protected")
	}
	for _, s := range []string{programDirSDDL(sids), dataDirSDDL(sids), quarantineDirSDDL(sids)} {
		if !sddlProtected(s, dangerFile) {
			t.Errorf("%s reported unprotected", s)
		}
	}
	if sddlProtected(relaxedDirSDDL(), dangerFile) || sddlProtected("D:(A;OICI;FA;;;BU)", dangerFile) {
		t.Error("writable dir reported protected")
	}
	if !sddlProtected(serviceKeySDDL(sids), dangerKey) || sddlProtected(serviceKeySDDLRelaxed, dangerKey) {
		t.Error("registry key check wrong")
	}
	// Windows renders well-known SIDs and hex masks; an admin ACE with 0x1301bf (modify) must be caught
	if sddlProtected("D:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BA)", dangerFile) {
		t.Error("hex modify right for admins not detected")
	}
	if sddlProtected("D:NO_ACCESS_CONTROL", dangerFile) || sddlProtected("", dangerFile) {
		t.Error("NULL DACL reported protected")
	}
	if !sddlProtected("D:(D;;WP;;;BA)(A;;CCLCSWLOCRRC;;;BA)(A;;FA;;;SY)", dangerService) {
		t.Error("deny ACEs must not count as grants")
	}
}

func makeDocx(t *testing.T, body string, label string) []byte {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, _ := z.Create("word/document.xml")
	w.Write([]byte(`<w:document><w:body><w:p><w:r><w:t>` + body + `</w:t></w:r></w:p></w:body></w:document>`))
	if label != "" {
		w, _ = z.Create("docProps/custom.xml")
		w.Write([]byte(`<Properties><property name="MSIP_Label_1234-abcd_Name"><vt:lpwstr>` + label + `</vt:lpwstr></property></Properties>`))
	}
	z.Close()
	return buf.Bytes()
}

func TestExtraction(t *testing.T) {
	d := t.TempDir()
	write := func(n string, b []byte) string { p := filepath.Join(d, n); os.WriteFile(p, b, 0o600); return p }
	fi := inspectFile(write("cards.csv", []byte("4111 1111 1111 1111\n")), 1<<20)
	if fi.Text == nil || !strings.Contains(*fi.Text, "4111") || len(fi.SHA256) != 64 {
		t.Fatalf("csv: %+v", fi)
	}
	fi = inspectFile(write("memo.docx", makeDocx(t, "IBAN DE89 3704 0044 0532 0130 00 &amp; more", "Confidential")), 1<<20)
	if fi.Text == nil || !strings.Contains(*fi.Text, "DE89 3704") || !strings.Contains(*fi.Text, "& more") || len(fi.Labels) != 1 || fi.Labels[0] != "Confidential" {
		t.Fatalf("docx: %+v %v", fi, fi.Labels)
	}
	var zb bytes.Buffer
	z := zip.NewWriter(&zb)
	w, _ := z.Create("inner/report.docx")
	w.Write(makeDocx(t, "ssn 123-45-6789", ""))
	z.Close()
	fi = inspectFile(write("bundle.zip", zb.Bytes()), 1<<20)
	if fi.Text == nil || !strings.Contains(*fi.Text, "123-45-6789") {
		t.Fatalf("nested zip: %+v", fi)
	}
	enc := append([]byte{0xD0, 0xCF, 0x11, 0xE0}, make([]byte, 100)...)
	if fi = inspectFile(write("locked.xlsx", enc), 1<<20); !fi.Encrypted {
		t.Fatalf("encrypted office not flagged: %+v", fi)
	}
	u16 := []byte{0xFF, 0xFE}
	for _, r := range "secret: 4111111111111111" {
		u16 = append(u16, byte(r), 0)
	}
	if fi = inspectFile(write("u16.txt", u16), 1<<20); fi.Text == nil || !strings.Contains(*fi.Text, "4111111111111111") {
		t.Fatalf("utf16: %+v", fi)
	}
	big := write("big.bin", make([]byte, 5000))
	if fi = inspectFile(big, 1000); fi.Text != nil || fi.SHA256 == "" || fi.Reason == "" {
		t.Fatalf("over limit: %+v", fi)
	}
	if fi = inspectFile(write("img.png", []byte{0x89, 'P', 'N', 'G', 0, 0, 0}), 1<<20); fi.Text != nil {
		t.Fatalf("binary got text: %+v", fi)
	}
}

func TestZipBombBounded(t *testing.T) {
	var zb bytes.Buffer
	z := zip.NewWriter(&zb)
	w, _ := z.Create("bomb.txt")
	w.Write(bytes.Repeat([]byte("A"), 80<<20))
	z.Close()
	_, _, _, reason := zipText(zb.Bytes(), 0, defaultExtractOptions())
	if !strings.Contains(reason, "too large") {
		t.Fatalf("zip bomb not bounded: %q", reason)
	}
}

func TestSpoolOrderAndBound(t *testing.T) {
	s := newSpool(t.TempDir(), 5)
	for i := 0; i < 8; i++ {
		s.Put(map[string]any{"i": i})
	}
	if s.Depth() != 5 || s.TakeDropped() != 3 {
		t.Fatalf("depth %d", s.Depth())
	}
	var got []float64
	n, err := s.Drain(context.Background(), func(evs []map[string]any) error {
		for _, e := range evs {
			got = append(got, e["i"].(float64))
		}
		return nil
	})
	if err != nil || n != 5 || got[0] != 3 || got[4] != 7 || s.Depth() != 0 {
		t.Fatalf("drain %v %v %v", n, err, got)
	}
}

func TestWatchDetectsNewAndChangedFiles(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "old.txt"), []byte("x"), 0o600)
	stop := make(chan struct{})
	out := make(chan string, 10)
	go watchDrive(stop, root, out)
	defer close(stop)
	time.Sleep(300 * time.Millisecond)
	os.MkdirAll(filepath.Join(root, "sub"), 0o700)
	os.WriteFile(filepath.Join(root, "sub", "new.txt"), []byte("hello"), 0o600)
	select {
	case p := <-out:
		if !strings.HasSuffix(p, "new.txt") {
			t.Fatalf("got %s (pre-existing files must not be reported)", p)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("new file not detected")
	}
}

// F18b: removals are reported too, so consumers can forget a deleted file.
func TestWatchReportsRemovedFiles(t *testing.T) {
	root := t.TempDir()
	gone := filepath.Join(root, "kept-after-warning.txt")
	os.WriteFile(gone, []byte("x"), 0o600)
	stop := make(chan struct{})
	out := make(chan string, 10)
	go watchDrive(stop, root, out)
	defer close(stop)
	time.Sleep(300 * time.Millisecond)
	os.Remove(gone)
	select {
	case p := <-out:
		if p != gone {
			t.Fatalf("got %s", p)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("removal not reported")
	}
}

// F18b, found on OneDrive: Yes keeps the file; the user deletes it and copies it back within seconds. NTFS gives the
// copy the old creation time, so the helper's key matched and the copy was skipped. A delete must clear the record.
func TestHelperForgetsADeletedFile(t *testing.T) {
	h := newUserHelper()
	dir := t.TempDir()
	p := filepath.Join(dir, "secret-test.txt")
	os.WriteFile(p, []byte("x"), 0o600)
	st, _ := os.Stat(p)
	h.done[p] = inspectKey(st) // handled: kept after "Yes"
	os.Remove(p)
	h.note(dir, p) // the watcher reports the removal
	if _, ok := h.done[p]; ok {
		t.Fatal("deleted file still remembered as handled")
	}
}

func TestConfigValidation(t *testing.T) {
	c := defaultConfig()
	c.AgentID, c.TokenProtected = newAgentID(), "x"
	c.ServerURL = "http://dlp.local"
	if c.Validate() == nil {
		t.Error("http accepted without --dev")
	}
	c.ServerURL = "https://dlp.local"
	c.InsecureSkipTLS = true
	if c.Validate() == nil {
		t.Error("insecure TLS accepted without --dev")
	}
	c.InsecureSkipTLS = false
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func testAgent(t *testing.T) *Agent {
	t.Helper()
	d := t.TempDir()
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	return &Agent{cfg: defaultConfig(), dir: d, log: log.New(io.Discard, "", 0), ctx: ctx, stop: stop, replay: make(chan struct{}, 1),
		mounted: map[string]Drive{}, watching: map[string]chan struct{}{}, pending: map[string]*pendingFile{},
		processed: map[string]string{}, now: time.Now}
}

// F18, found by the hands-on USB test: copying the same file to the stick again (Explorer keeps size and modification
// time) after it was removed was not inspected, because the path was remembered as already handled.
func TestFileReportedAgainByTheWatcherIsInspectedAgain(t *testing.T) {
	a := testAgent(t)
	usb := t.TempDir()
	p := filepath.Join(usb, "secret-test.txt")
	when := time.Date(2026, 11, 28, 22, 49, 4, 0, time.UTC)
	put := func() {
		os.WriteFile(p, []byte("DLPTEST-SYNTHETIC-7Q2X confidential"), 0o600)
		os.Chtimes(p, when, when)
	}
	put()
	st, _ := os.Stat(p)
	a.processed[p] = inspectKey(st) // first copy inspected (and then removed)
	os.Remove(p)
	put() // second copy: same bytes, same size, same modification time

	in, stop := make(chan string, 1), make(chan struct{})
	defer close(stop)
	go a.collect(Drive{Root: usb}, in, stop)
	in <- p
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		_, remembered := a.processed[p]
		queued := a.pending[p] != nil
		a.mu.Unlock()
		if queued {
			if remembered {
				t.Fatal("a file the watcher reports again must not be skipped as already handled")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the re-copied file was not queued for inspection")
}

// Improvement plan step 1: a file the agent removed and that is copied back is inspected again, even when the USB
// poller sees no change (same name, size and times, e.g. NTFS/FAT creation-time tunneling).
func TestRemovedFileCopiedBackIsInspectedAgain(t *testing.T) {
	a := testAgent(t)
	usb := t.TempDir()
	p := filepath.Join(usb, "secret-test.txt")
	os.WriteFile(p, []byte("DLPTEST-SYNTHETIC-7Q2X"), 0o600)
	st, _ := os.Stat(p)
	a.processed[p] = inspectKey(st)
	a.removed = map[string]time.Time{p: a.now()} // as quarantine() records it
	a.mu.Lock()
	a.recheckRemoved(a.now())
	_, remembered := a.processed[p]
	queued, still := a.pending[p] != nil, a.removed[p]
	a.mu.Unlock()
	if !queued || remembered || !still.IsZero() {
		t.Fatalf("copied-back file: queued=%v remembered=%v still-tracked=%v", queued, remembered, !still.IsZero())
	}
	// an old removal record expires after 15 minutes
	a.removed = map[string]time.Time{p + ".old": a.now().Add(-16 * time.Minute)}
	a.recheckRemoved(a.now())
	if len(a.removed) != 0 {
		t.Fatal("stale removal record not expired")
	}
}

// Improvement plan step 1: events are kept and retried when the inbox folder is missing, never dropped.
func TestHelperKeepsEventsWhenInboxIsMissing(t *testing.T) {
	root := t.TempDir()
	t.Setenv("DLPAGENT_DIR", filepath.Join(root, "DLPAgent")) // simulation layer
	t.Setenv("ProgramData", root)                             // Windows layer: dataDir() = %ProgramData%\DLPAgent
	h := newUserHelper()
	h.deliver(map[string]any{"type": "network_share_copy", "file": "a.txt"})
	h.deliver(map[string]any{"type": "network_share_copy", "file": "b.txt"})
	if len(h.unsent) != 2 {
		t.Fatalf("events not kept: %d", len(h.unsent))
	}
	inbox := filepath.Join(publicDir(), "inbox")
	if err := os.MkdirAll(inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	h.flushUnsent()
	files, _ := filepath.Glob(filepath.Join(inbox, "*.evt"))
	if len(h.unsent) != 0 || len(files) != 2 {
		t.Fatalf("after the folder exists: unsent=%d files=%d", len(h.unsent), len(files))
	}
}

// Improvement plan step 1: the overflow fallback recognises a copy by its creation time (Windows) or mtime.
func TestChangedSince(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.txt")
	os.WriteFile(p, []byte("x"), 0o600)
	st, _ := os.Stat(p)
	if !changedSince(st, time.Now().Add(-time.Minute)) {
		t.Fatal("a fresh file must count as changed")
	}
	old := time.Now().Add(-48 * time.Hour)
	os.Chtimes(p, old, old) // Explorer keeps the source's modification time
	st, _ = os.Stat(p)
	got := changedSince(st, time.Now().Add(-time.Minute))
	if want := fileBirth(st) != 0; got != want { // Windows: new creation time -> changed; elsewhere: no birth time
		t.Fatalf("old mtime: changedSince=%v, want %v (birth %d)", got, want, fileBirth(st))
	}
}

// F19, found by the owner's hands-on USB warn test: an unanswered warning was reported as "allowed_override".
func TestUnansweredWarningIsNotAnOverride(t *testing.T) {
	if o, d := keptOutcome(false); o != "completed" || !strings.Contains(d, "not answered") {
		t.Fatalf("unanswered: %s %q", o, d)
	}
	if o, _ := keptOutcome(true); o != "allowed_override" {
		t.Fatalf("answered yes: %s", o)
	}
}

func TestQuarantineRefusesContentChangedSinceInspection(t *testing.T) {
	a := testAgent(t)
	usb := t.TempDir()
	p := filepath.Join(usb, "export.csv")
	os.WriteFile(p, []byte("card 4111111111111111"), 0o600)
	inspected := fileSHA256(p)
	os.WriteFile(p, []byte("harmless text now, different bytes"), 0o600) // modified after inspection
	if got := a.quarantineVerified(p, inspected, []string{"R"}, "INC-1"); got != "changed_since_inspection" {
		t.Fatalf("got %s", got)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("file must not be moved when it changed since inspection")
	}
	if a.pending[p] == nil {
		t.Fatal("changed file must be queued for re-inspection")
	}
	if got := a.quarantineVerified(p, fileSHA256(p), []string{"R"}, "INC-1"); got != "quarantined" {
		t.Fatalf("unchanged file: %s", got)
	}
	if _, err := os.Stat(p + blockedSuffix); err != nil {
		t.Fatal("note missing")
	}
}
