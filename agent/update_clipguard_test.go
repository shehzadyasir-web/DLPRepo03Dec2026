package main

// Signed self-update of the optional native component (dlp-clipguard.exe) together with the agent.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRelease struct {
	files  map[string][]byte // key -> bytes listed in the signed manifest
	served map[string][]byte // key -> bytes the server actually returns (tamper test)
}

func shaHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func newUpdateAgent(t *testing.T, rel fakeRelease, serial int64) (*Agent, string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	files := map[string]UpdateFile{}
	for k, b := range rel.files {
		files[k] = UpdateFile{SHA256: shaHex(b), Size: int64(len(b))}
	}
	payload, _ := json.Marshal(UpdateManifest{V: 1, Serial: serial, Version: "9.9.9", Ring: "pilot", Files: files})
	p := base64.RawURLEncoding.EncodeToString(payload)
	manifest := "DLPU1." + p + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte("DLPU1."+p)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/update" {
			_ = json.NewEncoder(w).Encode(UpdateOffer{Serial: serial, Manifest: manifest})
			return
		}
		key := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if !strings.HasPrefix(r.URL.Path, fmt.Sprintf("/api/agent/update/%d/", serial)) {
			http.NotFound(w, r)
			return
		}
		b, ok := rel.served[key]
		if !ok {
			b, ok = rel.files[key]
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	prog := t.TempDir()
	exe := filepath.Join(prog, "dlp-agent.exe")
	_ = os.WriteFile(exe, []byte("MZ agent old"), 0o755)
	a := &Agent{cfg: &Config{Enrolled: true, UninstallPubKey: base64.RawURLEncoding.EncodeToString(pub)}, dir: t.TempDir(),
		client: &Client{base: srv.URL, token: "t", http: srv.Client()}, exePath: exe, log: log.New(io.Discard, "", 0),
		ctx: context.Background(), now: time.Now, seen: map[string]time.Time{}}
	return a, exe
}

func read(t *testing.T, p string) string { t.Helper(); b, _ := os.ReadFile(p); return string(b) }

func TestUpdateReplacesClipguardAndRollbackRestoresBoth(t *testing.T) {
	arch := updateArch()
	rel := fakeRelease{files: map[string][]byte{arch: []byte("MZ agent new"), "clipguard-" + clipguardArch(): []byte("MZ clip new")}}
	a, exe := newUpdateAgent(t, rel, 5)
	cg := clipguardPath(exe)
	_ = os.WriteFile(cg, []byte("MZ clip old"), 0o755)
	if !a.checkUpdate(5) {
		t.Fatalf("update not applied: %+v", loadUpdateState(a.dir).Report)
	}
	if read(t, exe) != "MZ agent new" || read(t, prevPath(exe)) != "MZ agent old" ||
		read(t, cg) != "MZ clip new" || read(t, prevPath(cg)) != "MZ clip old" {
		t.Fatal("binaries not swapped as expected")
	}
	st := loadUpdateState(a.dir)
	if !st.Pending.Clipguard || !strings.Contains(st.Report.Detail, "dlp-clipguard updated") {
		t.Fatalf("state: %+v %+v", st.Pending, st.Report)
	}
	// the new build never becomes healthy: automatic rollback restores the agent AND the component
	st.Pending.To = Version
	_ = st.save(a.dir)
	for i := 0; i < maxUpdateBoots; i++ {
		preflightUpdate(a.dir, exe, func(string, ...any) {})
	}
	if !preflightUpdate(a.dir, exe, func(string, ...any) {}) {
		t.Fatal("expected rollback")
	}
	if read(t, exe) != "MZ agent old" || read(t, cg) != "MZ clip old" || read(t, cg+".bad") != "MZ clip new" {
		t.Fatalf("rollback: agent=%q clipguard=%q", read(t, exe), read(t, cg))
	}
	if r := loadUpdateState(a.dir).Report; r.Status != "rolled_back" || !strings.Contains(r.Detail, "dlp-clipguard") {
		t.Fatalf("report: %+v", r)
	}
}

func TestTamperedClipguardRefusesWholeUpdate(t *testing.T) {
	arch := updateArch()
	rel := fakeRelease{files: map[string][]byte{arch: []byte("MZ agent new"), "clipguard-" + clipguardArch(): []byte("MZ clip new")},
		served: map[string][]byte{"clipguard-" + clipguardArch(): []byte("MZ clip EVIL")}}
	a, exe := newUpdateAgent(t, rel, 6)
	cg := clipguardPath(exe)
	_ = os.WriteFile(cg, []byte("MZ clip old"), 0o755)
	if a.checkUpdate(6) {
		t.Fatal("tampered component accepted")
	}
	if read(t, exe) != "MZ agent old" || read(t, cg) != "MZ clip old" || fileExists(exe+".new") || fileExists(cg+".new") {
		t.Fatal("something was swapped or left behind despite the tampered component")
	}
	if r := loadUpdateState(a.dir).Report; r.Status != "failed" || !strings.Contains(r.Detail, "dlp-clipguard") {
		t.Fatalf("report: %+v", r)
	}
	if len(a.tamper) != 1 || a.tamper[0].Kind != "update_rejected" {
		t.Fatalf("tamper: %+v", a.tamper)
	}
}

func TestInstalledServiceRefreshAfterClipguardSwap(t *testing.T) {
	arch := updateArch()
	rel := fakeRelease{files: map[string][]byte{arch: []byte("MZ agent new"), "clipguard-" + clipguardArch(): []byte("MZ clip new")}}
	a, exe := newUpdateAgent(t, rel, 9)
	_ = os.WriteFile(clipguardPath(exe), []byte("MZ clip old"), 0o755)
	if !a.checkUpdate(9) {
		t.Fatal("update not applied")
	}
	var helper, cg bool
	prev := sessionRestartFn
	sessionRestartFn = func(got string, h, c bool) (int, string) {
		if got != exe {
			t.Errorf("restart exe %q want %q", got, exe)
		}
		helper, cg = h, c
		return 2, "stub"
	}
	t.Cleanup(func() { sessionRestartFn = prev })
	a.runMode = "installed-service"
	a.cfg.MonitorSync = true
	a.refreshUserSessionComponents()
	if !helper || !cg {
		t.Fatalf("signed swap must restart helper and clipguard in existing sessions, helper=%v clipguard=%v", helper, cg)
	}
}

func TestUnchangedOrAbsentClipguardIsLeftAlone(t *testing.T) {
	arch := updateArch()
	same := []byte("MZ clip same")
	rel := fakeRelease{files: map[string][]byte{arch: []byte("MZ agent new"), "clipguard-" + clipguardArch(): same}}
	a, exe := newUpdateAgent(t, rel, 7)
	cg := clipguardPath(exe)
	_ = os.WriteFile(cg, same, 0o755)
	if !a.checkUpdate(7) {
		t.Fatal("update not applied")
	}
	if fileExists(prevPath(cg)) || loadUpdateState(a.dir).Pending.Clipguard {
		t.Fatal("identical component should not be swapped")
	}
	// release without the component (older packaging): agent updates, nothing about clipguard changes
	rel2 := fakeRelease{files: map[string][]byte{arch: []byte("MZ agent new")}}
	b, exe2 := newUpdateAgent(t, rel2, 8)
	if !b.checkUpdate(8) || fileExists(clipguardPath(exe2)) {
		t.Fatal("agent-only release")
	}
}
