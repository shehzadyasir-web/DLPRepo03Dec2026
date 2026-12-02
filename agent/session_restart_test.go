package main

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSessionWantsComponents(t *testing.T) {
	cases := []struct {
		id, state uint32
		want      bool
	}{
		{0, wtsActive, false},
		{1, wtsActive, true},
		{2, wtsConnected, true},
		{3, wtsDisconnected, true},
		{4, 2, false}, // WTSConnectQuery
		{4, 6, false}, // WTSListen
		{1, 5, false}, // WTSIdle
	}
	for _, c := range cases {
		if got := sessionWantsComponents(c.id, c.state); got != c.want {
			t.Errorf("session %d state %d: got %v want %v", c.id, c.state, got, c.want)
		}
	}
}

func TestRefreshUserSessionSkippedInConsoleMode(t *testing.T) {
	var calls int
	prev := sessionRestartFn
	sessionRestartFn = func(string, bool, bool) (int, string) {
		calls++
		return 0, "stub"
	}
	t.Cleanup(func() { sessionRestartFn = prev })
	a := &Agent{cfg: &Config{MonitorSync: true}, runMode: "console", exePath: filepath.Join(t.TempDir(), "dlp-agent.exe"),
		log: log.New(io.Discard, "", 0)}
	a.refreshUserSessionComponents()
	if calls != 0 {
		t.Fatalf("console mode must not restart session processes, calls=%d", calls)
	}
}

func TestRefreshUserSessionStartsHelperAndClipguard(t *testing.T) {
	prog := t.TempDir()
	exe := filepath.Join(prog, "dlp-agent.exe")
	_ = os.WriteFile(exe, []byte("MZ"), 0o755)
	_ = os.WriteFile(clipguardPath(exe), []byte("MZ"), 0o755)
	var gotExe string
	var gotHelper, gotCG bool
	prev := sessionRestartFn
	sessionRestartFn = func(agentExe string, helper, clipguard bool) (int, string) {
		gotExe, gotHelper, gotCG = agentExe, helper, clipguard
		return 1, "stub"
	}
	t.Cleanup(func() { sessionRestartFn = prev })
	a := &Agent{cfg: &Config{MonitorShares: true, MonitorSync: false}, runMode: "installed-service", exePath: exe,
		log: log.New(io.Discard, "", 0)}
	a.refreshUserSessionComponents()
	if gotExe != exe || !gotHelper || !gotCG {
		t.Fatalf("exe=%q helper=%v clipguard=%v", gotExe, gotHelper, gotCG)
	}
}

func TestRefreshUserSessionClipguardWithoutShareWatch(t *testing.T) {
	prog := t.TempDir()
	exe := filepath.Join(prog, "dlp-agent.exe")
	_ = os.WriteFile(exe, []byte("MZ"), 0o755)
	_ = os.WriteFile(clipguardPath(exe), []byte("MZ"), 0o755)
	var gotHelper, gotCG bool
	prev := sessionRestartFn
	sessionRestartFn = func(_ string, helper, clipguard bool) (int, string) {
		gotHelper, gotCG = helper, clipguard
		return 1, "stub"
	}
	t.Cleanup(func() { sessionRestartFn = prev })
	a := &Agent{cfg: &Config{}, runMode: "installed-service", exePath: exe, log: log.New(io.Discard, "", 0)}
	a.refreshUserSessionComponents()
	if gotHelper || !gotCG {
		t.Fatalf("clipboard must start even when share/sync watch is off: helper=%v clipguard=%v", gotHelper, gotCG)
	}
}

func TestRefreshUserSessionNoopWithoutComponents(t *testing.T) {
	var calls int
	prev := sessionRestartFn
	sessionRestartFn = func(string, bool, bool) (int, string) {
		calls++
		return 0, "stub"
	}
	t.Cleanup(func() { sessionRestartFn = prev })
	a := &Agent{cfg: &Config{}, runMode: "installed-service", exePath: filepath.Join(t.TempDir(), "dlp-agent.exe"),
		log: log.New(io.Discard, "", 0)}
	a.refreshUserSessionComponents()
	if calls != 0 {
		t.Fatal("no helper and no clipguard binary: nothing to start")
	}
}

func TestSimSessionCountFromEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux simulation twin; the Windows path uses WTS and must not run from unit tests")
	}
	t.Setenv("DLPAGENT_SIM_SESSIONS", "1, 2,")
	n, detail := restartUserSessionComponents("/tmp/dlp-agent.exe", true, true)
	if n != 2 || !strings.Contains(detail, "clipguard=true") || !strings.Contains(detail, "helper=true") {
		t.Fatalf("sim: n=%d detail=%s", n, detail)
	}
}

func TestClipguardAndHelperCommandLines(t *testing.T) {
	exe := `C:\Program Files\DLP Agent\dlp-agent.exe`
	app, cmd, dir := clipguardCmdLine(exe)
	if !strings.Contains(cmd, `run --agent`) || !strings.Contains(cmd, exe) || filepath.Base(app) != "dlp-clipguard.exe" {
		t.Fatalf("clipguard cmd: app=%q cmd=%q dir=%q", app, cmd, dir)
	}
	app, cmd, dir = helperCmdLine(exe)
	if app != exe || !strings.Contains(cmd, "user-helper") || dir != filepath.Dir(exe) {
		t.Fatalf("helper cmd: app=%q cmd=%q dir=%q", app, cmd, dir)
	}
}
