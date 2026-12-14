package main

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLogTailRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	if err := os.WriteFile(path, []byte("line1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := &logWatchState{Offset: 0}
	lines, _, off, err := tailGrowth(path, st, 1024)
	if err != nil || len(lines) != 1 || off == 0 {
		t.Fatalf("initial tail: lines=%d off=%d err=%v", len(lines), off, err)
	}
	// append
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = io.WriteString(f, "pan 4111 1111 1111 1111\n")
	f.Close()
	st.Offset = off
	lines2, _, off2, _ := tailGrowth(path, st, 1024)
	if len(lines2) < 1 || off2 <= off {
		t.Fatalf("growth: %+v off2=%d", lines2, off2)
	}
	// truncation
	_ = os.WriteFile(path, []byte("reset\n"), 0o644)
	st.Offset = 999
	_, _, off3, _ := tailGrowth(path, st, 1024)
	if off3 > 6 {
		t.Fatalf("expected offset reset after truncate, got %d", off3)
	}
}

func TestLogIntegrityDetectsTruncation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "w.log")
	_ = os.WriteFile(path, []byte(stringsRepeat("x\n", 100)), 0o644)
	w := newLogWatcher(dir)
	ino := fileInode(path, mustStat(t, path))
	w.state[path] = logWatchState{Offset: 50, Size: 200, Inode: ino, IdOK: ino != 0}
	a := &Agent{dir: dir, log: log.New(io.Discard, "", 0), tamper: nil, now: time.Now}
	bundle := &Bundle{LogMonitorEnabled: true, LogIntegrityEnabled: true}
	// shrink file
	_ = os.WriteFile(path, []byte("short\n"), 0o644)
	a.policy = &PolicyStore{bundle: &Bundle{LogMonitorEnabled: true, LogIntegrityEnabled: true}}
	w.configure([]string{path}, nil)
	w.scanFile(a, path, true, true)
	found := false
	for _, te := range a.tamper {
		if te.Kind == "log_integrity" && stringsContains(te.Detail, "truncated") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected truncation tamper, got %+v", a.tamper)
	}
	_ = bundle
}

func TestWindowsLogClearEventIDs(t *testing.T) {
	os.Setenv("DLPAGENT_SIM_WINLOG_CLEAR", "1")
	defer os.Unsetenv("DLPAGENT_SIM_WINLOG_CLEAR")
	ids := windowsLogClearEventIDs()
	if len(ids) != 2 || ids[0] != "1102" {
		t.Fatalf("unexpected sim event IDs: %+v", ids)
	}
}

func mustStat(t *testing.T, p string) os.FileInfo {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func stringsRepeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

func stringsContains(a, b string) bool {
	return len(a) >= len(b) && (a == b || len(b) == 0 || indexStr(a, b) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
