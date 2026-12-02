//go:build windows

package main

// Reproduces the bug found on the Hyper-V pilot VM: the second signed update failed with "Access is denied" because
// dlp-agent.prev.exe was still a RUNNING image (the signed-in user's helper / native host started from the previous
// build), so it could neither be deleted nor overwritten by the rename.

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestSwapInWhilePreviousBuildIsRunning(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "dlp-agent.exe")
	prev := prevPath(exe)
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	b, err := os.ReadFile(cmdExe)
	if err != nil {
		t.Skip("no cmd.exe")
	}
	_ = os.WriteFile(prev, b, 0o755) // an older build, still running in a user session
	p := exec.Command(prev, "/c", "ping", "-n", "6", "127.0.0.1")
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Process.Kill(); _ = p.Wait() }()
	time.Sleep(300 * time.Millisecond)
	if os.Remove(prev) == nil {
		t.Skip("running image could be deleted - this Windows does not lock images; nothing to reproduce")
	}
	_ = os.WriteFile(exe, []byte("MZ current"), 0o755)
	_ = os.WriteFile(exe+".new", []byte("MZ next"), 0o755)
	if err := swapIn(exe+".new", exe, prev); err != nil {
		t.Fatalf("swap with a running previous build: %v", err)
	}
	if read(t, exe) != "MZ next" || read(t, prev) != "MZ current" {
		t.Fatal("wrong files after the swap")
	}
	old, _ := filepath.Glob(filepath.Join(dir, "*.old"))
	if len(old) != 1 {
		t.Fatalf("running image should have been set aside as .old: %v", old)
	}
	_ = p.Process.Kill()
	_ = p.Wait()
	time.Sleep(300 * time.Millisecond)
	cleanupOld(dir)
	if old, _ := filepath.Glob(filepath.Join(dir, "*.old")); len(old) != 0 {
		t.Fatalf("set-aside image not cleaned up after it stopped running: %v", old)
	}
}
