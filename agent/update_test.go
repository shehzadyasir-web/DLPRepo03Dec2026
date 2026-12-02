package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPreflightCountsBootsThenRestoresPrevious(t *testing.T) {
	dir, prog := t.TempDir(), t.TempDir()
	exe := filepath.Join(prog, "dlp-agent.exe")
	_ = os.WriteFile(exe, []byte("new"), 0o755)
	_ = os.WriteFile(prevPath(exe), []byte("old"), 0o755)
	st := &UpdateState{AppliedSerial: 7, Pending: &PendingUpdate{Serial: 7, From: "0.9.0", To: Version, Since: time.Now()}}
	_ = st.save(dir)
	logf := func(string, ...any) {}
	for i := 1; i <= maxUpdateBoots; i++ {
		if preflightUpdate(dir, exe, logf) {
			t.Fatalf("boot %d: restored too early", i)
		}
	}
	if !preflightUpdate(dir, exe, logf) {
		t.Fatal("expected rollback after the boot budget")
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Fatalf("previous binary not restored: %q", b)
	}
	if b, _ := os.ReadFile(exe + ".bad"); string(b) != "new" {
		t.Fatal("failed build not kept aside for analysis")
	}
	got := loadUpdateState(dir)
	if got.Pending != nil || got.Report.Status != "rolled_back" || got.AppliedSerial != 7 {
		t.Fatalf("state after rollback: %+v %+v", got, got.Report)
	}
	if preflightUpdate(dir, exe, logf) {
		t.Fatal("no further action expected once rolled back")
	}
}

func TestPreflightWithoutPreviousBinaryReportsFailure(t *testing.T) {
	dir, prog := t.TempDir(), t.TempDir()
	exe := filepath.Join(prog, "dlp-agent.exe")
	_ = os.WriteFile(exe, []byte("new"), 0o755)
	_ = (&UpdateState{Pending: &PendingUpdate{Serial: 3, To: Version, Boots: maxUpdateBoots}}).save(dir)
	if preflightUpdate(dir, exe, func(string, ...any) {}) {
		t.Fatal("cannot roll back without a previous binary")
	}
	if r := loadUpdateState(dir).Report; r == nil || r.Status != "failed" {
		t.Fatalf("report: %+v", r)
	}
}

func TestPreflightIgnoresForeignBinary(t *testing.T) {
	dir := t.TempDir()
	_ = (&UpdateState{Pending: &PendingUpdate{Serial: 4, To: "9.9.9"}}).save(dir)
	if preflightUpdate(dir, filepath.Join(t.TempDir(), "x"), func(string, ...any) {}) {
		t.Fatal("unexpected restart")
	}
	st := loadUpdateState(dir)
	if st.Pending != nil || st.Report.Status != "failed" {
		t.Fatalf("state: %+v", st)
	}
}
