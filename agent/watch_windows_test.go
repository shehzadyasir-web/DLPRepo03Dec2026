//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// F16 (pilot, round 3): two user-helpers in one session asked and reported every share warning twice.
func TestSessionLockAllowsOneHolderPerSession(t *testing.T) {
	name := "DLPTestLock" + time.Now().Format("150405.000000")
	release, ok := sessionLock(name)
	if !ok {
		t.Fatal("first holder refused")
	}
	if _, ok2 := sessionLock(name); ok2 {
		t.Fatal("second holder in the same session was allowed")
	}
	release()
	release2, ok3 := sessionLock(name)
	if !ok3 {
		t.Fatal("lock not available again after release")
	}
	release2()
}

// Found on the pilot: the user helper's Yes/No warning never timed out, so it stopped handling other files.
func TestAskUserTimesOutWhenNobodyAnswers(t *testing.T) {
	if isSystem() {
		t.Skip("service path (WTSSendMessage) has its own timeout")
	}
	old := askTimeout
	askTimeout = 1500 * time.Millisecond
	defer func() { askTimeout = old }()
	t0 := time.Now()
	yes, answered := askUser("DLP test", "Automated test: this closes by itself in 1.5 s.")
	if d := time.Since(t0); d > 10*time.Second || d < time.Second {
		t.Fatalf("dialog returned after %v", d)
	}
	if yes || answered {
		t.Fatalf("timeout reported as an answer: yes=%v answered=%v", yes, answered)
	}
}

// Sync folders and shares are watched with ReadDirectoryChangesW (a real OneDrive took 5-14 s per polling walk).
// F18b: ReadDirectoryChangesW removals reach the consumer (the helper then forgets the file).
func TestWatchChangesReportsRemovals(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "secret-test.txt")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	out := make(chan string, 64)
	go func() { _ = watchChanges(stop, root, out) }()
	time.Sleep(300 * time.Millisecond)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case got := <-out:
			if got == p {
				if _, err := os.Stat(got); !os.IsNotExist(err) {
					t.Fatal("reported path should be gone")
				}
				return
			}
		case <-deadline:
			t.Fatal("removal not reported within 2 s")
		}
	}
}

func TestWatchChangesReportsNewFilesQuicklyAndStops(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	out := make(chan string, 64)
	ret := make(chan error, 1)
	go func() { ret <- watchFolder(stop, root, out) }()
	time.Sleep(300 * time.Millisecond)

	want := filepath.Join(root, "sub", "deep", "card.txt")
	t0 := time.Now()
	if err := os.WriteFile(want, []byte("4111 1111 1111 1111"), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(2 * time.Second) // polling would need >= 2 s plus a walk
	for got := false; !got; {
		select {
		case p := <-out:
			got = p == want
		case <-deadline:
			t.Fatal("new file in a subfolder not reported within 2 s")
		}
	}
	if d := time.Since(t0); d > time.Second {
		t.Errorf("change notification took %v", d)
	}
	// rename into the folder (save-as / sync clients) is reported under the new name
	src := filepath.Join(t.TempDir(), "x.tmp")
	_ = os.WriteFile(src, []byte("x"), 0o644)
	renamed := filepath.Join(root, "moved-in.txt")
	if err := os.Rename(src, renamed); err != nil {
		t.Skip("rename across temp dirs not possible here: ", err)
	}
	deadline = time.After(2 * time.Second)
	for got := false; !got; {
		select {
		case p := <-out:
			got = p == renamed
		case <-deadline:
			t.Fatal("file moved into the folder not reported")
		}
	}
	close(stop)
	select {
	case err := <-ret:
		if err != nil {
			t.Fatalf("watcher returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not stop")
	}
}
