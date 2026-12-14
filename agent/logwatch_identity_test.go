package main

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLogInodeTamperRequiresKnownIdentity(t *testing.T) {
	prev := logWatchState{IdOK: true, Inode: 10, VolSerial: 1}
	same := logFileIdentity{OK: true, FileIndex: 10, VolumeSerial: 1}
	diff := logFileIdentity{OK: true, FileIndex: 11, VolumeSerial: 1}
	if logInodeTamper(prev, same) {
		t.Fatal("same inode should not tamper")
	}
	if !logInodeTamper(prev, diff) {
		t.Fatal("changed inode should tamper")
	}
	if logInodeTamper(prev, logFileIdentity{OK: false}) {
		t.Fatal("must not report replace when current identity unknown")
	}
	if logInodeTamper(logWatchState{IdOK: false, Inode: 10}, diff) {
		t.Fatal("must not report replace when previous identity unknown")
	}
}

func TestLogIntegritySkipsReplaceWhenIdentityUnknown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "locked.log")
	if err := os.WriteFile(path, []byte("line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w := newLogWatcher(dir)
	ino := fileInode(path, mustStat(t, path))
	w.state[path] = logWatchState{Offset: 0, Size: 5, Inode: ino, IdOK: ino != 0}
	a := &Agent{dir: dir, log: log.New(io.Discard, "", 0), now: time.Now}
	fileLogIdentityForTest = func(string, os.FileInfo) logFileIdentity { return logFileIdentity{OK: false} }
	t.Cleanup(func() { fileLogIdentityForTest = nil })
	w.configure([]string{path}, nil)
	w.scanFile(a, path, true, false)
	for _, te := range a.tamper {
		if te.Kind == "log_integrity" && stringsContains(te.Detail, "replaced") {
			t.Fatalf("unexpected replace tamper: %+v", te)
		}
	}
}
