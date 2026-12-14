//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsFileIdentityUsesReadAttributes(t *testing.T) {
	if fileReadAttributes != 0x0080 {
		t.Fatalf("fileReadAttributes = %#x, want 0x80", fileReadAttributes)
	}
	path := filepath.Join(t.TempDir(), "app.log")
	if err := os.WriteFile(path, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	id, err := windowsFileIdentityByPath(path)
	if err != nil {
		t.Fatal(err)
	}
	if !id.OK || id.FileIndex == 0 {
		t.Fatalf("expected non-zero identity, got %+v", id)
	}
	st, _ := os.Stat(path)
	id2 := fileLogIdentity(path, st)
	if !id2.OK || id2.FileIndex != id.FileIndex || id2.VolumeSerial != id.VolumeSerial {
		t.Fatalf("platform wrapper mismatch: %+v vs %+v", id, id2)
	}
}
