//go:build unix

package main

import (
	"os"
	"syscall"
)

func fileLogIdentityPlatform(path string, st os.FileInfo) logFileIdentity {
	_ = path
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return logFileIdentity{FileIndex: uint64(sys.Ino), OK: true}
	}
	return logFileIdentity{OK: false}
}

func logIdentityFailureDetail(string, os.FileInfo) string { return "stat inode unavailable" }
