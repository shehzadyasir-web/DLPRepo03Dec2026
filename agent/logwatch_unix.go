//go:build unix

package main

import (
	"os"
	"syscall"
)

func fileInodePlatform(path string, st os.FileInfo) uint64 {
	_ = path
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint64(sys.Ino)
	}
	return 0
}
