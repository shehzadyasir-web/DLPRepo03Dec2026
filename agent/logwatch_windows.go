//go:build windows

package main

import (
	"os"
	"syscall"
)

func fileInodePlatform(st os.FileInfo) uint64 {
	if sys, ok := st.Sys().(*syscall.Win32FileAttributeData); ok {
		return uint64(sys.FileIndexHigh)<<32 | uint64(sys.FileIndexLow)
	}
	return 0
}