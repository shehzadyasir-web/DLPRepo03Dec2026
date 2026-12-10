//go:build !unix && !windows

package main

import "os"

func fileInodePlatform(path string, st os.FileInfo) uint64 {
	_ = path
	_ = st
	return 0
}
