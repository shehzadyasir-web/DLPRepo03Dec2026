//go:build !unix && !windows

package main

import "os"

func fileInodePlatform(st os.FileInfo) uint64 { return 0 }