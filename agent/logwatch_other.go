//go:build !unix && !windows

package main

import "os"

func fileLogIdentityPlatform(path string, st os.FileInfo) logFileIdentity {
	_ = path
	_ = st
	return logFileIdentity{OK: false}
}

func logIdentityFailureDetail(string, os.FileInfo) string { return "platform unsupported" }
