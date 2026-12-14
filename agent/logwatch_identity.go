package main

import "os"

// logFileIdentity is the stable on-disk identity used for log rotation/tamper checks.
type logFileIdentity struct {
	FileIndex    uint64
	VolumeSerial uint32
	OK           bool
}

// fileLogIdentityForTest overrides identity lookup in unit tests (nil in production).
var fileLogIdentityForTest func(string, os.FileInfo) logFileIdentity

func fileLogIdentity(path string, st os.FileInfo) logFileIdentity {
	if fileLogIdentityForTest != nil {
		return fileLogIdentityForTest(path, st)
	}
	return fileLogIdentityPlatform(path, st)
}

// logInodeTamper reports a likely log replace (new file at the same path).
// Call only when both the previous and current identities were obtained successfully.
func logInodeTamper(prev logWatchState, cur logFileIdentity) bool {
	if !prev.IdOK || !cur.OK {
		return false
	}
	return prev.Inode != cur.FileIndex || prev.VolSerial != cur.VolumeSerial
}
