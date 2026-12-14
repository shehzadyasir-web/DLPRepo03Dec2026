//go:build windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

// FILE_READ_ATTRIBUTES is enough for GetFileInformationByHandle (no file data read).
const fileReadAttributes = 0x0080

func fileLogIdentityPlatform(path string, st os.FileInfo) logFileIdentity {
	id, err := windowsFileIdentityByPath(path)
	if err != nil {
		return logFileIdentity{OK: false}
	}
	_ = st
	return id
}

func logIdentityFailureDetail(path string, st os.FileInfo) string {
	_ = st
	_, err := windowsFileIdentityByPath(path)
	if err == nil {
		return ""
	}
	return err.Error()
}

func windowsFileIdentityByPath(path string) (logFileIdentity, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return logFileIdentity{}, fmt.Errorf("path encoding: %w", err)
	}
	h, err := syscall.CreateFile(
		p,
		fileReadAttributes,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return logFileIdentity{}, fmt.Errorf("CreateFile(FILE_READ_ATTRIBUTES): %w", err)
	}
	defer syscall.CloseHandle(h)
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return logFileIdentity{}, fmt.Errorf("GetFileInformationByHandle: %w", err)
	}
	idx := uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
	return logFileIdentity{
		FileIndex:    idx,
		VolumeSerial: info.VolumeSerialNumber,
		OK:           true,
	}, nil
}
