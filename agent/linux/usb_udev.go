// Package linux contains helpers for Linux endpoint packaging and device discovery.
package linux

import (
	"bufio"
	"bytes"
	"strings"
)

// USBInfo holds mass-storage identity fields parsed from udevadm-style records.
type USBInfo struct {
	VID     string
	PID     string
	Serial  string
	Vendor  string
	Product string
	DevNode string
}

// ParseUdevInfo parses key=value lines emitted by `udevadm info` or stored in .dlp-device.json comments.
func ParseUdevInfo(text string) USBInfo {
	var info USBInfo
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "ID_VENDOR_ID":
			info.VID = normalizeHexID(val)
		case "ID_MODEL_ID":
			info.PID = normalizeHexID(val)
		case "ID_SERIAL_SHORT", "ID_SERIAL":
			if info.Serial == "" {
				info.Serial = val
			}
		case "ID_VENDOR":
			info.Vendor = val
		case "ID_MODEL":
			info.Product = val
		case "DEVNAME", "DEVNODE":
			if info.DevNode == "" {
				info.DevNode = val
			}
		}
	}
	if info.Serial == "" {
		info.Serial = "unknown"
	}
	return info
}

// ParseUdevBytes is ParseUdevInfo for byte slices.
func ParseUdevBytes(b []byte) USBInfo {
	return ParseUdevInfo(string(bytes.TrimSpace(b)))
}

func normalizeHexID(s string) string {
	s = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "0x"))
	if len(s) == 4 {
		return s
	}
	return s
}
