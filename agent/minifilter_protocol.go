package main

/*
Wire protocol shared with driver/minifilter/protocol.h — keep field order and sizes identical.
*/

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

const (
	dwusbfltMagic           = 0x46555744 // 'DWUF'
	dwusbfltProtocolVersion = 1

	dwusbfltVIDLen    = 8
	dwusbfltPIDLen    = 8
	dwusbfltSerialLen = 64

	dwusbfltMaxPathChars         = 260
	dwusbfltMaxWritePreview      = 64 * 1024
	dwusbfltMaxDeviceListEntries = 256

	dwusbfltMsgScanRequest = 1
	dwusbfltMsgScanReply   = 2
	dwusbfltMsgDeviceList  = 3
	dwusbfltMsgConfig      = 4

	dwusbfltOpCreate         = 1
	dwusbfltOpWrite          = 2
	dwusbfltOpSetInformation = 3
	dwusbfltOpCleanup        = 4

	dwusbfltVerdictAllow = 0
	dwusbfltVerdictBlock = 1

	dwusbfltReasonNone               = 0
	dwusbfltReasonDeviceDenied       = 1
	dwusbfltReasonPolicyBlock        = 2
	dwusbfltReasonScanTimeout        = 3
	dwusbfltReasonServiceUnavailable = 4

	sizeofDeviceID      = 80
	sizeofMsgHeader     = 16
	sizeofScanRequest   = 112
	sizeofScanReply     = 8
	sizeofConfig        = 12
	sizeofDeviceEntry   = 88
	sizeofDeviceListHdr = 4
)

type dwusbfltDeviceID struct {
	VID    [dwusbfltVIDLen]byte
	PID    [dwusbfltPIDLen]byte
	Serial [dwusbfltSerialLen]byte
}

func deviceIDFromDevice(d Device) dwusbfltDeviceID {
	var out dwusbfltDeviceID
	copyASCIIField(out.VID[:], d.VID)
	copyASCIIField(out.PID[:], d.PID)
	copyASCIIField(out.Serial[:], d.Serial)
	return out
}

func (id dwusbfltDeviceID) toDevice() Device {
	return Device{
		VID:    trimASCIIField(id.VID[:]),
		PID:    trimASCIIField(id.PID[:]),
		Serial: trimASCIIField(id.Serial[:]),
		Kind:   "usb_mass_storage",
	}
}

func copyASCIIField(dst []byte, s string) {
	for i := 0; i < len(dst); i++ {
		if i < len(s) {
			dst[i] = s[i]
		} else {
			dst[i] = 0
		}
	}
}

func trimASCIIField(b []byte) string {
	n := len(b)
	for n > 0 && b[n-1] == 0 {
		n--
	}
	return string(b[:n])
}

type dwusbfltMsgHeader struct {
	Magic    uint32
	Version  uint16
	Type     uint16
	Sequence uint32
	BodySize uint32
}

func encodeHeader(h dwusbfltMsgHeader) []byte {
	buf := make([]byte, sizeofMsgHeader)
	binary.LittleEndian.PutUint32(buf[0:], h.Magic)
	binary.LittleEndian.PutUint16(buf[4:], h.Version)
	binary.LittleEndian.PutUint16(buf[6:], h.Type)
	binary.LittleEndian.PutUint32(buf[8:], h.Sequence)
	binary.LittleEndian.PutUint32(buf[12:], h.BodySize)
	return buf
}

func decodeHeader(buf []byte) (dwusbfltMsgHeader, error) {
	if len(buf) < sizeofMsgHeader {
		return dwusbfltMsgHeader{}, errors.New("header too short")
	}
	h := dwusbfltMsgHeader{
		Magic:    binary.LittleEndian.Uint32(buf[0:]),
		Version:  binary.LittleEndian.Uint16(buf[4:]),
		Type:     binary.LittleEndian.Uint16(buf[6:]),
		Sequence: binary.LittleEndian.Uint32(buf[8:]),
		BodySize: binary.LittleEndian.Uint32(buf[12:]),
	}
	if h.Magic != dwusbfltMagic || h.Version != dwusbfltProtocolVersion {
		return dwusbfltMsgHeader{}, errors.New("bad protocol magic/version")
	}
	return h, nil
}

type minifilterScanRequest struct {
	Operation         uint32
	CreateDisposition uint32
	FileSize          uint64
	Path              string
	Preview           []byte
	WriteOffset       uint32
	Device            Device
	Sequence          uint32
}

func encodeScanRequest(req minifilterScanRequest) ([]byte, error) {
	pathUTF16 := utf16.Encode([]rune(req.Path))
	if len(pathUTF16) > dwusbfltMaxPathChars {
		pathUTF16 = pathUTF16[:dwusbfltMaxPathChars]
	}
	preview := req.Preview
	if len(preview) > dwusbfltMaxWritePreview {
		preview = preview[:dwusbfltMaxWritePreview]
	}
	body := make([]byte, sizeofScanRequest+len(pathUTF16)*2+len(preview))
	binary.LittleEndian.PutUint32(body[0:], req.Operation)
	binary.LittleEndian.PutUint32(body[4:], req.CreateDisposition)
	binary.LittleEndian.PutUint64(body[8:], req.FileSize)
	binary.LittleEndian.PutUint32(body[16:], uint32(len(pathUTF16)))
	binary.LittleEndian.PutUint32(body[20:], uint32(len(preview)))
	binary.LittleEndian.PutUint32(body[24:], req.WriteOffset)
	binary.LittleEndian.PutUint32(body[28:], 0)
	dev := deviceIDFromDevice(req.Device)
	copy(body[32:32+sizeofDeviceID], marshalDeviceID(dev))
	off := sizeofScanRequest
	for _, r := range pathUTF16 {
		binary.LittleEndian.PutUint16(body[off:], r)
		off += 2
	}
	copy(body[off:], preview)
	return append(encodeHeader(dwusbfltMsgHeader{
		Magic: dwusbfltMagic, Version: dwusbfltProtocolVersion, Type: dwusbfltMsgScanRequest,
		Sequence: req.Sequence, BodySize: uint32(len(body)),
	}), body...), nil
}

func decodeScanRequest(payload []byte) (minifilterScanRequest, error) {
	if len(payload) < sizeofScanRequest {
		return minifilterScanRequest{}, errors.New("scan request body too short")
	}
	req := minifilterScanRequest{
		Operation:         binary.LittleEndian.Uint32(payload[0:]),
		CreateDisposition: binary.LittleEndian.Uint32(payload[4:]),
		FileSize:          binary.LittleEndian.Uint64(payload[8:]),
		WriteOffset:       binary.LittleEndian.Uint32(payload[24:]),
		Device:            unmarshalDeviceID(payload[32 : 32+sizeofDeviceID]).toDevice(),
	}
	pathChars := int(binary.LittleEndian.Uint32(payload[16:]))
	previewLen := int(binary.LittleEndian.Uint32(payload[20:]))
	off := sizeofScanRequest
	if off+pathChars*2+previewLen > len(payload) {
		return minifilterScanRequest{}, errors.New("scan request truncated")
	}
	u16 := make([]uint16, pathChars)
	for i := 0; i < pathChars; i++ {
		u16[i] = binary.LittleEndian.Uint16(payload[off:])
		off += 2
	}
	req.Path = string(utf16.Decode(u16))
	req.Preview = append([]byte(nil), payload[off:off+previewLen]...)
	return req, nil
}

func encodeScanReply(sequence uint32, verdict, reason uint32) []byte {
	body := make([]byte, sizeofScanReply)
	binary.LittleEndian.PutUint32(body[0:], verdict)
	binary.LittleEndian.PutUint32(body[4:], reason)
	return append(encodeHeader(dwusbfltMsgHeader{
		Magic: dwusbfltMagic, Version: dwusbfltProtocolVersion, Type: dwusbfltMsgScanReply,
		Sequence: sequence, BodySize: sizeofScanReply,
	}), body...)
}

func decodeScanReply(payload []byte) (verdict, reason uint32, err error) {
	if len(payload) < sizeofScanReply {
		return 0, 0, errors.New("scan reply too short")
	}
	return binary.LittleEndian.Uint32(payload[0:]),
		binary.LittleEndian.Uint32(payload[4:]), nil
}

type minifilterConfig struct {
	ServicePID          uint32
	ScanTimeoutMs       uint32
	FailOpen            bool
	DefaultDenyUnlisted bool
}

func encodeConfig(seq uint32, cfg minifilterConfig) []byte {
	body := make([]byte, sizeofConfig)
	binary.LittleEndian.PutUint32(body[0:], cfg.ServicePID)
	binary.LittleEndian.PutUint32(body[4:], cfg.ScanTimeoutMs)
	if cfg.FailOpen {
		body[8] = 1
	}
	if cfg.DefaultDenyUnlisted {
		body[9] = 1
	}
	return append(encodeHeader(dwusbfltMsgHeader{
		Magic: dwusbfltMagic, Version: dwusbfltProtocolVersion, Type: dwusbfltMsgConfig,
		Sequence: seq, BodySize: sizeofConfig,
	}), body...)
}

func decodeConfig(payload []byte) (minifilterConfig, error) {
	if len(payload) < sizeofConfig {
		return minifilterConfig{}, errors.New("config too short")
	}
	return minifilterConfig{
		ServicePID:          binary.LittleEndian.Uint32(payload[0:]),
		ScanTimeoutMs:       binary.LittleEndian.Uint32(payload[4:]),
		FailOpen:            payload[8] == 1,
		DefaultDenyUnlisted: payload[9] == 1,
	}, nil
}

type minifilterDeviceRule struct {
	Device Device
	Allow  bool
}

func encodeDeviceList(seq uint32, rules []minifilterDeviceRule) []byte {
	if len(rules) > dwusbfltMaxDeviceListEntries {
		rules = rules[:dwusbfltMaxDeviceListEntries]
	}
	body := make([]byte, sizeofDeviceListHdr+len(rules)*sizeofDeviceEntry)
	binary.LittleEndian.PutUint32(body[0:], uint32(len(rules)))
	off := sizeofDeviceListHdr
	for _, r := range rules {
		dev := deviceIDFromDevice(r.Device)
		copy(body[off:], marshalDeviceID(dev))
		if r.Allow {
			body[off+sizeofDeviceID] = 1
		}
		off += sizeofDeviceEntry
	}
	return append(encodeHeader(dwusbfltMsgHeader{
		Magic: dwusbfltMagic, Version: dwusbfltProtocolVersion, Type: dwusbfltMsgDeviceList,
		Sequence: seq, BodySize: uint32(len(body)),
	}), body...)
}

func decodeDeviceList(payload []byte) ([]minifilterDeviceRule, error) {
	if len(payload) < sizeofDeviceListHdr {
		return nil, errors.New("device list too short")
	}
	n := int(binary.LittleEndian.Uint32(payload[0:]))
	if n > dwusbfltMaxDeviceListEntries {
		return nil, errors.New("device list too large")
	}
	need := sizeofDeviceListHdr + n*sizeofDeviceEntry
	if len(payload) < need {
		return nil, errors.New("device list truncated")
	}
	out := make([]minifilterDeviceRule, 0, n)
	off := sizeofDeviceListHdr
	for i := 0; i < n; i++ {
		dev := unmarshalDeviceID(payload[off : off+sizeofDeviceID])
		allow := payload[off+sizeofDeviceID] == 1
		out = append(out, minifilterDeviceRule{Device: dev.toDevice(), Allow: allow})
		off += sizeofDeviceEntry
	}
	return out, nil
}

func marshalDeviceID(d dwusbfltDeviceID) []byte {
	buf := make([]byte, sizeofDeviceID)
	copy(buf[0:dwusbfltVIDLen], d.VID[:])
	copy(buf[dwusbfltVIDLen:dwusbfltVIDLen+dwusbfltPIDLen], d.PID[:])
	copy(buf[dwusbfltVIDLen+dwusbfltPIDLen:], d.Serial[:])
	return buf
}

func unmarshalDeviceID(b []byte) dwusbfltDeviceID {
	var d dwusbfltDeviceID
	copy(d.VID[:], b[0:dwusbfltVIDLen])
	copy(d.PID[:], b[dwusbfltVIDLen:dwusbfltVIDLen+dwusbfltPIDLen])
	copy(d.Serial[:], b[dwusbfltVIDLen+dwusbfltPIDLen:sizeofDeviceID])
	return d
}

func parseFilterPayload(frame []byte) (dwusbfltMsgHeader, []byte, error) {
	h, err := decodeHeader(frame)
	if err != nil {
		return h, nil, err
	}
	bodyOff := sizeofMsgHeader
	bodyEnd := bodyOff + int(h.BodySize)
	if bodyEnd > len(frame) {
		return h, nil, errors.New("frame truncated")
	}
	return h, frame[bodyOff:bodyEnd], nil
}
