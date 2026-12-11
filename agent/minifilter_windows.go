//go:build windows

package main

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modFltLib                          = windows.NewLazyDLL("fltlib.dll")
	procFilterConnectCommunicationPort = modFltLib.NewProc("FilterConnectCommunicationPort")
	procFilterGetMessage               = modFltLib.NewProc("FilterGetMessage")
	procFilterReplyMessage             = modFltLib.NewProc("FilterReplyMessage")
	procFilterSendMessage              = modFltLib.NewProc("FilterSendMessage")
)

const dwusbfltPortName = `\\DataWardenUsbFltPort`

type filterMessageHeader struct {
	ReplyLength uint32
	MessageID   uint64
}

type filterReplyHeader struct {
	Status    int32
	MessageID uint64
}

func currentProcessID() uint32 {
	return uint32(windows.GetCurrentProcessId())
}

func (a *Agent) startMinifilterWorker() {
	if a.mf == nil {
		a.mf = newMinifilterRuntime()
	}
	go a.minifilterReconnectLoop()
}

func (a *Agent) minifilterReconnectLoop() {
	backoff := time.Second
	for a.ctx.Err() == nil {
		a.mf.setState(minifilterStateDisconnected)
		err := a.mfListenLoop()
		if a.ctx.Err() != nil {
			return
		}
		a.mf.setErr(err)
		if errorsIsNotInstalled(err) {
			a.mf.setState(minifilterStateNotInstalled)
			backoff = 30 * time.Second
		} else {
			a.mf.setState(minifilterStateDisconnected)
		}
		a.log.Printf("minifilter port: %v (retry in %s)", err, backoff)
		select {
		case <-a.ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func errorsIsNotInstalled(err error) bool {
	return err != nil && err.Error() == errMinifilterNotInstalled.Error()
}

func (a *Agent) mfListenLoop() error {
	port, err := filterConnectPort(dwusbfltPortName)
	if err != nil {
		return err
	}
	a.mf.setPort(uintptr(port))
	defer func() {
		a.mf.clearPort()
		windows.CloseHandle(port)
	}()

	a.mf.setState(minifilterStateConnected)
	a.mf.setErr(nil)
	a.log.Printf("minifilter connected on %s (pid %d)", dwusbfltPortName, currentProcessID())
	a.pushMinifilterPolicy()

	for a.ctx.Err() == nil {
		msg, err := a.filterGetMessage(port)
		if err != nil {
			return err
		}
		_, body, err := parseFilterPayload(msg.payload)
		if err != nil {
			a.log.Printf("minifilter bad frame: %v", err)
			continue
		}
		req, err := decodeScanRequest(body)
		if err != nil {
			a.log.Printf("minifilter scan decode: %v", err)
			continue
		}
		req.Sequence = msg.sequence
		verdict, reason := a.handleMinifilterScan(req)
		reply := encodeScanReply(msg.sequence, verdict, reason)
		if err := filterReplyMessage(port, msg.messageID, reply); err != nil {
			return err
		}
	}
	return a.ctx.Err()
}

type mfIncoming struct {
	messageID uint64
	sequence  uint32
	payload   []byte
}

func (a *Agent) filterGetMessage(port windows.Handle) (mfIncoming, error) {
	const bufSize = int(unsafe.Sizeof(filterMessageHeader{})) + sizeofMsgHeader + sizeofScanRequest + dwusbfltMaxPathChars*2 + dwusbfltMaxWritePreview
	raw := make([]byte, bufSize)
	ov := &windows.Overlapped{}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return mfIncoming{}, err
	}
	defer windows.CloseHandle(ev)
	ov.HEvent = ev

	r0, _, e := procFilterGetMessage.Call(
		uintptr(port),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		uintptr(unsafe.Pointer(ov)),
	)
	if r0 != 0 {
		if errno, ok := e.(windows.Errno); ok && errno == windows.ERROR_IO_PENDING {
			for a.ctx.Err() == nil {
				wait, werr := windows.WaitForSingleObject(ev, 1000)
				if werr != nil {
					return mfIncoming{}, werr
				}
				if wait == windows.WAIT_OBJECT_0 {
					break
				}
			}
		} else {
			return mfIncoming{}, fmt.Errorf("FilterGetMessage: %w", e)
		}
	}
	if a.ctx.Err() != nil {
		return mfIncoming{}, a.ctx.Err()
	}
	hdr := (*filterMessageHeader)(unsafe.Pointer(&raw[0]))
	frame := raw[unsafe.Sizeof(*hdr):]
	// Driver sends our protocol bytes immediately after FILTER_MESSAGE_HEADER.
	h, body, err := parseFilterPayload(frame)
	if err != nil {
		return mfIncoming{}, err
	}
	return mfIncoming{messageID: hdr.MessageID, sequence: h.Sequence, payload: append(encodeHeader(h), body...)}, nil
}

func filterConnectPort(name string) (windows.Handle, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var port windows.Handle
	r0, _, e := procFilterConnectCommunicationPort.Call(
		uintptr(unsafe.Pointer(name16)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&port)),
	)
	if r0 != 0 {
		if errno, ok := e.(windows.Errno); ok && (errno == windows.ERROR_FILE_NOT_FOUND || errno == windows.ERROR_INVALID_NAME) {
			return 0, errMinifilterNotInstalled
		}
		return 0, fmt.Errorf("FilterConnectCommunicationPort: %w", e)
	}
	return port, nil
}

func filterReplyMessage(port windows.Handle, messageID uint64, payload []byte) error {
	total := int(unsafe.Sizeof(filterReplyHeader{})) + len(payload)
	buf := make([]byte, total)
	rh := (*filterReplyHeader)(unsafe.Pointer(&buf[0]))
	rh.Status = 0
	rh.MessageID = messageID
	copy(buf[unsafe.Sizeof(*rh):], payload)
	var bytesReturned uint32
	r0, _, e := procFilterReplyMessage.Call(
		uintptr(port),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(total),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if r0 != 0 {
		return fmt.Errorf("FilterReplyMessage: %w", e)
	}
	return nil
}

func (a *Agent) mfSendConfig(seq uint32, cfg minifilterConfig) error {
	return a.mfSendFrame(encodeConfig(seq, cfg))
}

func (a *Agent) mfSendDeviceList(seq uint32, rules []minifilterDeviceRule) error {
	return a.mfSendFrame(encodeDeviceList(seq, rules))
}

func (a *Agent) mfSendFrame(frame []byte) error {
	h := a.mf.getPort()
	if h == 0 {
		return errMinifilterNotInstalled
	}
	port := windows.Handle(h)
	var bytesReturned uint32
	r0, _, e := procFilterSendMessage.Call(
		uintptr(port),
		uintptr(unsafe.Pointer(&frame[0])),
		uintptr(len(frame)),
		0,
		0,
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if r0 != 0 {
		return fmt.Errorf("FilterSendMessage: %w", e)
	}
	return nil
}
