//go:build windows

package main

import (
	"bytes"
	"image/png"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	scrUser32                  = windows.NewLazySystemDLL("user32.dll")
	scrGdi32                   = windows.NewLazySystemDLL("gdi32.dll")
	procGetDC                  = scrUser32.NewProc("GetDC")
	procReleaseDC              = scrUser32.NewProc("ReleaseDC")
	procGetDesktopWindow       = scrUser32.NewProc("GetDesktopWindow")
	procCreateCompatibleDC     = scrGdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = scrGdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject           = scrGdi32.NewProc("SelectObject")
	procBitBlt                 = scrGdi32.NewProc("BitBlt")
	procDeleteObject           = scrGdi32.NewProc("DeleteObject")
	procDeleteDC               = scrGdi32.NewProc("DeleteDC")
	procGetSystemMetrics       = scrUser32.NewProc("GetSystemMetrics")
)

const (
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79
)

const gdiSrccopy = 0x00CC0020

// captureScreenPNG captures the virtual desktop via GDI BitBlt (no cgo). Tests may use DLPAGENT_SCREENSHOT_STUB.
func captureScreenPNG(maxBytes int) ([]byte, error) {
	if b, err := screenshotFromEnv(); err == nil {
		return truncatePNG(b, maxBytes), nil
	}
	hwnd, _, _ := procGetDesktopWindow.Call()
	hdc, _, _ := procGetDC.Call(hwnd)
	if hdc == 0 {
		return nil, syscall.EINVAL
	}
	defer procReleaseDC.Call(hwnd, hdc)
	w, _, _ := procGetSystemMetrics.Call(smCXVirtualScreen)
	h, _, _ := procGetSystemMetrics.Call(smCYVirtualScreen)
	width, height := int(w), int(h)
	if width <= 0 || height <= 0 {
		width, height = 1280, 720
	}
	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	if memDC == 0 {
		return nil, syscall.EINVAL
	}
	defer procDeleteDC.Call(memDC)
	bmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(width), uintptr(height))
	if bmp == 0 {
		return nil, syscall.EINVAL
	}
	defer procDeleteObject.Call(bmp)
	procSelectObject.Call(memDC, bmp)
	procBitBlt.Call(memDC, 0, 0, uintptr(width), uintptr(height), hdc, 0, 0, gdiSrccopy)
	img, err := dibFromBitmap(bmp, width, height)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return truncatePNG(buf.Bytes(), maxBytes), nil
}
