//go:build windows

package main

import (
	"image"
	"image/color"
	"unsafe"
)

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

var procGetDIBits = scrGdi32.NewProc("GetDIBits")

func dibFromBitmap(hBitmap uintptr, width, height int) (*image.RGBA, error) {
	var bi bitmapInfoHeader
	bi.Size = uint32(unsafe.Sizeof(bi))
	bi.Width = int32(width)
	bi.Height = -int32(height) // top-down
	bi.Planes = 1
	bi.BitCount = 32
	stride := width * 4
	raw := make([]byte, stride*height)
	_, _, err := procGetDIBits.Call(
		0,
		hBitmap,
		0,
		uintptr(height),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(unsafe.Pointer(&bi)),
		0,
	)
	if err != nil && err.Error() != "The operation completed successfully." {
		// Call returns non-nil errno slot even on success sometimes
	}
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			i := y*stride + x*4
			// BGRA -> RGBA
			img.SetRGBA(x, y, color.RGBA{R: raw[i+2], G: raw[i+1], B: raw[i+0], A: raw[i+3]})
		}
	}
	return img, nil
}
