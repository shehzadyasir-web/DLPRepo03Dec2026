package main

import (
	"bytes"
	"image"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// Endpoint OCR (item h): Tesseract in a confined child when server delegation is not used.

const (
	ocrMaxInputBytes   = 5 << 20
	ocrMaxPixels       = 24_000_000 // decompression bomb guard (~6000×4000)
	ocrMaxDimension    = 12_000
	ocrWorkerTimeout   = 25 // seconds wall clock per OCR invocation
	ocrVariantBudgetMs = 8000
)

var serverOnline atomic.Bool // updated on successful heartbeat / ingest

func setServerOnline(ok bool) { serverOnline.Store(ok) }

func serverReachable() bool {
	if os.Getenv("DLPAGENT_SIM_SERVER_ONLINE") == "0" {
		return false
	}
	return serverOnline.Load()
}

type ExtractOptions struct {
	EndpointOcr  bool
	ServerOnline bool
}

func defaultExtractOptions() ExtractOptions {
	b, err := loadPublicBundle()
	ocr := err == nil && b.EndpointOcrEnabled
	return ExtractOptions{EndpointOcr: ocr, ServerOnline: serverReachable()}
}

// shouldDelegateServerOCR: small files go to server extractor when online.
func shouldDelegateServerOCR(size int64, online bool) bool {
	return online && size > 0 && size <= ocrMaxInputBytes
}

func isImageExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".gif":
		return true
	default:
		return false
	}
}

func agentOCR(name string, ext string, data []byte) (text string, reason string) {
	if !tesseractAvailable() {
		return "", "endpoint OCR not available (Tesseract not bundled or not on PATH)"
	}
	if len(data) == 0 {
		return "", "empty image"
	}
	if len(data) > ocrMaxInputBytes {
		return "", "image larger than endpoint OCR limit"
	}
	ext = strings.ToLower(ext)
	switch {
	case isImageExt(ext):
		return ocrImageBytes(name, data)
	case ext == ".pdf":
		return ocrPDFBytes(name, data)
	default:
		return "", "format not supported for endpoint OCR"
	}
}

func ocrImageBytes(name string, data []byte) (string, string) {
	if err := validateImagePayload(data); err != nil {
		return "", "image not inspectable: " + err.Error()
	}
	variants, err := preprocessImageVariants(data)
	if err != nil {
		return "", "image preprocessing failed: " + err.Error()
	}
	txt, detail := runTesseractVariants(variants)
	if txt == "" {
		if im, _, err := image.Decode(bytes.NewReader(data)); err == nil {
			if alt := rotationSweepOCR(im); alt != "" {
				return alt, ""
			}
		}
		return "", "OCR found no text (" + detail + ")"
	}
	if len(detectCreditCard(txt)) == 0 && len(detectMyKad(txt)) == 0 {
		if im, _, err := image.Decode(bytes.NewReader(data)); err == nil {
			if alt := rotationSweepOCR(im); alt != "" {
				txt = alt
			}
		}
	}
	return txt, ""
}

func ocrPDFBytes(name string, data []byte) (string, string) {
	if len(data) > ocrMaxInputBytes {
		return "", "PDF larger than endpoint OCR limit"
	}
	if bytes.Contains(data, []byte("/Encrypt")) {
		return "", "PDF is encrypted"
	}
	if t, err := pdftotext(data); err == nil && strings.TrimSpace(t) != "" {
		return t, ""
	}
	pages, err := pdftoppmPNG(data, 5)
	if err != nil {
		return "", "scanned PDF rasterization failed: " + err.Error()
	}
	var sb strings.Builder
	for i, pg := range pages {
		if err := validateImagePayload(pg); err != nil {
			continue
		}
		variants, _ := preprocessImageVariants(pg)
		txt, _ := runTesseractVariants(variants)
		if txt != "" {
			if sb.Len() > 0 {
				sb.WriteByte('\n')
			}
			sb.WriteString(txt)
		}
		_ = i
	}
	if sb.Len() == 0 {
		return "", "scanned PDF: OCR found no text"
	}
	return sb.String(), ""
}

func tesseractAvailable() bool {
	if os.Getenv("DLPAGENT_OCR") == "0" {
		return false
	}
	if os.Getenv("DLPAGENT_OCR") == "1" {
		return true // simulation / CI force
	}
	return findTesseract() != ""
}

func bundledTessdataDir() string {
	if d := os.Getenv("DLPAGENT_TESSDATA"); d != "" {
		return d
	}
	return filepath.Join(programDir(), "tesseract", "tessdata")
}