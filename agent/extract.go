package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Content extraction on the endpoint. The agent sends extracted TEXT (never the raw file) to the DLP
// server, which runs the detectors. Limits keep CPU/memory bounded on user PCs.

const (
	maxTextBytes   = 2 << 20 // text sent per file
	maxZipEntries  = 2000
	maxZipDepth    = 3
	maxZipInflated = 64 << 20
)

type fileInfo struct {
	Size      int64
	SHA256    string
	Text      *string // nil = not extracted
	Encrypted bool
	Labels    []string
	Reason    string // why there is no text
}

var serverExtractExt = map[string]bool{".pdf": true, ".png": true, ".jpg": true, ".jpeg": true, ".tif": true,
	".tiff": true, ".bmp": true, ".gif": true}

var textExt = map[string]bool{".txt": true, ".csv": true, ".tsv": true, ".log": true, ".json": true, ".xml": true,
	".md": true, ".ini": true, ".cfg": true, ".conf": true, ".yaml": true, ".yml": true, ".sql": true, ".htm": true,
	".html": true, ".eml": true, ".pem": true, ".key": true, ".env": true, ".ps1": true, ".py": true, ".js": true}
var ooxmlExt = map[string]bool{".docx": true, ".docm": true, ".xlsx": true, ".xlsm": true, ".pptx": true, ".pptm": true}

func inspectFile(path string, maxBytes int64) fileInfo {
	return inspectFileOpts(path, maxBytes, defaultExtractOptions())
}

func inspectFileOpts(path string, maxBytes int64, opts ExtractOptions) fileInfo {
	fi := fileInfo{}
	st, err := os.Stat(path)
	if err != nil {
		fi.Reason = "file vanished before inspection"
		return fi
	}
	fi.Size = st.Size()
	f, err := os.Open(path)
	if err != nil {
		fi.Reason = "file locked or unreadable: " + err.Error()
		return fi
	}
	defer f.Close()
	h := sha256.New()
	if fi.Size > maxBytes {
		_, _ = io.Copy(h, f)
		fi.SHA256 = hex.EncodeToString(h.Sum(nil))
		fi.Reason = "file larger than the agent's content limit (hash and metadata only)"
		return fi
	}
	data, err := io.ReadAll(io.TeeReader(f, h))
	if err != nil {
		fi.Reason = "read error: " + err.Error()
		return fi
	}
	fi.SHA256 = hex.EncodeToString(h.Sum(nil))
	ext := strings.ToLower(filepath.Ext(path))
	txt, enc, labels, reason := extractBytesOpts(filepath.Base(path), ext, data, 0, opts)
	fi.Encrypted, fi.Labels, fi.Reason = enc, labels, reason
	if txt != "" || (reason == "" && !enc) {
		t := truncateUTF8(txt, maxTextBytes)
		fi.Text = &t
	}
	return fi
}

func extractBytes(name, ext string, data []byte, depth int) (text string, encrypted bool, labels []string, reason string) {
	return extractBytesOpts(name, ext, data, depth, defaultExtractOptions())
}

func extractBytesOpts(name, ext string, data []byte, depth int, opts ExtractOptions) (text string, encrypted bool, labels []string, reason string) {
	tryServer := shouldDelegateServerOCR(int64(len(data)), opts.ServerOnline)
	if isImageExt(ext) || ext == ".pdf" {
		if tryServer {
			if ext == ".pdf" {
				return "", false, nil, "PDF delegated to server extractor when online"
			}
			return "", false, nil, "image delegated to server OCR when online"
		}
		if opts.EndpointOcr {
			t, why := agentOCR(name, ext, data)
			if t != "" {
				return t, false, nil, ""
			}
			if why != "" {
				return "", false, nil, why
			}
		} else if isImageExt(ext) || ext == ".pdf" {
			return "", false, nil, "endpoint OCR disabled by policy (PDPA default)"
		}
	}
	switch {
	case bytes.HasPrefix(data, []byte{0xD0, 0xCF, 0x11, 0xE0}) && ooxmlExt[ext]:
		return "", true, nil, "" // password-protected Office file (OOXML wrapped in an OLE container)
	case ooxmlExt[ext]:
		return ooxmlText(data)
	case ext == ".zip" && depth < maxZipDepth:
		return zipText(data, depth, opts)
	case ext == ".pdf":
		if bytes.Contains(data, []byte("/Encrypt")) {
			return "", true, nil, ""
		}
		return "", false, nil, "PDF not inspected"
	case textExt[ext] || looksText(data):
		return decodeText(data), false, nil, ""
	}
	if t, enc, why := legacyExtract(name, ext, data); t != "" || enc || why != "" {
		if enc {
			return "", true, nil, ""
		}
		if t != "" {
			return t, false, nil, ""
		}
		return "", false, nil, why
	}
	return "", false, nil, "binary format not inspected (hash and metadata only)"
}

func looksText(b []byte) bool {
	n := len(b)
	if n == 0 {
		return true
	}
	if n > 4096 {
		b = b[:4096]
	}
	if bytes.IndexByte(b, 0) >= 0 && !(len(b) > 1 && (b[0] == 0xFF && b[1] == 0xFE)) {
		return false
	}
	return utf8.Valid(b) || bytes.HasPrefix(b, []byte{0xFF, 0xFE})
}

func decodeText(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE { // UTF-16LE (Notepad "Unicode")
		u := make([]rune, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, rune(uint16(b[i])|uint16(b[i+1])<<8))
		}
		return string(u)
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(b) {
		return string(b)
	}
	r := make([]rune, len(b)) // Windows-1252-ish fallback
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

var tagRe = regexp.MustCompile(`<[^>]+>`)
var labelRe = regexp.MustCompile(`MSIP_Label_[0-9a-fA-F-]+_Name"[^>]*>\s*<vt:lpwstr>([^<]+)</vt:lpwstr>`)

func ooxmlText(data []byte) (string, bool, []string, string) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", false, nil, "corrupt Office file"
	}
	var sb strings.Builder
	var labels []string
	var total int64
	for i, f := range zr.File {
		if i > maxZipEntries {
			break
		}
		n := f.Name
		keep := strings.HasPrefix(n, "word/document") || strings.HasPrefix(n, "word/header") ||
			strings.HasPrefix(n, "word/footer") || n == "xl/sharedStrings.xml" || strings.HasPrefix(n, "xl/worksheets/sheet") ||
			strings.HasPrefix(n, "ppt/slides/slide") || n == "docProps/custom.xml"
		if !keep || !strings.HasSuffix(n, ".xml") {
			continue
		}
		b, err := readZipEntry(f, maxZipInflated-total)
		if err != nil {
			return sb.String(), false, labels, "Office file too large when decompressed"
		}
		total += int64(len(b))
		if n == "docProps/custom.xml" {
			for _, m := range labelRe.FindAllSubmatch(b, -1) {
				labels = append(labels, string(m[1]))
			}
			continue
		}
		s := strings.NewReplacer("</w:p>", "\n", "</a:p>", "\n", "</si>", "\n", "</row>", "\n", "</c>", "\t").Replace(string(b))
		sb.WriteString(xmlUnescape(tagRe.ReplaceAllString(s, "")))
		sb.WriteString("\n")
		if sb.Len() > maxTextBytes {
			break
		}
	}
	return sb.String(), false, labels, ""
}

func zipText(data []byte, depth int, opts ExtractOptions) (string, bool, []string, string) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", false, nil, "corrupt zip"
	}
	var sb strings.Builder
	var labels []string
	var total int64
	for i, f := range zr.File {
		if i > maxZipEntries {
			break
		}
		if f.Flags&0x1 != 0 {
			return "", true, nil, "" // encrypted entry
		}
		if f.FileInfo().IsDir() {
			continue
		}
		b, err := readZipEntry(f, maxZipInflated-total)
		if err != nil {
			return sb.String(), false, labels, "archive too large when decompressed (possible zip bomb)"
		}
		total += int64(len(b))
		t, enc, l, _ := extractBytesOpts(f.Name, strings.ToLower(filepath.Ext(f.Name)), b, depth+1, opts)
		if enc {
			return "", true, nil, ""
		}
		labels = append(labels, l...)
		if t != "" {
			sb.WriteString(t)
			sb.WriteString("\n")
		}
		if sb.Len() > maxTextBytes {
			break
		}
	}
	return sb.String(), false, labels, ""
}

func readZipEntry(f *zip.File, budget int64) ([]byte, error) {
	if budget <= 0 || int64(f.UncompressedSize64) > budget {
		return nil, io.ErrShortBuffer
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, budget+1))
	if int64(len(b)) > budget {
		return nil, io.ErrShortBuffer
	}
	return b, err
}

func xmlUnescape(s string) string {
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'").Replace(s)
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s
}
