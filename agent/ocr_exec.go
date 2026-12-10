package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const ocrMaxChildOutput = 4 << 20

func findTesseract() string {
	if p := os.Getenv("DLPAGENT_TESSERACT"); p != "" && fileExists(p) {
		return p
	}
	for _, p := range []string{
		filepath.Join(programDir(), "tesseract", "tesseract.exe"),
		filepath.Join(programDir(), "tesseract", "tesseract"),
	} {
		if fileExists(p) {
			return p
		}
	}
	for _, name := range []string{"tesseract", "tesseract.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

func tesseractOnce(png []byte, psm int) (string, error) {
	bin := findTesseract()
	if bin == "" {
		return "", errors.New("tesseract not found")
	}
	lang := os.Getenv("DLPAGENT_TESSERACT_LANG")
	if lang == "" {
		lang = "eng"
		if fileExists(filepath.Join(bundledTessdataDir(), "msa.traineddata")) {
			lang = "eng+msa"
		}
	}
	args := []string{"stdin", "stdout", "-l", lang, "--psm", fmt.Sprint(psm)}
	out, err := runOCRChild(bin, args, png, ocrWorkerTimeout*time.Second)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func pdftotext(data []byte) (string, error) {
	bin := findPdfTool("pdftotext")
	if bin == "" {
		return "", errors.New("pdftotext not found")
	}
	out, err := runOCRChild(bin, []string{"-q", "-layout", "-l", "200", "-", "-"}, data, 20*time.Second)
	return string(out), err
}

func pdftoppmPNG(data []byte, maxPages int) ([][]byte, error) {
	bin := findPdfTool("pdftoppm")
	if bin == "" {
		return nil, errors.New("pdftoppm not found")
	}
	dir, err := os.MkdirTemp("", "dlp-pdf-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	src := filepath.Join(dir, "in.pdf")
	if err := os.WriteFile(src, data, 0o600); err != nil {
		return nil, err
	}
	prefix := filepath.Join(dir, "p")
	_, err = runOCRChild(bin, []string{"-r", "200", "-l", fmt.Sprint(maxPages), "-png", src, prefix}, nil, 40*time.Second)
	if err != nil {
		return nil, err
	}
	matches, _ := filepath.Glob(prefix + "*.png")
	var pages [][]byte
	for _, m := range matches {
		b, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		if len(b) > ocrMaxInputBytes {
			continue
		}
		pages = append(pages, b)
	}
	if len(pages) == 0 {
		return nil, errors.New("no pages rasterized")
	}
	return pages, nil
}

func findPdfTool(name string) string {
	if p := os.Getenv("DLPAGENT_" + strings.ToUpper(name)); p != "" && fileExists(p) {
		return p
	}
	for _, base := range []string{filepath.Join(programDir(), "poppler"), programDir()} {
		for _, ext := range []string{"", ".exe"} {
			p := filepath.Join(base, name+ext)
			if fileExists(p) {
				return p
			}
		}
	}
	p, err := exec.LookPath(name)
	if err == nil {
		return p
	}
	return ""
}

func runOCRChild(bin string, args []string, stdin []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := contextWithTimeout(timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	if td := bundledTessdataDir(); fileExists(filepath.Join(td, "eng.traineddata")) {
		cmd.Env = append(os.Environ(), "TESSDATA_PREFIX="+td)
	}
	applyOCRChildLimits(cmd)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if stdout.Len() > ocrMaxChildOutput {
		return nil, errors.New("child output exceeded cap")
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, errors.New("OCR child timed out")
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return stdout.Bytes(), nil
}
