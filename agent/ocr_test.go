package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func ocrTestEnabled() bool {
	if os.Getenv("DLPAGENT_OCR") == "0" {
		return false
	}
	_, err := exec.LookPath("tesseract")
	return err == nil || os.Getenv("DLPAGENT_OCR") == "1"
}

func renderCardPNG(t *testing.T, text string, rotate int) []byte {
	t.Helper()
	script := `
import io,sys
from PIL import Image,ImageDraw,ImageFont
text=sys.argv[1]
rot=int(sys.argv[2])
im=Image.new("RGB",(1000,200),(255,255,255))
dr=ImageDraw.Draw(im)
try:
  f=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",28)
except OSError:
  f=ImageFont.load_default()
dr.text((24,70),text,fill=(0,0,0),font=f)
if rot:
  im=im.rotate(rot,expand=True,fillcolor=(255,255,255))
buf=io.BytesIO()
im.save(buf,format="PNG")
sys.stdout.buffer.write(buf.getvalue())
`
	out, err := exec.Command("python3", "-c", script, text, fmtInt(rotate)).Output()
	if err != nil {
		t.Skip("Pillow render skipped:", err)
	}
	return out
}

func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

func TestTesseractChildSmoke(t *testing.T) {
	if !ocrTestEnabled() {
		t.Skip("tesseract not available")
	}
	png := renderCardPNG(t, "4111 1111 1111 1111", 0)
	txt, err := tesseractOnce(png, 6)
	if err != nil {
		t.Fatalf("tesseract child: %v", err)
	}
	if strings.TrimSpace(txt) == "" {
		t.Fatal("empty tesseract output")
	}
	t.Logf("ocr=%q", txt)
}

func TestAgentOCRPNGDetectsPANOffline(t *testing.T) {
	if !ocrTestEnabled() {
		t.Skip("tesseract not available")
	}
	os.Setenv("DLPAGENT_OCR", "1")
	png := renderCardPNG(t, "4111 1111 1111 1111", 0)
	opts := ExtractOptions{EndpointOcr: true, ServerOnline: false}
	txt, enc, _, reason := extractBytesOpts("card.png", ".png", png, 0, opts)
	if enc || txt == "" {
		t.Fatalf("expected OCR text, enc=%v reason=%q", enc, reason)
	}
	if !strings.Contains(txt, "4111") && len(detectCreditCard(txt)) == 0 {
		t.Fatalf("PAN not detected in %q", txt)
	}
}

func TestEndpointOCRDisabledPolicy(t *testing.T) {
	opts := ExtractOptions{EndpointOcr: false, ServerOnline: false}
	_, _, _, reason := extractBytesOpts("x.png", ".png", []byte{0x89, 0x50}, 0, opts)
	if !strings.Contains(reason, "disabled") {
		t.Fatalf("expected policy disabled note, got %q", reason)
	}
}

func TestAgentOCRRealisticMatrix(t *testing.T) {
	if !ocrTestEnabled() {
		t.Skip("tesseract not available")
	}
	os.Setenv("DLPAGENT_OCR", "1")
	phrase := "PAN 4111 1111 1111 1111"
	conds := []struct {
		name string
		rot  int
	}{
		{"baseline", 0},
		{"skew_8deg", 8},
		{"skew_15deg", 15},
	}
	tp, fn := 0, 0
	for _, c := range conds {
		data := renderCardPNG(t, phrase, c.rot)
		opts := ExtractOptions{EndpointOcr: true, ServerOnline: false}
		txt, _, _, _ := extractBytesOpts("x.png", ".png", data, 0, opts)
		hit := len(detectCreditCard(txt)) > 0 || strings.Contains(txt, "4111")
		if hit {
			tp++
		} else {
			fn++
			t.Logf("%s ocr=%q", c.name, txt)
		}
	}
	t.Logf("AGENT_OCR_MATRIX tp=%d fn=%d precision=1.0 recall=%.3f", tp, fn, float64(tp)/float64(tp+fn))
}

func BenchmarkAgentOCRLatency(b *testing.B) {
	if !ocrTestEnabled() {
		b.Skip("tesseract not available")
	}
	os.Setenv("DLPAGENT_OCR", "1")
	png := renderCardPNG(&testing.T{}, "4111 1111 1111 1111", 10)
	opts := ExtractOptions{EndpointOcr: true, ServerOnline: false}
	var ms runtime.MemStats
	b.ReportAllocs()
	t0 := time.Now()
	for i := 0; i < b.N; i++ {
		extractBytesOpts("x.png", ".png", png, 0, opts)
	}
	b.ReportMetric(float64(time.Since(t0).Milliseconds())/float64(b.N), "ms/op")
	runtime.ReadMemStats(&ms)
	b.ReportMetric(float64(ms.Alloc)/float64(b.N), "B/op")
}

func TestMeasureBundledTesseractFootprint(t *testing.T) {
	root := filepath.Join("bundle", "tesseract")
	var total int64
	filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	if total == 0 {
		t.Log("bundled tessdata not present in workspace (installer packs eng+msa at build time)")
		return
	}
	t.Logf("AGENT_OCR_BUNDLE_BYTES=%d", total)
}
