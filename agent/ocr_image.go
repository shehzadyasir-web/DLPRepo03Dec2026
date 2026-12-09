package main

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	_ "image/png"
	"math"
	"strings"
	"time"
)

func validateImagePayload(data []byte) error {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("decode config: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return errors.New("invalid dimensions")
	}
	if cfg.Width > ocrMaxDimension || cfg.Height > ocrMaxDimension {
		return errors.New("image dimensions exceed limit")
	}
	pix := int64(cfg.Width) * int64(cfg.Height)
	if pix > ocrMaxPixels {
		return errors.New("image pixel count exceeds limit")
	}
	_ = format
	// Decode once to catch truncated/bomb payloads
	im, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return err
	}
	b := im.Bounds()
	if int64(b.Dx())*int64(b.Dy()) > ocrMaxPixels {
		return errors.New("decoded image too large")
	}
	return nil
}

func preprocessImageVariants(data []byte) ([][]byte, error) {
	im, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	var out [][]byte
	appendPNG := func(img image.Image) {
		buf := &bytes.Buffer{}
		if png.Encode(buf, img) == nil && buf.Len() > 0 {
			out = append(out, buf.Bytes())
		}
	}
	appendPNG(im)
	up := upscaleMinEdge(im, 1200)
	if up != im {
		appendPNG(up)
	}
	skewed := deskewEstimate(up)
	if skewed != up {
		appendPNG(skewed)
	}
	appendPNG(toGray(skewed))
	appendPNG(threshold(skewed, 140))
	appendPNG(threshold(blur3x3(toGray(skewed)), 140))
	appendPNG(invert(toGray(skewed)))
	if len(out) == 0 {
		return [][]byte{data}, nil
	}
	return out, nil
}

func upscaleMinEdge(im image.Image, min int) image.Image {
	b := im.Bounds()
	w, h := b.Dx(), b.Dy()
	m := w
	if h < m {
		m = h
	}
	if m >= min {
		return im
	}
	scale := float64(min) / float64(m)
	nw, nh := int(float64(w)*scale), int(float64(h)*scale)
	if nw < 1 {
		nw = 1
	}
	if nh < 1 {
		nh = 1
	}
	return resizeNearest(im, nw, nh)
}

func deskewEstimate(im image.Image) image.Image {
	bestAngle, bestVar := 0.0, -1.0
	for angle := -15; angle <= 15; angle += 3 {
		rot := rotateNearest(im, float64(angle))
		g := toGray(rot)
		varSum := projectionVariance(g)
		if varSum > bestVar {
			bestVar, bestAngle = varSum, float64(angle)
		}
	}
	if math.Abs(bestAngle) < 3 {
		return im
	}
	return rotateNearest(im, bestAngle)
}

func projectionVariance(gray *image.Gray) float64 {
	b := gray.Bounds()
	hist := make([]float64, b.Dy())
	for y := b.Min.Y; y < b.Max.Y; y++ {
		var s float64
		for x := b.Min.X; x < b.Max.X; x++ {
			if gray.GrayAt(x, y).Y < 200 {
				s++
			}
		}
		hist[y-b.Min.Y] = s
	}
	mean := 0.0
	for _, v := range hist {
		mean += v
	}
	mean /= float64(len(hist))
	var v float64
	for _, x := range hist {
		d := x - mean
		v += d * d
	}
	return v / float64(len(hist))
}

func toGray(src image.Image) *image.Gray {
	b := src.Bounds()
	g := image.NewGray(b)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, gr, bl, _ := src.At(x, y).RGBA()
			lum := uint8((299*r + 587*gr + 114*bl) / 1000 >> 8)
			g.SetGray(x, y, color.Gray{Y: lum})
		}
	}
	return g
}

func threshold(src image.Image, t uint8) *image.Gray {
	g := toGray(src)
	b := g.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if g.GrayAt(x, y).Y > t {
				g.SetGray(x, y, color.Gray{Y: 255})
			} else {
				g.SetGray(x, y, color.Gray{Y: 0})
			}
		}
	}
	return g
}

func invert(g *image.Gray) *image.Gray {
	b := g.Bounds()
	out := image.NewGray(b)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			out.SetGray(x, y, color.Gray{Y: 255 - g.GrayAt(x, y).Y})
		}
	}
	return out
}

func blur3x3(g *image.Gray) *image.Gray {
	b := g.Bounds()
	out := image.NewGray(b)
	for y := b.Min.Y + 1; y < b.Max.Y-1; y++ {
		for x := b.Min.X + 1; x < b.Max.X-1; x++ {
			var s int
			for dy := -1; dy <= 1; dy++ {
				for dx := -1; dx <= 1; dx++ {
					s += int(g.GrayAt(x+dx, y+dy).Y)
				}
			}
			out.SetGray(x, y, color.Gray{Y: uint8(s / 9)})
		}
	}
	return out
}

func resizeNearest(src image.Image, w, h int) image.Image {
	sb := src.Bounds()
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	sx := float64(sb.Dx()) / float64(w)
	sy := float64(sb.Dy()) / float64(h)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			sx0 := sb.Min.X + int(float64(x)*sx)
			sy0 := sb.Min.Y + int(float64(y)*sy)
			dst.Set(x, y, src.At(sx0, sy0))
		}
	}
	return dst
}

func rotateNearest(src image.Image, deg float64) image.Image {
	rad := deg * math.Pi / 180
	sb := src.Bounds()
	w, h := sb.Dx(), sb.Dy()
	cx, cy := float64(w)/2, float64(h)/2
	nw := int(math.Ceil(float64(w)*math.Abs(math.Cos(rad)) + float64(h)*math.Abs(math.Sin(rad))))
	nh := int(math.Ceil(float64(w)*math.Abs(math.Sin(rad)) + float64(h)*math.Abs(math.Cos(rad))))
	if nw < 1 {
		nw = 1
	}
	if nh < 1 {
		nh = 1
	}
	dst := image.NewRGBA(image.Rect(0, 0, nw, nh))
	ncx, ncy := float64(nw)/2, float64(nh)/2
	sin, cos := math.Sin(rad), math.Cos(rad)
	for y := 0; y < nh; y++ {
		for x := 0; x < nw; x++ {
			dx, dy := float64(x)-ncx, float64(y)-ncy
			sx := int(cx + dx*cos + dy*sin)
			sy := int(cy + -dx*sin + dy*cos)
			if sx >= 0 && sx < w && sy >= 0 && sy < h {
				dst.Set(x, y, src.At(sb.Min.X+sx, sb.Min.Y+sy))
			} else {
				dst.Set(x, y, image.White)
			}
		}
	}
	return dst
}

func runTesseractVariants(variants [][]byte) (string, string) {
	psms := []int{6, 7, 11}
	deadline := time.Now().Add(time.Duration(ocrVariantBudgetMs) * time.Millisecond)
	best := ""
	for _, blob := range variants {
		for _, psm := range psms {
			if time.Now().After(deadline) {
				break
			}
			txt, err := tesseractOnce(blob, psm)
			if err != nil {
				continue
			}
			if len(strings.TrimSpace(txt)) > len(strings.TrimSpace(best)) {
				best = txt
			}
		}
	}
	if best == "" {
		return "", "no variant produced text"
	}
	return best, "ok"
}
