# Bundled Tesseract (endpoint OCR)

Windows/macOS/Linux installers copy:

- `tesseract` binary (platform build)
- `tessdata/eng.traineddata` and `tessdata/msa.traineddata` (Apache 2.0 — see upstream Tesseract LICENSE)
- Optional `poppler` tools (`pdftotext`, `pdftoppm`) for scanned PDF rasterization

`DLPAGENT_TESSDATA` overrides the tessdata directory. When bundled data is absent, the agent uses the system `tesseract` on `PATH` (CI/dev).

Endpoint OCR is controlled by `endpoint.ocr_enabled` in policy (**off by default**, PDPA).