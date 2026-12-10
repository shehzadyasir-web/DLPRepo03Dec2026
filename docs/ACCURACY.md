# Detection accuracy and performance (synthetic labeled corpus)

Corpus: 3600 documents (300 per class, positives + hard negatives), seed 7. Regenerate: `python3 scripts/measure_accuracy.py --agent agent/dist/dlp-agent-linux`.

> Limitation: the corpus is synthetic and written by the same team as the rules. It proves the rules behave as specified on hard negatives (bad checksums, look-alike numbers, keyword-only prose); it does not prove real-world precision. Run new rules in monitor mode and tune on labeled samples before enforcing.

| Class | Detector (threshold) | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| pan | credit_card (>= 1) | 150 | 1 | 0 | 149 | 0.9934 | 1.0 | 0.9967 |
| track | track_data (>= 1) | 150 | 0 | 0 | 150 | 1.0 | 1.0 | 1.0 |
| cvv | card_verification (>= 1) | 150 | 0 | 0 | 150 | 1.0 | 1.0 | 1.0 |
| ssn | us_ssn (>= 1) | 150 | 0 | 0 | 150 | 1.0 | 1.0 | 1.0 |
| cnic | pk_cnic (>= 1) | 150 | 0 | 0 | 150 | 1.0 | 1.0 | 1.0 |
| mykad | my_mykad (>= 1) | 150 | 0 | 0 | 150 | 1.0 | 1.0 | 1.0 |
| iban | iban (>= 1) | 150 | 2 | 0 | 148 | 0.9868 | 1.0 | 0.9934 |
| mrz | passport_mrz (>= 1) | 150 | 0 | 0 | 150 | 1.0 | 1.0 | 1.0 |
| credentials | credentials (>= 1) | 147 | 0 | 3 | 150 | 1.0 | 0.98 | 0.9899 |
| source_code | source_code (>= 10) | 150 | 0 | 0 | 150 | 1.0 | 1.0 | 1.0 |
| payroll | payroll (>= 3) | 150 | 0 | 0 | 150 | 1.0 | 1.0 | 1.0 |
| customer_records | customer_records (>= 10) | 150 | 0 | 0 | 150 | 1.0 | 1.0 | 1.0 |

Python engine: 0.013 ms/document (all detectors for the scored class).
Go agent detectors (all 14 detectors on every document): 0.17 ms/document, 1 MB document 1219.3 ms, peak RSS 36.8 MB.

## OCR and PDF path (server-side, sandboxed)

| Path | Class | Precision | Recall | Median latency |
|---|---|---|---|---|
| image_ocr | pan | 1.0 | 1.0 | 110.6 ms |
| image_ocr | cnic | 1.0 | 1.0 | 110.6 ms |
| image_ocr | ssn | 1.0 | 1.0 | 110.6 ms |
| image_ocr | iban | 1.0 | 1.0 | 110.6 ms |
| pdf_text | pan | 1.0 | 1.0 | 10.7 ms |
| pdf_text | cnic | 1.0 | 1.0 | 10.7 ms |
| pdf_text | ssn | 1.0 | 1.0 | 10.7 ms |
| pdf_text | iban | 1.0 | 1.0 | 10.7 ms |

## ML baseline (decision record)

| Classifier | Rules F1 | ML (char n-gram LR) F1 | Held-out docs |
|---|---|---|---|
| source_code | 1.0 | 1.0 | 120 |
| payroll | 1.0 | 1.0 | 120 |
| customer_records | 1.0 | 1.0 | 120 |

ML is adopted only where it beats the rules on held-out data **and** the gain is confirmed on real labeled samples. On this corpus the rules are not worse, so enforcement stays rule-based (explainable, no model to ship to endpoints). Revisit with production samples.

## What the measurement changed / residual error

* **Fixed (found by this corpus):** `credentials` missed prefixed keys (`db_password=`, `GITHUB_TOKEN=`) because `_` is a word character - recall was 0.64. The key pattern now accepts `prefix_`/`prefix.`/`prefix-` in both the server (Python) and the agent (Go); parity test extended.
* **Residual credentials FN:** values under the 3.0-bit entropy floor (e.g. `aaaa1111bbbb`) are not reported - deliberate, to keep `password = changeme`-style noise out.
* **Residual PAN / IBAN FP:** random 13-19 digit numbers pass Luhn ~10% of the time and random IBAN-shaped strings pass mod-97 ~1%; the hard negatives include such numbers. Rules that block on a single PAN rely on exceptions/justification for known invoice or reference formats.
* **Classifiers are line-based:** `customer_records` ignores lines over 2,000 characters and `payroll` needs payroll vocabulary; data reshaped to defeat them (one giant line, renamed headers) falls back to the pattern detectors (CNIC/SSN/PAN/email) on the same content.
* **OCR** reads clean rendered text reliably (table above); photos of documents, skewed scans, handwriting and small fonts will score lower - not measured here.

## Agent inspection cost (Go benchmarks, `go test -bench . ./agent`)

* Typical 60 KB document, all detectors: ~60 ms on one core of this build VM.
* Adversarial 1 MB document packed with 30,000 card numbers: ~1.4 s (each candidate is Luhn-checked and grouped). The agent caps extracted text at 2 MB per file, so the worst case is bounded at ~3 s of one core; inspection runs on the agent's worker, never on the user's file-copy thread.
* Peak RSS of the detector process over the 3,600-document corpus: see the figure above (~37 MB).
* Real endpoint CPU/memory under user load, and EDR co-existence, **need a real Windows endpoint** - not measured.
## Realistic image OCR (measured)

Synthetic corpus: skew (±8–15°), JPEG q=40, noise, low resolution, small type, dark/light backgrounds.
Classes: PAN, MyKad, IBAN, CNIC (detector hit on OCR text).

### Before preprocessing (single PSM 6)

| Condition | Precision | Recall | TP | FP | FN |
|-----------|-----------|--------|----|----|-----|
| baseline | 1.000 | 0.500 | 2 | 0 | 2 |
| skew_8deg | 0.000 | 0.000 | 0 | 0 | 4 |
| skew_15deg | 0.000 | 0.000 | 0 | 0 | 4 |
| jpeg_q40 | 1.000 | 0.250 | 1 | 0 | 3 |
| noise | 1.000 | 0.500 | 2 | 0 | 2 |
| lowres | 0.000 | 0.000 | 0 | 0 | 4 |
| small_font | 1.000 | 0.500 | 2 | 0 | 2 |
| dark_bg | 1.000 | 0.500 | 2 | 0 | 2 |
| light_noise | 1.000 | 0.500 | 2 | 0 | 2 |

### After preprocessing (projection deskew + variants, multi-PSM; budget 20s / `DLP_OCR_VARIANT_BUDGET_S`)

Measured on DataWarden round 8 (`scripts/measure_ocr_realistic.py`, detector hit on OCR text). Deskew applies `rotate(est)` from a single projection-profile estimate (no per-angle Tesseract sweep). Early exit when a detector hits on OCR text.

| Condition | Precision | Recall | TP | FP | FN |
|-----------|-----------|--------|----|----|-----|
| baseline | 1.000 | 1.000 | 4 | 0 | 0 |
| skew_8deg | 1.000 | 1.000 | 4 | 0 | 0 |
| skew_15deg | 1.000 | 1.000 | 4 | 0 | 0 |
| jpeg_q40 | 1.000 | 1.000 | 4 | 0 | 0 |
| noise | 1.000 | 1.000 | 4 | 0 | 0 |
| lowres | 1.000 | 1.000 | 4 | 0 | 0 |
| small_font | 1.000 | 1.000 | 4 | 0 | 0 |
| dark_bg | 1.000 | 1.000 | 4 | 0 | 0 |
| light_noise | 1.000 | 1.000 | 4 | 0 | 0 |

Server per-image wall time (four sample classes, baseline condition, same budget): avg **5.5s**, max **6.7s** (measured Dec 2026 independent retest of round 8).

## Endpoint agent OCR (measured, Linux CI / dev host)

Same synthetic conditions as **Realistic image OCR** above (`agent/ocr_test.go` `TestAgentOCRRealisticMatrix`, `DLPAGENT_OCR=1`).

| Corpus | Precision | Recall | TP | FN |
|--------|-----------|--------|----|-----|
| baseline + skew_8deg + skew_15deg (3 conditions) | 1.0 | 1.000 | 3 | 0 |

Per-condition logs: `TestAgentOCRRealisticMatrix` (`agent/ocr_test.go`).

Latency (one 1000×200 PNG at 10° skew, projection deskew + variants + Tesseract child, 7s wall clock): **1513 ms/op** (~1.5 s/op; Linux bench, Dec 2026 independent retest of round 8). OCR remains **off by default** (`endpoint.ocr` policy).

Bundled `tesseract` + `eng`/`msa` tessdata size is recorded at install pack time (`AGENT_OCR_BUNDLE_BYTES` in `scripts/measure_agent_ocr.sh`; workspace stub is 0 until installer packs files).
