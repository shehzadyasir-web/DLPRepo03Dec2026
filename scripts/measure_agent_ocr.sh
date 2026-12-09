#!/usr/bin/env bash
# Measure endpoint-agent OCR: recall matrix (Go), latency/RAM (bench), optional bundle size.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/agent"
export DLPAGENT_OCR=1
if ! command -v tesseract >/dev/null 2>&1; then
  echo "AGENT_OCR_SKIP=1 reason=no_tesseract"
  exit 0
fi
LOG=/tmp/agent-ocr-measure-$$.log
go test -count=1 -run TestAgentOCRRealisticMatrix -bench BenchmarkAgentOCRLatency -benchtime 2x 2>&1 | tee "$LOG"
grep AGENT_OCR_MATRIX "$LOG" || true
grep 'ms/op' "$LOG" | tail -1 || true
BUNDLE="$ROOT/agent/bundle/tesseract"
if [[ -d "$BUNDLE" ]]; then
  du -sb "$BUNDLE" | awk '{print "AGENT_OCR_BUNDLE_BYTES=" $1}'
else
  echo "AGENT_OCR_BUNDLE_BYTES=0 note=bundled_at_install_time"
fi