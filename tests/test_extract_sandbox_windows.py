"""The Windows confinement of extraction children (dlp/extract.py _WinJob): memory cap, CPU-time cap, no
grandchildren, wall-clock timeout. Uses small Python children as stand-ins for a hostile pdftotext/tesseract."""
from __future__ import annotations

import subprocess
import sys

import pytest

from dlp import extract as X

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object path")
# the base interpreter: a venv's python.exe on Windows is a launcher that starts the real one as a CHILD, which
# the job's one-process limit (correctly) refuses - the same would apply to any wrapper-style extractor binary
PY = [getattr(sys, "_base_executable", sys.executable), "-I", "-c"]


def test_sandbox_mode_is_jobobject():
    assert X.sandbox_mode() == "jobobject"


def test_well_behaved_child_runs_and_gets_stdin():
    rc, out, _ = X._run(PY + ["import sys; sys.stdout.write(sys.stdin.read().upper())"], b"card text")
    assert rc == 0 and out == b"CARD TEXT"


def test_memory_cap_kills_a_memory_bomb():
    rc, out, _ = X._run(PY + ["x = bytearray(600 << 20); print('allocated')"], mem=128 << 20)
    assert rc != 0 and b"allocated" not in out


def test_no_grandchildren():
    code = "import subprocess, sys; subprocess.run([sys.executable, '-c', 'print(1)']); print('spawned')"
    rc, out, err = X._run(PY + [code])
    assert b"spawned" not in out and rc != 0, (rc, out, err)


def test_cpu_time_cap():
    rc, out, _ = X._run(PY + ["while True: pass"], cpu=1)
    assert rc != 0


def test_wall_clock_timeout(monkeypatch):
    monkeypatch.setattr(X, "TIMEOUT", 2)
    with pytest.raises(subprocess.TimeoutExpired):
        X._run(PY + ["import time; time.sleep(30)"])
