"""Linux agent screenshot capture under Xvfb (automation-friendly)."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "agent"


@pytest.mark.skipif(shutil.which("xvfb-run") is None, reason="xvfb-run not installed")
@pytest.mark.skipif(shutil.which("xwd") is None, reason="xwd not installed")
def test_linux_capture_under_xvfb():
    env = {
        **__import__("os").environ,
        "DLPAGENT_SCREENSHOT_STUB": "",
    }
    cmd = [
        "xvfb-run", "-a",
        "go", "test", "-run", "TestCaptureScreenStubSkipsXwd$", "-count=1", "./...",
    ]
    proc = subprocess.run(cmd, cwd=AGENT, env=env, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr