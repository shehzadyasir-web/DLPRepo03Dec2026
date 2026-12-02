"""scripts/backup.py (backup, verify, restore) and scripts/load_test.py (agent fleet simulator)."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def mod(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture
def live(tmp_path, monkeypatch):
    """A data folder with a SQLite database that holds incidents and an audit chain."""
    from cryptography.fernet import Fernet
    from dlp.db import Database
    from dlp.service import DlpService
    from dlp.store import Store
    dd = tmp_path / "data"
    dd.mkdir()
    url = f"sqlite:///{dd / 'dlp.sqlite3'}"
    store = Store(Database(url), Fernet.generate_key())
    svc = DlpService(store, ROOT / "policies", ROOT / "fixtures")
    svc.bootstrap_policy(ROOT / "policies" / "default.yaml")
    svc.load_fixtures() if hasattr(svc, "load_fixtures") else None
    store.audit("tester", "test.entry", None, note="synthetic")
    (dd / "evidence.key").write_text("not-a-real-key")
    (dd / "dev_tokens.json").write_text("{}")
    (dd / "releases").mkdir()
    (dd / "releases" / "agent-1.0.0.bin").write_bytes(b"MZ" + b"0" * 50)
    monkeypatch.setenv("DLP_DATA_DIR", str(dd))
    monkeypatch.delenv("DLP_DATABASE_URL", raising=False)
    return dd, store


def test_backup_skips_keys_and_verifies(live, tmp_path):
    dd, store = live
    b = mod("backup")
    dest = b.backup(tmp_path / "bk", include_keys=False)
    m = json.loads((dest / "manifest.json").read_text())
    assert "releases/agent-1.0.0.bin" in m["files"]
    assert "evidence.key" in m["not_copied"] and "dev_tokens.json" in m["not_copied"]
    assert not (dest / "files" / "evidence.key").exists()
    v = b.verify(dest)
    assert v["checksums_ok"] and v["audit_chain"]["ok"] and v["audit_chain"]["entries"] >= 1
    assert b.verify(dest)["checksums_ok"]                       # verify left the copy untouched
    (dest / "files" / "releases" / "agent-1.0.0.bin").write_bytes(b"tampered")
    assert not b.verify(dest)["checksums_ok"]


def test_restore_refuses_without_force_then_restores(live, tmp_path):
    dd, store = live
    b = mod("backup")
    before = store.db.execute("SELECT COUNT(*) AS n FROM audit_log")[0]["n"]
    dest = b.backup(tmp_path / "bk", include_keys=False)
    store.audit("tester", "test.after_backup", None)
    with pytest.raises(SystemExit):
        b.restore(dest, force=False)
    close = getattr(store.db, "close", None)
    if close:
        close()
    res = b.restore(dest, force=True)
    assert res["audit_chain"]["ok"] and res["audit_chain"]["entries"] == before


def test_load_test_in_process_has_no_errors():
    lt = mod("load_test")
    call = lt.InProcess()
    res = lt.run(call, agents=6, cycles=2, events=3, hot_ratio=0.5, workers=3)
    assert res["requests"] == 6 * 2 * 3 and res["error_rate"] == 0, res
    assert res["by_kind"]["ingest"]["p95_ms"] is not None


def test_load_test_refuses_remote_targets(monkeypatch):
    lt = mod("load_test")
    monkeypatch.setenv("DLP_LOAD_TOKEN", "x")
    with pytest.raises(SystemExit, match="non-local"):
        lt.main(["--url", "https://dlp.example.com", "--agents", "1"])
