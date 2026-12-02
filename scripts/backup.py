#!/usr/bin/env python3
"""Back up and restore the DLP server's data (database + data folder), and verify a backup.

    python scripts/backup.py backup  --out backups/            # writes backups/dlp-backup-<UTC time>/
    python scripts/backup.py verify  backups/dlp-backup-...    # checksums + audit-chain check of the copy
    python scripts/backup.py restore backups/dlp-backup-... [--force]

What is copied
- The database named by DLP_DATABASE_URL (default: SQLite in DLP_DATA_DIR/dlp.sqlite3).
  SQLite: the online backup API (consistent while the server runs). PostgreSQL: `pg_dump -Fc` (needs pg_dump
  on PATH; restore uses `pg_restore --clean --if-exists`).
- Other files in DLP_DATA_DIR (agent releases, uploads), except key files and dev tokens.
- Keys (evidence.key, agent_signing.key) are NOT copied unless --include-keys is given: encrypted evidence in a
  backup must not travel with the key that opens it. In production the keys live in the secret manager / KMS;
  back them up there.

Restore stops the copy over a live data folder unless --force is given; stop the server first. After a restore,
the audit hash chain is verified and the result printed (PCI DSS 10.3.3, 10.5.1).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

KEY_FILES = {"evidence.key", "agent_signing.key"}
SKIP_FILES = {"dev_tokens.json"}
SQLITE_NAME = "dlp.sqlite3"


def data_dir() -> Path:
    return Path(os.environ.get("DLP_DATA_DIR", ROOT / "data"))


def db_url() -> str:
    return os.environ.get("DLP_DATABASE_URL") or f"sqlite:///{data_dir() / SQLITE_NAME}"


def sqlite_path(url: str) -> Path:
    return Path(url.split("sqlite:///", 1)[1])


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_db_file(name: str) -> bool:
    return name.startswith(SQLITE_NAME)            # dlp.sqlite3, -wal, -shm: copied through the backup API instead


def backup(out: Path, include_keys: bool) -> Path:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = out / f"dlp-backup-{stamp}"
    (dest / "files").mkdir(parents=True)
    url = db_url()
    if url.startswith("sqlite:///"):
        src = sqlite3.connect(str(sqlite_path(url)))
        dst = sqlite3.connect(str(dest / "db.sqlite3"))
        with dst:
            src.backup(dst)
        src.close(); dst.close()
        kind = "sqlite"
    elif url.startswith(("postgresql://", "postgres://")):
        subprocess.run(["pg_dump", "-Fc", "-f", str(dest / "db.pgdump"), url], check=True)
        kind = "postgresql"
    else:
        raise SystemExit(f"unsupported database URL scheme: {url.split(':', 1)[0]}")
    copied, skipped = [], []
    dd = data_dir()
    for p in sorted(dd.rglob("*")) if dd.exists() else []:
        if not p.is_file():
            continue
        rel = p.relative_to(dd).as_posix()
        if is_db_file(p.name) or p.name in SKIP_FILES or (p.name in KEY_FILES and not include_keys):
            skipped.append(rel)
            continue
        t = dest / "files" / rel
        t.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, t)
        copied.append(rel)
    manifest = {"created_at": stamp, "database": kind, "files": copied, "not_copied": skipped,
                "keys_included": include_keys,
                "sha256": {f.relative_to(dest).as_posix(): sha256(f) for f in sorted(dest.rglob("*")) if f.is_file()}}
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return dest


def verify(src: Path) -> dict:
    m = json.loads((src / "manifest.json").read_text())
    bad = [k for k, v in m["sha256"].items() if not (src / k).is_file() or sha256(src / k) != v]
    out = {"checksums_ok": not bad, "mismatched": bad, "database": m["database"]}
    if m["database"] == "sqlite" and not bad:
        import tempfile
        with tempfile.TemporaryDirectory() as td:     # opening runs migrations: check a copy, keep the backup untouched
            shutil.copy2(src / "db.sqlite3", Path(td) / "check.sqlite3")
            out["audit_chain"] = audit_chain(f"sqlite:///{Path(td) / 'check.sqlite3'}")
    return out


def audit_chain(url: str) -> dict:
    from cryptography.fernet import Fernet
    from dlp.db import Database
    from dlp.store import Store
    db = Database(url)
    try:
        ok, bad, n = Store(db, Fernet.generate_key()).verify_audit_chain()   # the chain needs no evidence key
    finally:
        close = getattr(db, "close", None)
        if close:
            close()
    return {"ok": ok, "entries": n, "first_bad": bad}


def restore(src: Path, force: bool) -> dict:
    v = verify(src)
    if not v["checksums_ok"]:
        raise SystemExit(f"backup is damaged, nothing restored: {v['mismatched']}")
    m = json.loads((src / "manifest.json").read_text())
    dd, url = data_dir(), db_url()
    if m["database"] == "sqlite":
        if not url.startswith("sqlite:///"):
            raise SystemExit("backup holds SQLite but DLP_DATABASE_URL is not SQLite")
        target = sqlite_path(url)
        if target.exists() and not force:
            raise SystemExit(f"{target} exists: stop the server and pass --force to overwrite it")
        target.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ("-wal", "-shm"):
            Path(str(target) + suffix).unlink(missing_ok=True)
        s, d = sqlite3.connect(str(src / "db.sqlite3")), sqlite3.connect(str(target))
        with d:
            s.backup(d)
        s.close(); d.close()
    else:
        if not force:
            raise SystemExit("restoring PostgreSQL replaces the database contents: pass --force")
        subprocess.run(["pg_restore", "--clean", "--if-exists", "--no-owner", "-d", url, str(src / "db.pgdump")],
                       check=True)
    for rel in m["files"]:
        t = dd / rel
        if t.exists() and not force:
            raise SystemExit(f"{t} exists: pass --force to overwrite")
        t.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src / "files" / rel, t)
    return {"restored": str(src), "files": len(m["files"]), "audit_chain": audit_chain(url)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup"); b.add_argument("--out", type=Path, default=ROOT / "backups")
    b.add_argument("--include-keys", action="store_true", help="also copy key files (keep that backup separate!)")
    v = sub.add_parser("verify"); v.add_argument("path", type=Path)
    r = sub.add_parser("restore"); r.add_argument("path", type=Path); r.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "backup":
        d = backup(a.out, a.include_keys)
        print(json.dumps({"backup": str(d), **verify(d)}, indent=2))
    elif a.cmd == "verify":
        res = verify(a.path)
        print(json.dumps(res, indent=2))
        return 0 if res["checksums_ok"] and res.get("audit_chain", {"ok": True})["ok"] else 1
    else:
        print(json.dumps(restore(a.path, a.force), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
