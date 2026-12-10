"""Shared fixtures. Every store/API test runs on BOTH backends:

  * sqlite   - always
  * postgres - when DLP_TEST_PG_URL is set (default tries the local dev cluster
               postgresql://dlp:dlp-dev-pass@127.0.0.1:55432/dlp_test). If it is not reachable the
               postgres variants are skipped, not failed.
"""
from __future__ import annotations

import datetime as dt
import os
import socket
import sys
from pathlib import Path

import pytest
import yaml
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Synthetic corpus is anchored on 2026-11-20; keep that for deterministic tests.
os.environ.setdefault("DLP_FIXTURE_REBASE", "0")

from dlp.db import Database  # noqa: E402
from dlp.rbac import Principal, token_hash  # noqa: E402
from dlp.service import DlpService  # noqa: E402
from dlp.store import Store  # noqa: E402

PG_URL = os.environ.get("DLP_TEST_PG_URL", "postgresql://dlp:dlp-dev-pass@127.0.0.1:55432/dlp_test")
# One shared pool per pytest process — avoids "too many clients" when hundreds of tests each opened a pool.
# Concurrent replica/schema tests (e.g. test_cloud_ready) need >2 checkouts while install_schema holds a connection.
os.environ.setdefault("DLP_PG_POOL_MAX", "8")
_PG_SESSION_DB: Database | None = None
POLICY = ROOT / "policies" / "default.yaml"


def _pg_up() -> bool:
    from urllib.parse import urlparse
    u = urlparse(PG_URL)
    try:
        socket.create_connection((u.hostname, u.port or 5432), timeout=1).close()
        return True
    except OSError:
        return False


BACKENDS = ["sqlite", pytest.param("postgres", marks=pytest.mark.skipif(not _pg_up(), reason="PostgreSQL not reachable"))]

USERS = {
    "ana": ["analyst"], "eli": ["analyst"], "ivy": ["investigator"], "paul": ["policy_author"],
    "priya": ["policy_approver"], "pat": ["policy_author", "policy_approver"], "aud": ["auditor"],
    "sam": ["admin"], "val": ["viewer"], "svc": ["ingest_service"],
}
CHANNEL_SCOPE = {"eli": ["email"]}


def _pg_session() -> Database:
    global _PG_SESSION_DB
    if _PG_SESSION_DB is None:
        _PG_SESSION_DB = Database(PG_URL)
    return _PG_SESSION_DB


def pytest_sessionstart(session):  # noqa: ARG001
    """Drop idle backends on the test DB so a prior aborted run cannot exhaust max_connections."""
    if not _pg_up():
        return
    try:
        import psycopg

        u = PG_URL.replace("postgresql://", "postgres://", 1) if PG_URL.startswith("postgresql://") else PG_URL
        with psycopg.connect(u, autocommit=True) as c:
            c.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = current_database() AND pid <> pg_backend_pid()",
            )
    except Exception:  # noqa: BLE001
        pass


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    from dlp.siem.forwarder import shutdown_all

    shutdown_all()
    global _PG_SESSION_DB
    if _PG_SESSION_DB is not None:
        _PG_SESSION_DB.close()
        _PG_SESSION_DB = None


@pytest.fixture(params=BACKENDS)
def db(request, tmp_path):
    if request.param == "sqlite":
        d = Database(f"sqlite:///{tmp_path / 'test.sqlite3'}")
        yield d
        from dlp.siem.forwarder import shutdown_all

        shutdown_all()
        d.close()
        return
    d = _pg_session()
    d.reset()
    yield d
    from dlp.siem.forwarder import shutdown_all

    shutdown_all()
    d.reset()


@pytest.fixture
def store(db):
    return Store(db, Fernet.generate_key())


@pytest.fixture
def svc(store):
    s = DlpService(store, ROOT / "policies", ROOT / "fixtures")
    s.bootstrap_policy(POLICY)
    return s


def principal(name: str) -> Principal:
    return Principal(name, USERS[name], CHANNEL_SCOPE.get(name, []))


@pytest.fixture
def P():
    return principal


@pytest.fixture
def users_file(tmp_path):
    svc_exp = (dt.date.today() + dt.timedelta(days=365)).isoformat()
    users = {n: {"roles": r, "token_sha256": token_hash(f"tok-{n}"), **({"channels": CHANNEL_SCOPE[n]}
                                                                         if n in CHANNEL_SCOPE else {}),
                 **({"expires": svc_exp} if n == "svc" else {})}
             for n, r in USERS.items()}
    p = tmp_path / "users.yaml"
    p.write_text(yaml.safe_dump({"users": users}))
    return p


@pytest.fixture
def app(db, users_file, tmp_path, monkeypatch):
    from dlp import app as appmod
    monkeypatch.setenv("DLP_PYTEST_STATIC_TOKENS", "1")
    monkeypatch.setenv("DLP_EVIDENCE_KEYS", Fernet.generate_key().decode())
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    a = appmod.create_app("ignored://", users_file, tmp_path / "data", dev_mode=True)
    a.config["TESTING"] = True
    yield a
    dh = a.config.get("DEMO_HEARTBEAT")
    if dh is not None:
        dh.close()
    lm = a.config.get("LOG_MONITOR")
    if lm is not None:
        lm.stop()
    n = a.config.get("NOTIFIER")
    if n is not None and getattr(n, "enabled", False):
        n.close()
    af = a.config.get("AUDIT_FORWARD")
    if af is not None and getattr(af, "enabled", False):
        af.close()
    sf = a.config.get("SIEM_FORWARD")
    if sf is not None:
        sf.close()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture(scope="session", autouse=True)
def _cleanup_orphan_dlpd_builds():
    import subprocess

    yield
    subprocess.run(
        [
            "bash",
            "-c",
            "pkill -f '/tmp/go-build.*/exe/dlpd' 2>/dev/null || true; "
            "pkill -f 'go-build.*dlpd' 2>/dev/null || true",
        ],
        check=False,
    )


def auth(name: str) -> dict:
    return {"Authorization": f"Bearer tok-{name}"}


@pytest.fixture
def H():
    return auth
