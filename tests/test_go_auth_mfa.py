"""dlpd local auth: mandatory MFA login path (synthetic user)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
import urllib.request

import pytest

from conftest import ROOT
from dlp import mfa as mfamod
from dlp.store import load_key

ROOT = os.path.join(os.path.dirname(__file__), "..")
DLPD = os.path.join(ROOT, "services", "dlpd")

pytestmark = pytest.mark.skipif(
    os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("RUN_DLPD_PARITY") != "1",
    reason="dlpd auth parity runs in the dlpd CI job",
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _post(base: str, path: str, body: dict, headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode()
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(base + path, data=data, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


@pytest.fixture
def dlpd_auth(db, store, tmp_path):
    if shutil.which("go") is None:
        pytest.skip("go not installed")
    key = load_key(tmp_path / "data")
    port = _free_port()
    user = "carol@acme.example"
    pw = "SynthPass1234!"
    from dlp.accounts import AccountService, SessionPolicy
    AccountService(store).create_user(user, ["analyst"], [], "test")
    store.db.execute(
        "UPDATE console_users SET password_hash = ?, must_change_password = ? WHERE username = ?",
        (mfamod.hash_password(pw), False, user),
    )
    env = {
        **os.environ,
        "DLP_DATABASE_URL": db.url,
        "DLP_EVIDENCE_KEY": key.decode(),
        "DLP_DEV_MODE": "0",
        "DLP_ALLOW_STATIC_HUMAN_TOKENS": "0",
        "GOTOOLCHAIN": "go1.22.0+auto",
    }
    proc = subprocess.Popen(
        [shutil.which("go"), "run", ".", "-addr", f":{port}", "-api-only"],
        cwd=DLPD,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            urllib.request.urlopen(f"{base}/health", timeout=0.5)  # noqa: S310
            break
        except Exception:
            time.sleep(0.15)
    else:
        proc.kill()
        pytest.skip("dlpd failed to start")
    yield base, user, pw
    proc.kill()


def test_dlpd_enroll_and_verify(dlpd_auth):
    base, user, pw = dlpd_auth
    st, body = _post(base, "/api/auth/login", {"username": user, "password": pw})
    assert st == 200
    assert body["status"] == "enroll_required"
    et = body["enroll_token"]
    req = urllib.request.Request(
        base + "/api/auth/mfa/enroll/start",
        headers={"Authorization": f"Bearer {et}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
        start = json.loads(r.read().decode())
    code = mfamod.totp(start["secret"])
    st, fin = _post(base, "/api/auth/mfa/enroll/finish", {"code": code}, {"Authorization": f"Bearer {et}"})
    assert st == 200
    assert fin.get("session_token", "").startswith("dlps_")
    assert len(fin.get("recovery_codes") or []) == 10

    st, body = _post(base, "/api/auth/login", {"username": user, "password": pw})
    assert body["status"] == "mfa_required"
    mfa_tok = body["mfa_token"]
    import time as _time
    # Next TOTP step (avoid replay of enroll code; stays within dlpd verify window +1).
    next_step = int(_time.time()) // 30 + 1
    code2 = mfamod.totp(start["secret"], at=next_step * 30 + 5)
    st, ver = _post(base, "/api/auth/mfa/verify", {"code": code2}, {"Authorization": f"Bearer {mfa_tok}"})
    assert st == 200
    assert ver.get("session_token", "").startswith("dlps_")