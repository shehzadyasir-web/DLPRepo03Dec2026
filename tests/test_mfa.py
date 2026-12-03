"""MFA for console users: TOTP correctness (RFC 6238 vectors), enrollment, verification, replay protection,
lockout, recovery codes, sessions (idle/absolute/logout/revocation), step-up for sensitive actions, user
administration, secrets at rest, enumeration resistance, SSO MFA claims, and production refusal of static
human tokens. API tests run on PostgreSQL and SQLite.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import threading
import time

import pytest
import yaml

from dlp import mfa
from dlp.accounts import AuthError
from dlp.config import Settings
from dlp.rbac import token_hash

from conftest import auth as H

PW = "Correct-Horse-Battery-9"


# ---------------------------------------------------------------------------- primitives
def test_totp_rfc6238_vectors():
    s = base64.b32encode(b"12345678901234567890").decode()
    for t, want in {59: "94287082", 1111111109: "07081804", 1111111111: "14050471", 1234567890: "89005924",
                    2000000000: "69279037", 20000000000: "65353130"}.items():
        assert mfa.totp(s, t, digits=8) == want


def test_verify_totp_window_replay_and_format():
    s = mfa.new_secret()
    now = 1_800_000_000
    step = now // 30
    assert mfa.verify_totp(s, mfa.totp(s, now), None, at=now) == step
    assert mfa.verify_totp(s, mfa.totp(s, now - 30), None, at=now) == step - 1         # clock skew -1
    assert mfa.verify_totp(s, mfa.totp(s, now + 30), None, at=now) == step + 1         # clock skew +1
    assert mfa.verify_totp(s, mfa.totp(s, now - 90), None, at=now) is None             # too old
    assert mfa.verify_totp(s, mfa.totp(s, now), step, at=now) is None                  # replay
    assert mfa.verify_totp(s, mfa.totp(s, now - 30), step, at=now) is None             # older than last used
    for bad in ("", "12345", "1234567", "abcdef", None):
        assert mfa.verify_totp(s, bad, None, at=now) is None


def test_passwords():
    h = mfa.hash_password(PW)
    assert h.startswith("scrypt$32768$8$1$") and PW not in h
    assert mfa.verify_password(PW, h) and not mfa.verify_password(PW + "x", h)
    assert not mfa.verify_password(PW, None) and not mfa.verify_password(PW, "garbage")
    assert mfa.password_problems("short", "bob") and mfa.password_problems("bob-is-my-password-1", "bob@x")
    assert mfa.password_problems("aaaaaaaaaaaaaaa", "x") and mfa.password_problems(PW, "u") == []
    assert mfa.otpauth_uri("a@b.c", "ABC").startswith("otpauth://totp/DLP%20Console%3Aa%40b.c?secret=ABC")


# ---------------------------------------------------------------------------- helpers
class Flow:
    """Drives the console sign-in API like the browser does."""

    def __init__(self, client, app):
        self.c, self.app = client, app
        self.acc = app.config["ACCOUNTS"]

    def post(self, path, body=None, tok=None):
        hdr = {"Authorization": f"Bearer {tok}"} if tok else {}
        return self.c.post(path, json=body or {}, headers=hdr)

    def create(self, name="carol@acme.example", roles=("analyst",), channels=()):
        return self.acc.create_user(name, list(roles), list(channels), "test")

    def secret(self, name):
        u = self.acc._user(name)
        return self.acc._f.decrypt(u["totp_secret_enc"].encode()).decode()

    def enroll(self, name="carol@acme.example", roles=("analyst",)):
        tmp = self.create(name, roles)
        r = self.post("/api/auth/login", {"username": name, "password": tmp, "new_password": PW}).json
        assert r["status"] == "enroll_required"
        e = self.post("/api/auth/mfa/enroll/start", tok=r["enroll_token"]).json
        done = self.post("/api/auth/mfa/enroll/finish", {"code": mfa.totp(e["secret"])}, r["enroll_token"]).json
        return done["session_token"], done["recovery_codes"], e["secret"]

    def mfa_token(self, name="carol@acme.example", pw=PW):
        r = self.post("/api/auth/login", {"username": name, "password": pw})
        assert r.status_code == 200, r.json
        return r.json["mfa_token"]

    def next_code(self, secret, name):
        """Advance the service's TOTP clock past the last used step and return a valid code for it
        (simulates the next 30-second window without sleeping)."""
        last = self.acc._user(name)["totp_last_step"] or 0
        t = (last + 1) * 30 + 1
        self.acc.clock = lambda: t
        return mfa.totp(secret, t)


@pytest.fixture
def F(client, app):
    return Flow(client, app)


def me(client, tok):
    return client.get("/api/me", headers={"Authorization": f"Bearer {tok}"})


# ---------------------------------------------------------------------------- enrollment + sign-in
def test_first_sign_in_password_change_and_enrollment(F, client):
    tmp = F.create()
    r = F.post("/api/auth/login", {"username": "carol@acme.example", "password": tmp})
    assert r.json == {"status": "password_change_required"}
    for bad, msg in (("short", "12 characters"), (tmp, "must differ"), ("carol-carol-carol-1", "username")):
        r = F.post("/api/auth/login", {"username": "carol@acme.example", "password": tmp, "new_password": bad})
        assert r.status_code == 400 and msg in r.json["error"]
    r = F.post("/api/auth/login", {"username": "Carol@ACME.example", "password": tmp, "new_password": PW}).json
    assert r["status"] == "enroll_required" and r["enroll_token"].startswith("dlps_")
    assert me(client, r["enroll_token"]).status_code == 401                    # enroll token is not a session
    e = F.post("/api/auth/mfa/enroll/start", tok=r["enroll_token"]).json
    assert len(e["secret"]) == 32 and e["otpauth_uri"].startswith("otpauth://totp/")
    assert F.post("/api/auth/mfa/enroll/finish", {"code": "000000"}, r["enroll_token"]).status_code == 401
    done = F.post("/api/auth/mfa/enroll/finish", {"code": mfa.totp(e["secret"])}, r["enroll_token"]).json
    assert len(done["recovery_codes"]) == 10 and len(set(done["recovery_codes"])) == 10
    m = me(client, done["session_token"]).json
    assert m["auth_method"] == "local-mfa" and m["mfa"] is True and m["roles"] == ["analyst"]
    assert F.post("/api/auth/mfa/enroll/finish", {"code": "123456"}, r["enroll_token"]).status_code == 401   # consumed


def test_second_sign_in_requires_totp_and_blocks_replay(F, client):
    _, _, secret = F.enroll()
    tok = F.mfa_token()
    assert me(client, tok).status_code == 401                                   # pending token is not a session
    used = F.next_code(secret, "carol@acme.example")
    sess = F.post("/api/auth/mfa/verify", {"code": used}, tok).json["session_token"]
    assert me(client, sess).status_code == 200
    tok2 = F.mfa_token()
    assert F.post("/api/auth/mfa/verify", {"code": used}, tok2).status_code == 401  # same code again: replay


def test_concurrent_use_of_one_code_succeeds_once(F):
    _, _, secret = F.enroll()
    toks = [F.mfa_token() for _ in range(4)]
    code = F.next_code(secret, "carol@acme.example")
    results = []
    app = F.app

    def go(t):
        with app.test_client() as c:
            results.append(c.post("/api/auth/mfa/verify", json={"code": code},
                                  headers={"Authorization": f"Bearer {t}"}).status_code)
    ts = [threading.Thread(target=go, args=(t,)) for t in toks]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(results) == [200, 401, 401, 401]


def test_concurrent_recovery_code_succeeds_once(F):
    _, codes, _ = F.enroll()
    toks = [F.mfa_token() for _ in range(4)]
    code = codes[2]
    results = []
    app = F.app

    def go(t):
        with app.test_client() as c:
            results.append(c.post("/api/auth/mfa/verify", json={"recovery_code": code},
                                  headers={"Authorization": f"Bearer {t}"}).status_code)

    ts = [threading.Thread(target=go, args=(t,)) for t in toks]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(results) == [200, 401, 401, 401]


def test_lockout_and_no_enumeration(F, client):
    _, _, secret = F.enroll()
    unknown = F.post("/api/auth/login", {"username": "nobody@acme.example", "password": "x" * 14})
    wrong = F.post("/api/auth/login", {"username": "carol@acme.example", "password": "x" * 14})
    assert (unknown.status_code, unknown.json) == (wrong.status_code, wrong.json) == (401, wrong.json)
    tok = F.mfa_token()
    for _ in range(4):                                                     # 1 password failure + 4 code failures
        assert F.post("/api/auth/mfa/verify", {"code": "000000"}, tok).status_code == 401
    r = F.post("/api/auth/login", {"username": "carol@acme.example", "password": PW})
    assert r.status_code == 423 and "locked" in r.json["error"]                # correct password reveals the lock
    r = F.post("/api/auth/login", {"username": "carol@acme.example", "password": "y" * 14})
    assert r.status_code == 401 and "locked" not in r.json["error"]           # wrong password does not
    assert F.post("/api/auth/mfa/verify", {"code": F.next_code(secret, "carol@acme.example")}, tok).status_code in (401, 423)
    F.acc.admin_unlock("carol@acme.example", "test")
    assert F.post("/api/auth/login", {"username": "carol@acme.example", "password": PW}).status_code == 200
    actions = [e["action"] for e in F.app.config["STORE"].audit_entries(500)]
    assert "auth.lockout" in actions and "user.unlock" in actions and actions.count("auth.failure") >= 5


def test_recovery_codes_single_use(F, client):
    _, codes, _ = F.enroll()
    tok = F.mfa_token()
    r = F.post("/api/auth/mfa/verify", {"recovery_code": codes[0].upper()}, tok).json
    assert r["recovery_codes_remaining"] == 9 and me(client, r["session_token"]).status_code == 200
    tok = F.mfa_token()
    assert F.post("/api/auth/mfa/verify", {"recovery_code": codes[0]}, tok).status_code == 401


def test_recovery_uses_current_state_when_requests_have_old_account_snapshots(F):
    name = "carol@acme.example"
    _, codes, _ = F.enroll(name)
    snapshot = F.acc._user(name)
    assert F.acc._check_second_factor(snapshot, None, codes[0], None) == "recovery"
    assert F.acc._check_second_factor(snapshot, None, codes[1], None) == "recovery"
    with pytest.raises(AuthError):
        F.acc._check_second_factor(snapshot, None, codes[0], None)
    assert json.loads(F.acc._user(name)["recovery_hashes"]) == [mfa.sha256(code) for code in codes[2:]]


# ---------------------------------------------------------------------------- sessions
def _age(app, sess, **cols):
    db = app.config["DB"]
    for k, v in cols.items():
        db.execute(f"UPDATE console_sessions SET {k} = ? WHERE token_hash = ?", (v, mfa.sha256(sess)))


def ago(**kw):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(**kw)).isoformat(timespec="seconds")


def test_session_idle_absolute_logout_and_revocation(F, client, app):
    sess, _, secret = F.enroll()
    _age(app, sess, last_seen=ago(minutes=31))
    assert me(client, sess).status_code == 401                                 # idle timeout
    sess = F.post("/api/auth/mfa/verify", {"code": F.next_code(secret, "carol@acme.example")}, F.mfa_token()).json["session_token"]
    _age(app, sess, expires_at=ago(seconds=1))
    assert me(client, sess).status_code == 401                                 # absolute lifetime
    sess = F.post("/api/auth/mfa/verify", {"code": F.next_code(secret, "carol@acme.example")},
                  F.mfa_token()).json["session_token"]
    assert me(client, sess).status_code == 200
    F.post("/api/auth/logout", tok=sess)
    assert me(client, sess).status_code == 401                                 # logout


def test_password_change_and_admin_actions_revoke_sessions(F, client, app):
    sess, codes, secret = F.enroll()
    other = F.post("/api/auth/mfa/verify", {"recovery_code": codes[0]}, F.mfa_token()).json["session_token"]
    r = F.post("/api/auth/password", {"current": PW, "new": PW + "-new"}, sess)
    assert r.status_code == 200
    assert me(client, sess).status_code == 200 and me(client, other).status_code == 401
    F.acc.admin_set_disabled("carol@acme.example", True, "test")
    assert me(client, sess).status_code == 401
    assert F.post("/api/auth/login", {"username": "carol@acme.example", "password": PW + "-new"}).status_code == 401
    F.acc.admin_set_disabled("carol@acme.example", False, "test")
    F.acc.admin_reset_mfa("carol@acme.example", "test")
    r = F.post("/api/auth/login", {"username": "carol@acme.example", "password": PW + "-new"}).json
    assert r["status"] == "enroll_required"                                    # must enroll a new authenticator


def test_secrets_at_rest(F, app):
    sess, codes, secret = F.enroll()
    db = app.config["DB"]
    row = db.execute("SELECT * FROM console_users WHERE username = 'carol@acme.example'")[0]
    blob = json.dumps(row, default=str) + json.dumps(db.execute("SELECT * FROM console_sessions"), default=str)
    assert secret not in blob and PW not in blob and sess not in blob
    assert not any(c in blob for c in codes)
    assert row["password_hash"].startswith("scrypt$") and row["totp_secret_enc"].startswith("gAAAA")


# ---------------------------------------------------------------------------- step-up
def test_step_up_for_sensitive_actions(F, client, app):
    sess, _, secret = F.enroll("ivy2@acme.example", roles=("investigator", "policy_approver"))
    client.post("/api/dev/load-fixtures", headers=H("sam"))
    iid = client.get("/api/incidents?limit=1", headers={"Authorization": f"Bearer {sess}"}).json["items"][0]["id"]
    hdr = {"Authorization": f"Bearer {sess}"}
    ok = client.post(f"/api/incidents/{iid}/reveal", headers=hdr, json={"reason": "fresh mfa just now"})
    assert ok.status_code == 200                                               # MFA at sign-in is fresh
    _age(app, sess, mfa_at=ago(minutes=16))
    r = client.post(f"/api/incidents/{iid}/reveal", headers=hdr, json={"reason": "stale mfa should fail"})
    assert r.status_code == 401 and r.json == {"error": "step_up_required", "method": "totp", "max_age_seconds": 900}
    assert client.post("/api/policy/rollback", headers=hdr, json={"to_version": 1, "reason": "x"}).json["error"] == "step_up_required"
    assert client.get("/api/incidents", headers=hdr).status_code == 200      # normal reads need no step-up
    assert F.post("/api/auth/step-up", {"code": "000000"}, sess).status_code == 401
    assert F.post("/api/auth/step-up", {"code": F.next_code(secret, "ivy2@acme.example")}, sess).status_code == 200
    assert client.post(f"/api/incidents/{iid}/reveal", headers=hdr, json={"reason": "after step-up ok"}).status_code == 200
    assert any(e["action"] == "access.step_up_required" for e in app.config["STORE"].audit_entries(200))


def test_step_up_for_policy_sample(F, client, app):
    sess, _, secret = F.enroll("author@acme.example", roles=("policy_author",))
    hdr = {"Authorization": f"Bearer {sess}"}
    ok = client.post("/api/policy/test-sample", headers=hdr,
                     json={"text": "hello", "reason": "fresh mfa classifier preview"})
    assert ok.status_code == 200
    _age(app, sess, mfa_at=ago(minutes=16))
    r = client.post("/api/policy/test-sample", headers=hdr,
                    json={"text": "hello", "reason": "stale mfa should fail"})
    assert r.status_code == 401 and r.json["error"] == "step_up_required"
    assert F.post("/api/auth/step-up", {"code": F.next_code(secret, "author@acme.example")}, sess).status_code == 200
    assert client.post("/api/policy/test-sample", headers=hdr,
                       json={"text": "hello", "reason": "after step-up ok"}).status_code == 200


# ---------------------------------------------------------------------------- user administration
def test_user_admin_api(F, client, app):
    assert client.post("/api/admin/users", headers=H("ana"), json={"username": "x", "roles": ["viewer"]}).status_code == 403
    r = client.post("/api/admin/users", headers=H("sam"), json={"username": "Dan@Acme.example", "roles": ["viewer"]})
    assert r.status_code == 201 and r.json["username"] == "dan@acme.example" and len(r.json["temporary_password"]) >= 16
    assert client.post("/api/admin/users", headers=H("sam"), json={"username": "dan@acme.example", "roles": ["viewer"]}).status_code == 400
    assert client.post("/api/admin/users", headers=H("sam"), json={"username": "svc2", "roles": ["ingest_service"]}).status_code == 400
    users = {u["username"]: u for u in client.get("/api/admin/users", headers=H("sam")).json["users"]}
    assert users["dan@acme.example"]["mfa_enrolled"] is False and users["dan@acme.example"]["must_change_password"]
    assert "password_hash" not in json.dumps(users) and "totp" not in json.dumps(users)
    for action in ("reset-password", "unlock", "disable", "enable", "reset-mfa"):
        assert client.post(f"/api/admin/users/dan@acme.example/{action}", headers=H("sam")).status_code == 200, action
    assert client.post("/api/admin/users/dan@acme.example/explode", headers=H("sam")).status_code == 400
    # an MFA admin with a stale proof must step up; and cannot disable themself
    sess, _, secret = F.enroll("root@acme.example", roles=("admin",))
    _age(app, sess, mfa_at=ago(hours=1))
    hdr = {"Authorization": f"Bearer {sess}"}
    assert client.post("/api/admin/users/dan@acme.example/disable", headers=hdr).json["error"] == "step_up_required"
    F.post("/api/auth/step-up", {"code": F.next_code(secret, "root@acme.example")}, sess)
    assert client.post("/api/admin/users/root@acme.example/disable", headers=hdr).status_code == 400
    acts = {e["action"] for e in app.config["STORE"].audit_entries(500)}
    assert {"user.create", "user.password_reset", "user.disable", "user.enable", "user.mfa_reset", "user.mfa_enrolled",
            "auth.login"} <= acts


def test_cli_user_commands(tmp_path, monkeypatch, capsys):
    from cryptography.fernet import Fernet
    from dlp import cli
    monkeypatch.setenv("DLP_DATABASE_URL", f"sqlite:///{tmp_path / 'u.sqlite3'}")
    monkeypatch.setenv("DLP_EVIDENCE_KEYS", Fernet.generate_key().decode())
    monkeypatch.setenv("DLP_DATA_DIR", str(tmp_path))
    assert cli.main(["create-user", "Boss@Acme.example", "admin,user_admin"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["username"] == "boss@acme.example" and out["temporary_password"]
    for cmd in ("reset-mfa", "unlock", "disable", "enable", "reset-password"):
        assert cli.main([cmd, "boss@acme.example"]) == 0
        capsys.readouterr()


# ---------------------------------------------------------------------------- static tokens + SSO MFA claims
def test_static_human_tokens_refused_when_disallowed(db, tmp_path, monkeypatch):
    from dlp import app as appmod
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    users = tmp_path / "users.yaml"
    users.write_text(yaml.safe_dump({"users": {
        "ana": {"roles": ["analyst"], "token_sha256": token_hash("tok-ana")},
        "svc": {"roles": ["ingest_service"], "token_sha256": token_hash("tok-svc")}}}))
    s = Settings.from_env({"DLP_USERS_FILE": str(users), "DLP_DATA_DIR": str(tmp_path / "d"),
                           "DLP_ALLOW_STATIC_HUMAN_TOKENS": "0"})
    c = appmod.create_app("ignored://", settings=s).test_client()
    assert c.get("/api/me", headers={"Authorization": "Bearer tok-ana"}).status_code == 401
    assert c.post("/api/ingest/network", headers={"Authorization": "Bearer tok-svc"}, data="").status_code == 200
    assert c.get("/api/auth/config").json["static_tokens"] is False


@pytest.fixture(scope="module")
def idp():
    from mock_idp import MockIdP
    i = MockIdP()
    yield i
    i.close()


@pytest.fixture
def sso(db, tmp_path, monkeypatch, idp):
    from dlp import app as appmod
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    s = Settings.from_env({"DLP_OIDC_ISSUER": idp.issuer, "DLP_OIDC_CLIENT_ID": "dlp-console",
                           "DLP_OIDC_ROLE_MAP": json.dumps({"dlp-analyst": ["analyst"],
                                                            "dlp-investigator": ["investigator"]}),
                           "DLP_OIDC_MFA_ACR": "2,urn:acme:mfa", "DLP_OIDC_ACR_VALUES": "2",
                           "DLP_USERS_FILE": str(tmp_path / "none.yaml"), "DLP_DATA_DIR": str(tmp_path / "d")})
    return appmod.create_app("ignored://", settings=s).test_client()


@pytest.mark.parametrize("claims,ok", [
    ({"amr": ["pwd", "mfa"]}, True), ({"amr": ["pwd", "hwk"]}, True), ({"amr": "otp"}, True),
    ({"amr": None, "acr": "2"}, True), ({"amr": None, "acr": "urn:acme:mfa"}, True),
    ({"amr": ["pwd"]}, False), ({"amr": None}, False), ({"amr": None, "acr": "1"}, False), ({"amr": []}, False),
])
def test_sso_requires_mfa_claim(sso, idp, claims, ok):
    r = sso.get("/api/me", headers={"Authorization": f"Bearer {idp.token(**claims)}"})
    assert (r.status_code == 200) is ok
    if ok:
        assert r.json["auth_method"] == "sso" and r.json["mfa"] is True


def test_sso_step_up_uses_auth_time_and_acr_values(sso, idp):
    assert sso.get("/api/auth/config").json["oidc"]["acr_values"] == "2"
    client = sso
    stale = idp.token(roles=["dlp-investigator"], auth_time=int(time.time()) - 3600)
    hdr = {"Authorization": f"Bearer {stale}"}
    r = client.post("/api/incidents/INC-00000001/reveal", headers=hdr, json={"reason": "stale sso auth"})
    assert r.status_code == 401 and r.json["method"] == "sso"
    fresh = {"Authorization": f"Bearer {idp.token(roles=['dlp-investigator'])}"}
    assert client.post("/api/incidents/INC-00000001/reveal", headers=fresh, json={"reason": "fresh sso"}).status_code == 404
