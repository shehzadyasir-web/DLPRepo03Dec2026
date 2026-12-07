"""Cloud-readiness: configuration guards, SSO (OIDC) verification, probes, proxy/TLS headers, multi-replica
safety (shared connector state, durable buffer, concurrent replay / schema install / audit appends),
evidence-key rotation, CLI, and the v3 -> v4 schema migration. DB tests run on PostgreSQL and SQLite.
"""
from __future__ import annotations

import base64
import json
import threading

import jwt
import pytest
import yaml
from cryptography.fernet import Fernet

from dlp.auth import OidcVerifier
from dlp.config import ConfigError, OidcConfig, Settings
from dlp.db import Database
from dlp.models import Channel
from dlp.rbac import token_hash
from dlp.service import DlpService
from dlp.store import Store

from conftest import POLICY, ROOT, principal
from mock_idp import MockIdP

ROLE_MAP = {"dlp-analyst": ["analyst"], "dlp-admin": ["admin"], "dlp-investigator": ["investigator"]}


# ---------------------------------------------------------------------------- configuration
PROD = {"DLP_ENV": "production", "DLP_DATABASE_URL": "postgresql://u:p@db:5432/dlp",
        "DLP_EVIDENCE_KEYS": Fernet.generate_key().decode(), "DLP_USERS_FILE": "/etc/dlp/users.yaml"}


def test_production_config_accepted_and_defaults():
    s = Settings.from_env(PROD)
    assert s.production and s.log_format == "json" and len(s.evidence_keys) == 1


@pytest.mark.parametrize("override,msg", [
    ({"DLP_DATABASE_URL": "sqlite:////tmp/x.db"}, "PostgreSQL URL"),
    ({"DLP_DATABASE_URL": ""}, "PostgreSQL URL"),
    ({"DLP_EVIDENCE_KEYS": ""}, "DLP_EVIDENCE_KEYS is required"),
    ({"DLP_DEV_MODE": "1"}, "DLP_DEV_MODE"),
    ({"DLP_USERS_FILE": "", "DLP_LOCAL_ACCOUNTS": "0"}, "DLP_OIDC_ISSUER"),
    ({"DLP_REQUIRE_MFA": "0"}, "DLP_REQUIRE_MFA=0 is not allowed"),
    ({"DLP_ALLOW_STATIC_HUMAN_TOKENS": "1"}, "bypasses MFA"),
    ({"DLP_OIDC_ISSUER": "https://idp.example", "DLP_OIDC_CLIENT_ID": "c", "DLP_OIDC_MFA_AMR": "",
      "DLP_OIDC_MFA_ACR": ""}, "needs DLP_OIDC_MFA_AMR"),
    ({"DLP_ENV": "staging"}, "development or production"),
    ({"DLP_OIDC_ISSUER": "http://idp.example", "DLP_OIDC_CLIENT_ID": "c"}, "https:// in production"),
    ({"DLP_OIDC_ISSUER": "https://idp.example"}, "AUDIENCE"),
    ({"DLP_OIDC_ISSUER": "https://idp.example", "DLP_OIDC_CLIENT_ID": "c", "DLP_OIDC_ROLE_MAP": "{nope"}, "not valid JSON"),
    ({"DLP_OIDC_ISSUER": "https://idp.example", "DLP_OIDC_CLIENT_ID": "c",
      "DLP_OIDC_ROLE_MAP": '{"x": ["superuser"]}'}, "unknown DLP roles"),
])
def test_production_config_rejected(override, msg):
    with pytest.raises(ConfigError, match=msg):
        Settings.from_env({**PROD, **override})


def test_key_list_parsing():
    k1, k2 = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    assert Settings.from_env({**PROD, "DLP_EVIDENCE_KEYS": f" {k1} , {k2} "}).evidence_keys == [k1.encode(), k2.encode()]


# ---------------------------------------------------------------------------- OIDC verification
@pytest.fixture(scope="module")
def idp():
    i = MockIdP()
    yield i
    i.close()


def verifier(idp, **kw):
    cfg = OidcConfig(issuer=idp.issuer, client_id="dlp-console", audience="dlp-console", role_map=ROLE_MAP, **kw)
    return OidcVerifier(cfg)


def test_valid_token_maps_roles(idp):
    p = verifier(idp).verify(idp.token(roles=["dlp-analyst", "unrelated-group"]))
    assert p.username == "sso.analyst@acme.example" and p.roles == ["analyst"] and p.channels == []


def test_keycloak_nested_roles_and_channels_claim(idp):
    v = verifier(idp, roles_claim="realm_access.roles", channels_claim="dlp_channels")
    p = v.verify(idp.token(roles=None, realm_access={"roles": ["dlp-investigator"]}, dlp_channels=["email", "cloud"]))
    assert p.roles == ["investigator"] and p.channels == ["email", "cloud"]
    bad = v.verify(idp.token(roles=None, realm_access={"roles": ["dlp-admin"]}, dlp_channels=["everything"]))
    assert bad.roles == []                                  # channel claim present but invalid -> fail closed


@pytest.mark.parametrize("case", ["expired", "wrong_aud", "wrong_iss", "tampered", "alg_none", "hs256_confusion",
                                  "no_exp", "garbage"])
def test_bad_tokens_rejected(idp, case):
    v = verifier(idp)
    if case == "expired":
        tok = idp.token(exp_in=-3600)
    elif case == "wrong_aud":
        tok = idp.token(aud="other-app")
    elif case == "wrong_iss":
        tok = idp.token(iss="https://evil.example")
    elif case == "tampered":
        h, p, s = idp.token().split(".")
        claims = json.loads(base64.urlsafe_b64decode(p + "=="))
        claims["roles"] = ["dlp-admin"]
        tok = ".".join([h, base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode(), s])
    elif case == "alg_none":
        tok = jwt.encode({"iss": idp.issuer, "aud": "dlp-console", "exp": 9999999999, "iat": 1,
                          "roles": ["dlp-admin"]}, None, algorithm="none")
    elif case == "hs256_confusion":
        pub = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(idp.keys["k1"][1]))
        from cryptography.hazmat.primitives import serialization
        pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        import hmac, hashlib  # noqa: E401 - craft the classic RS->HS key-confusion token by hand
        hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": "k1"}).encode()).rstrip(b"=")
        body = base64.urlsafe_b64encode(json.dumps({"iss": idp.issuer, "aud": "dlp-console", "exp": 9999999999,
                                                    "iat": 1, "roles": ["dlp-admin"]}).encode()).rstrip(b"=")
        sig = base64.urlsafe_b64encode(hmac.new(pem, hdr + b"." + body, hashlib.sha256).digest()).rstrip(b"=")
        tok = b".".join([hdr, body, sig]).decode()
    elif case == "no_exp":
        tok = idp.token(exp=None)
    else:
        tok = "a.b.c"
    assert v.verify(tok) is None


def test_idp_key_rotation_picked_up(idp):
    v = verifier(idp)
    assert v.verify(idp.token()) is not None
    idp.add_key("k2")
    assert v.verify(idp.token(kid="k2")) is not None       # unknown kid -> JWKS refetched
    idp.add_key("k3")
    assert v.verify(idp.token(kid="k3")) is None           # second refetch within 60 s is rate-limited
    v._last_refresh -= 61
    assert v.verify(idp.token(kid="k3")) is not None


# ---------------------------------------------------------------------------- app with OIDC + static tokens
@pytest.fixture
def sso_app(db, tmp_path, monkeypatch, idp):
    from dlp import app as appmod
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    users = tmp_path / "users.yaml"
    users.write_text(yaml.safe_dump({"users": {"svc": {"roles": ["ingest_service"], "token_sha256": token_hash("tok-svc")}}}))
    s = Settings.from_env({"DLP_OIDC_ISSUER": idp.issuer, "DLP_OIDC_CLIENT_ID": "dlp-console",
                           "DLP_OIDC_ROLE_MAP": json.dumps(ROLE_MAP), "DLP_USERS_FILE": str(users),
                           "DLP_DATA_DIR": str(tmp_path / "d"), "DLP_HSTS": "1", "DLP_TRUSTED_PROXY_HOPS": "1"})
    return appmod.create_app("ignored://", settings=s).test_client()


def test_api_with_sso_token(sso_app, idp):
    hdr = {"Authorization": f"Bearer {idp.token()}"}
    me = sso_app.get("/api/me", headers=hdr).json
    assert me["username"] == "sso.analyst@acme.example" and me["roles"] == ["analyst"]
    assert sso_app.get("/api/incidents", headers=hdr).status_code == 200
    assert sso_app.get("/api/audit", headers=hdr).status_code == 403
    nobody = {"Authorization": f"Bearer {idp.token(roles=['marketing'])}"}
    assert sso_app.get("/api/incidents", headers=nobody).status_code == 403          # authenticated, no DLP role
    assert sso_app.get("/api/incidents", headers={"Authorization": f"Bearer {idp.token(aud='x')}"}).status_code == 401
    assert sso_app.post("/api/ingest/network", headers={"Authorization": "Bearer tok-svc"}, data="").status_code == 200


def test_auth_config_csp_hsts_and_proxy(sso_app, idp):
    cfg = sso_app.get("/api/auth/config").json
    assert cfg["static_tokens"] is False and cfg["oidc"]["token_endpoint"] == idp.issuer + "/token"
    assert cfg["oidc"]["client_id"] == "dlp-console" and "openid" in cfg["oidc"]["scope"]
    r = sso_app.get("/", headers={"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"})
    assert f"connect-src 'self' {idp.issuer}" in r.headers["Content-Security-Policy"]
    assert r.headers["Strict-Transport-Security"].startswith("max-age=31536000")
    sso_app.get("/api/incidents", headers={"X-Forwarded-For": "198.51.100.7"})       # 401 -> audited with client IP
    admin = {"Authorization": f"Bearer {idp.token(roles=['dlp-admin'])}"}
    denied = sso_app.get("/api/audit?action=access.denied", headers=admin).json["entries"]
    assert any(e["detail"]["ip"] == "198.51.100.7" for e in denied)


def test_idp_down_at_startup_static_tokens_still_work(db, tmp_path, monkeypatch):
    from dlp import app as appmod
    monkeypatch.setenv("DLP_PYTEST_STATIC_TOKENS", "1")
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    users = tmp_path / "users.yaml"
    users.write_text(yaml.safe_dump({"users": {"ops": {"roles": ["admin"], "token_sha256": token_hash("tok-ops")}}}))
    s = Settings.from_env({"DLP_OIDC_ISSUER": "http://127.0.0.1:9", "DLP_OIDC_CLIENT_ID": "c",
                           "DLP_USERS_FILE": str(users), "DLP_DATA_DIR": str(tmp_path / "d"), "DLP_DEV_MODE": "1",
                           "DLP_PYTEST_STATIC_TOKENS": "1"})
    c = appmod.create_app("ignored://", settings=s).test_client()
    assert c.get("/api/auth/config").status_code == 503
    assert c.get("/api/me", headers={"Authorization": "Bearer tok-ops"}).status_code == 200
    assert c.get("/api/me", headers={"Authorization": "Bearer x.y.z"}).status_code == 401


# ---------------------------------------------------------------------------- probes
def test_probes(client, app, monkeypatch):
    from dlp.siem.forwarder import shutdown_all

    shutdown_all()
    assert client.get("/healthz").json == {"status": "ok"}
    assert client.get("/readyz").json == {"status": "ready"}
    db = app.config["DB"]

    def boom(*a, **k):
        raise RuntimeError("db down")
    monkeypatch.setattr(db, "execute", boom)
    r = client.get("/readyz")
    assert r.status_code == 503 and r.json == {"status": "unavailable"}               # no internals leaked
    assert client.get("/healthz").status_code == 200                                  # liveness unaffected


# ---------------------------------------------------------------------------- multi-replica
def replica(url: str, key: bytes, shared_db: Database | None = None) -> DlpService:
    s = DlpService(Store(shared_db or Database(url), key), ROOT / "policies", ROOT / "fixtures")
    s.bootstrap_policy(POLICY)
    return s


def test_connector_state_and_buffer_shared_between_replicas(db, svc):
    key = svc.store._fernet._fernets[0]._signing_key + svc.store._fernet._fernets[0]._encryption_key
    other = replica(db.url, base64.urlsafe_b64encode(key), shared_db=db)
    svc.set_connector_available(Channel.CLOUD, False, principal("sam"), "maintenance")
    from test_cloud_channel import lines
    out = other.ingest(Channel.CLOUD, lines({"C-009"}), principal("svc"))             # replica B sees A's state
    assert out["status"] == "buffered"
    assert other.health()["connectors"][3]["available"] is False
    r = svc.set_connector_available(Channel.CLOUD, True, principal("sam"))            # A replays B's buffer
    assert r["replayed"] == {"batches": 1, "incidents": 1}
    assert other.ingest(Channel.CLOUD, lines({"C-010"}), principal("svc"))["status"] == "ok"

def test_concurrent_replay_processes_each_batch_once(db, svc):
    from test_cloud_channel import ev
    svc.set_connector_available(Channel.CLOUD, False, principal("sam"), "x")
    for i in range(30):
        svc.ingest(Channel.CLOUD, ev(id=f"R-{i}", source="s3", operation="exposure_change", bucket=f"acme-{i}",
                                     public=True), principal("svc"))
    svc.store.set_connector_state("cloud-apis", "cloud", True, "", "test")
    key = svc.store._fernet._fernets[0]._signing_key + svc.store._fernet._fernets[0]._encryption_key
    workers = [replica(db.url, base64.urlsafe_b64encode(key), shared_db=db) for _ in range(3)]
    results, errors = [], []

    def run(w):
        try:
            results.append(w.replay(Channel.CLOUD))
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    ts = [threading.Thread(target=run, args=(w,)) for w in workers]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errors == []
    assert sum(r["batches"] for r in results) == 30                                   # no batch processed twice
    assert svc.store.buffer_depth() == {}
    n = svc.store.db.execute("SELECT COUNT(*) AS n FROM incidents WHERE channel = 'cloud'")[0]["n"]
    assert int(n) == 30

def test_concurrent_schema_install_and_audit_appends(db):
    if db.dialect != "postgresql":
        pytest.skip("cross-process locking is a PostgreSQL concern (SQLite has a single writer)")
    db.reset()
    errors = []
    stores = []

    def boot():
        try:
            stores.append(Store(db, Fernet.generate_key()))
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    ts = [threading.Thread(target=boot) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errors == [] and len(stores) == 4

    def append(s, who):
        for i in range(40):
            s.audit(who, "test.append", str(i))
    ts = [threading.Thread(target=append, args=(s, f"replica-{n}")) for n, s in enumerate(stores)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    ok, bad, checked = stores[0].verify_audit_chain()
    assert ok and checked == 160

# ---------------------------------------------------------------------------- key rotation
def test_evidence_key_rotation(db, svc):
    from test_cloud_channel import lines
    iid = svc.ingest(Channel.CLOUD, lines({"C-010"}), principal("svc"))["incidents"][0]
    old = svc.store._fernet._fernets[0]
    k1 = base64.urlsafe_b64encode(old._signing_key + old._encryption_key)
    k2 = Fernet.generate_key()
    both = Store(db, [k2, k1])
    assert "411111******1111" in json.dumps(both.reveal(iid))
    assert both.rotate_evidence() >= 1
    assert "411111******1111" in json.dumps(Store(db, [k2]).reveal(iid))              # new key alone works
    with pytest.raises(RuntimeError):
        Store(db, [k1]).reveal(iid)                                                    # old key retired


# ---------------------------------------------------------------------------- CLI
def test_cli(tmp_path, monkeypatch, capsys):
    from dlp import cli
    url = f"sqlite:///{tmp_path / 'cli.sqlite3'}"
    monkeypatch.setenv("DLP_DATABASE_URL", url)
    monkeypatch.setenv("DLP_EVIDENCE_KEYS", Fernet.generate_key().decode())
    monkeypatch.setenv("DLP_DATA_DIR", str(tmp_path))
    assert cli.main(["gen-key"]) == 0
    Fernet(capsys.readouterr().out.strip().encode())                                    # valid Fernet key
    assert cli.main(["hash-token", "abc"]) == 0 and capsys.readouterr().out.strip() == token_hash("abc")
    assert cli.main(["migrate"]) == 0 and json.loads(capsys.readouterr().out)["active_policy"] == 1
    assert cli.main(["migrate"]) == 0 and json.loads(capsys.readouterr().out)["active_policy"] == 1   # idempotent
    assert cli.main(["purge"]) == 0 and json.loads(capsys.readouterr().out) == {"purged": 0}
    assert cli.main(["replay", "cloud"]) == 0 and json.loads(capsys.readouterr().out) == {"batches": 0, "incidents": 0}
    assert cli.main(["verify-audit"]) == 0
    capsys.readouterr()
    d = Database(url)
    d.execute("DROP TRIGGER trg_audit_no_update")
    d.execute("UPDATE audit_log SET actor = 'mallory' WHERE seq = 1")
    d.close()
    assert cli.main(["verify-audit"]) == 1
    assert cli.main(["bogus"]) == 2


# ---------------------------------------------------------------------------- v3 -> v4 migration (cloud channel)
def test_migration_adds_cloud_channel_and_keeps_data(db, svc):
    from test_channels import lines as net_lines
    iid = svc.ingest(Channel.NETWORK, net_lines("network_events.jsonl", {"N-001"}), principal("svc"))["incidents"][0]
    svc.store.comment(iid, "ana", "keep me")
    if db.dialect == "postgresql":
        db.execute("ALTER TABLE incidents DROP CONSTRAINT incidents_channel_check")
        db.execute("ALTER TABLE incidents ADD CONSTRAINT incidents_channel_check CHECK (channel IN ('network','email','endpoint'))")
    else:
        ddl = db.execute("SELECT sql FROM sqlite_master WHERE name = 'incidents'")[0]["sql"]
        db._sqlite.execute("PRAGMA writable_schema = ON")                   # recreate a v3-style CHECK
        db._sqlite.execute("UPDATE sqlite_master SET sql = ? WHERE name = 'incidents'",
                           (ddl.replace(",'cloud'", ""),))
        db._sqlite.execute("PRAGMA writable_schema = OFF")
        db.close()
        db = Database(db.url)
    with pytest.raises(Exception):
        db.execute("INSERT INTO incidents (dedup_key, created_at, event_ts, channel, source, event_type, severity, "
                   "desired_action, effective_action, mode, visibility, rules, summary, notes, retention_until, "
                   "updated_at) VALUES ('x','t','t','cloud','s','e','low','alert','alert','monitor','content','[]','{}','[]','t','t')")
    store = Store(db, svc.store._fernet._fernets[0]._signing_key and [base64.urlsafe_b64encode(
        svc.store._fernet._fernets[0]._signing_key + svc.store._fernet._fernets[0]._encryption_key)])
    s2 = DlpService(store, ROOT / "policies", ROOT / "fixtures")
    from test_cloud_channel import lines
    assert s2.ingest(Channel.CLOUD, lines({"C-009"}), principal("svc"))["incidents"]   # cloud accepted now
    inc = store.get(iid)
    assert inc and inc["comments"][0]["body"] == "keep me"                            # data + FK preserved
    assert "411111******1111" in json.dumps(store.reveal(iid))
    if db.dialect == "sqlite":
        assert not db.execute("SELECT name FROM sqlite_master WHERE name = 'incidents_pre_v4'")
        assert {r["name"] for r in db.execute("PRAGMA index_list(incidents)")} >= {"ix_inc_filter", "ix_inc_event_ts"}
        store.purge_expired(__import__("datetime").datetime(2100, 1, 1, tzinfo=__import__("datetime").timezone.utc))
        assert db.execute("SELECT COUNT(*) AS n FROM comments")[0]["n"] == 0            # cascade still wired
