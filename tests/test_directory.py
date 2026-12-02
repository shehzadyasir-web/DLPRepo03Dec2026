"""File-based JSON + SCIM directory loader. Synthetic dumps only; no live IdP."""
from __future__ import annotations

import json

import pytest
from cryptography.fernet import Fernet

from dlp.accounts import AccountService
from dlp.config import ConfigError, Settings
from dlp.idfile import DirectoryFileError, apply_to_accounts, groups_for, load_identity_data, load_identity_files
from dlp.models import Channel
from dlp.rbac import HUMAN_ROLES

from conftest import ROOT, auth

FX = ROOT / "fixtures" / "identity"
WEB = ROOT / "dlp" / "web"

SCIM_USER = {
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "id": "u-1",
    "userName": "Alice@acme.example",
    "active": True,
    "emails": [{"value": "alice@acme.example", "primary": True}],
    "groups": [{"value": "g-fin", "display": "finance"}],
}
SCIM_GROUP = {
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
    "id": "g-fin",
    "displayName": "finance",
    "members": [{"value": "u-1", "type": "User"}],
}
SCIM_LIST = {
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
    "totalResults": 2,
    "Resources": [SCIM_USER, SCIM_GROUP],
}


def test_json_fixture_loads_existing_subjects():
    d = load_identity_files(FX / "directory.json")
    assert d.summary()["source"] == "file" and d.summary()["live_sync"] is False
    assert d.summary()["kind"] == "json"
    pol = d.as_policy_directory()
    assert pol["alice@acme.example"]["groups"] == ["finance"]
    assert set(pol["carol@acme.example"]["groups"]) == {"hr", "hr-payroll"}
    assert "dave@acme.example" in pol


def test_scim_fixture_matches_json_policy_groups():
    js = load_identity_files(FX / "directory.json")
    sc = load_identity_files(None, FX / "scim.json")
    assert sc.summary()["kind"] == "scim" and sc.summary()["live_sync"] is False
    assert js.as_policy_directory() == sc.as_policy_directory()


def test_scim_list_response_resolves_group_ids():
    d = load_identity_data(scim_data=SCIM_LIST)
    assert d.as_policy_directory()["alice@acme.example"]["groups"] == ["finance"]
    assert d.groups["finance"] == ["alice@acme.example"]
    assert d.subjects[0].source == "scim"
    assert d.subjects[0].external_id == "u-1"


def test_json_and_scim_merge_unions_groups():
    d = load_identity_data(
        json_data={"alice@acme.example": {"groups": ["finance"]}},
        scim_data={"Resources": [{
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": "alice@acme.example",
            "groups": [{"display": "dlp-analysts"}],
        }, {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": "new.hire@acme.example",
            "groups": [{"display": "engineering"}],
        }]})
    alice = next(s for s in d.subjects if s.username == "alice@acme.example")
    assert alice.source == "json+scim"
    assert set(alice.groups) == {"finance", "dlp-analysts"}
    assert "new.hire@acme.example" in d.as_policy_directory()


def test_inactive_scim_user_omitted_from_policy_lookup():
    d = load_identity_data(scim_data={
        "Resources": [
            {"userName": "gone@acme.example", "active": False, "groups": [{"display": "finance"}]},
            {"userName": "stay@acme.example", "active": True, "groups": [{"display": "finance"}]},
        ]})
    pol = d.as_policy_directory()
    assert "gone@acme.example" not in pol
    assert pol["stay@acme.example"]["groups"] == ["finance"]
    gone = next(s for s in d.subjects if s.username == "gone@acme.example")
    assert gone.active is False


def test_role_map_onto_existing_rbac_roles():
    d = load_identity_data(
        json_data={"alice@acme.example": {"groups": ["dlp-analysts", "finance"]}},
        role_map={"dlp-analysts": ["analyst"], "finance": ["viewer"]})
    alice = d.subjects[0]
    assert set(alice.roles) <= HUMAN_ROLES
    assert set(alice.roles) == {"analyst", "viewer"}


def test_direct_json_roles_must_be_human_rbac():
    d = load_identity_data(json_data={"sam@acme.example": {"groups": [], "roles": ["admin"]}})
    assert d.subjects[0].roles == ["admin"]
    with pytest.raises(DirectoryFileError, match="unknown DLP roles"):
        load_identity_data(json_data={"x": {"roles": ["superuser"]}})
    with pytest.raises(DirectoryFileError, match="service roles"):
        load_identity_data(json_data={"x": {"roles": ["ingest_service"]}})
    with pytest.raises(DirectoryFileError, match="unknown DLP roles"):
        load_identity_data(json_data={"x": {"groups": ["g"]}}, role_map={"g": ["not-a-role"]})
    with pytest.raises(DirectoryFileError, match="service roles"):
        load_identity_data(json_data={"x": {"groups": ["g"]}}, role_map={"g": ["ingest_service"]})


def test_casefold_lookup_and_groups_for():
    d = load_identity_data(json_data={"Alice@acme.example": {"groups": ["Finance"]}})
    pol = d.as_policy_directory()
    assert groups_for(pol, "ALICE@acme.example") == ["Finance"]
    assert groups_for(pol, None) == []


def test_malformed_json_and_missing_files(tmp_path):
    bad = tmp_path / "nope.json"
    bad.write_text("{not json")
    with pytest.raises(DirectoryFileError, match="not valid JSON"):
        load_identity_files(bad)
    empty = load_identity_files(tmp_path / "missing.json", tmp_path / "missing-scim.json")
    assert empty.subjects == [] and empty.summary()["kind"] == "empty"


def test_apply_updates_matching_console_users_only(store):
    acc = AccountService(store)
    acc.create_user("alice@acme.example", ["viewer"], [], "sam")
    acc.create_user("other@acme.example", ["analyst"], [], "sam")
    d = load_identity_data(
        json_data={"alice@acme.example": {"groups": ["dlp-analysts"]},
                   "ghost@acme.example": {"groups": ["dlp-analysts"]},
                   "idle@acme.example": {"groups": ["dlp-analysts"], "active": False}},
        role_map={"dlp-analysts": ["analyst"]})
    with pytest.raises(ValueError, match="reason"):
        apply_to_accounts(d, acc, "sam", "short")
    out = apply_to_accounts(d, acc, "sam", "align console roles with the file dump")
    assert out["live_sync"] is False and out["source"] == "file"
    assert out["updated"][0]["username"] == "alice@acme.example"
    assert out["updated"][0]["roles"] == ["analyst"]
    assert "ghost@acme.example" in out["unmatched"]
    assert any(s["username"] == "idle@acme.example" for s in out["skipped"])
    users = {u["username"]: u for u in acc.list_users()}
    assert users["alice@acme.example"]["roles"] == ["analyst"]
    assert users["other@acme.example"]["roles"] == ["analyst"]  # untouched
    assert "ghost@acme.example" not in users
    acts = {e["action"] for e in store.audit_entries(50)}
    assert "user.roles" in acts and "directory.apply" in acts
    again = apply_to_accounts(d, acc, "sam", "second apply is a no-op for matching roles")
    assert again["updated"] == [] and again["unchanged"][0]["username"] == "alice@acme.example"


def test_email_connector_uses_loaded_directory(svc, P):
    """Existing fixture path still stamps finance on alice (policy groups, not a second identity)."""
    from dlp.connectors.email import EmailConnector
    conn = svc.connectors[Channel.EMAIL]
    assert isinstance(conn, EmailConnector)
    assert "finance" in conn.directory["alice@acme.example"]["groups"]


def test_directory_api_is_file_not_sync(client):
    r = client.get("/api/directory", headers=auth("sam"))
    assert r.status_code == 200
    body = r.json
    assert body["source"] == "file" and body["live_sync"] is False
    assert body["kind"] in ("json", "json+scim")
    assert "alice@acme.example" in {s["username"] for s in body["subjects"]}
    assert client.get("/api/directory", headers=auth("ana")).status_code == 403
    assert client.get("/api/directory").status_code == 401


def test_directory_apply_api(client, app):
    from dlp.idfile import load_identity_data
    app.config["SVC"].identity = load_identity_data(
        json_data={"alice@acme.example": {"groups": ["dlp-analysts"]}},
        role_map={"dlp-analysts": ["analyst"]})
    created = client.post("/api/admin/users", headers=auth("sam"),
                          json={"username": "alice@acme.example", "roles": ["viewer"]})
    assert created.status_code == 201
    short = client.post("/api/directory/apply", headers=auth("sam"), json={"reason": "nope"})
    assert short.status_code == 400
    assert client.post("/api/directory/apply", headers=auth("ana"),
                       json={"reason": "analyst must not apply directory roles"}).status_code == 403
    ok = client.post("/api/directory/apply", headers=auth("sam"),
                     json={"reason": "align alice with the synthetic file dump"})
    assert ok.status_code == 200 and ok.json["live_sync"] is False
    users = {u["username"]: u for u in client.get("/api/admin/users", headers=auth("sam")).json["users"]}
    assert users["alice@acme.example"]["roles"] == ["analyst"]
    acts = {e["action"] for e in app.config["STORE"].audit_entries(200)}
    assert "directory.apply" in acts and "user.roles" in acts


def test_directory_apply_needs_step_up(client, app):
    from test_mfa import Flow, _age, ago
    from dlp.idfile import load_identity_data
    app.config["SVC"].identity = load_identity_data(
        json_data={"alice@acme.example": {"groups": ["dlp-analysts"]}},
        role_map={"dlp-analysts": ["analyst"]})
    flow = Flow(client, app)
    sess, _, _secret = flow.enroll("root@acme.example", roles=("admin",))
    hdr = {"Authorization": f"Bearer {sess}"}
    _age(app, sess, mfa_at=ago(hours=1))
    r = client.post("/api/directory/apply", headers=hdr, json={"reason": "stale mfa must not apply roles"})
    assert r.status_code == 401 and r.json["error"] == "step_up_required"


def test_cli_load_directory(tmp_path, capsys, monkeypatch):
    from cryptography.fernet import Fernet
    from dlp import cli
    dump = tmp_path / "dir.json"
    dump.write_text(json.dumps({"pat@acme.example": {"groups": ["dlp-authors"], "roles": ["policy_author"]}}))
    assert cli.main(["load-directory", "--json", str(dump)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["source"] == "file" and out["live_sync"] is False
    assert out["subjects"][0]["username"] == "pat@acme.example"
    monkeypatch.setenv("DLP_DATABASE_URL", f"sqlite:///{tmp_path / 'u.sqlite3'}")
    monkeypatch.setenv("DLP_EVIDENCE_KEYS", Fernet.generate_key().decode())
    monkeypatch.setenv("DLP_DATA_DIR", str(tmp_path))
    assert cli.main(["create-user", "pat@acme.example", "viewer"]) == 0
    capsys.readouterr()
    assert cli.main(["load-directory", "--json", str(dump), "--apply"]) == 2
    assert "reason" in capsys.readouterr().err
    assert cli.main(["load-directory", "--json", str(dump), "--apply",
                     "--reason", "align pat with the synthetic file dump"]) == 0
    applied = json.loads(capsys.readouterr().out)
    assert applied["live_sync"] is False and applied["updated"][0]["username"] == "pat@acme.example"


def test_config_rejects_bad_directory_role_map():
    prod = {"DLP_ENV": "production", "DLP_DATABASE_URL": "postgresql://x",
            "DLP_EVIDENCE_KEYS": Fernet.generate_key().decode(), "DLP_LOCAL_ACCOUNTS": "1"}
    with pytest.raises(ConfigError, match="not valid JSON"):
        Settings.from_env({**prod, "DLP_DIRECTORY_ROLE_MAP": "{nope"})
    with pytest.raises(ConfigError, match="unknown DLP roles"):
        Settings.from_env({**prod, "DLP_DIRECTORY_ROLE_MAP": '{"g": ["superuser"]}'})
    with pytest.raises(ConfigError, match="service roles"):
        Settings.from_env({**prod, "DLP_DIRECTORY_ROLE_MAP": '{"g": ["ingest_service"]}'})
    s = Settings.from_env({**prod, "DLP_DIRECTORY_ROLE_MAP": '{"dlp-analysts": ["analyst"]}'})
    assert s.directory_role_map == {"dlp-analysts": ["analyst"]}


def test_console_copy_names_file_not_live_sync():
    html = (WEB / "index.html").read_text()
    js = (WEB / "app.js").read_text()
    blob = html + js
    assert "not live directory sync" in blob.lower() or "not</strong> live directory sync" in blob.lower()
    assert "JSON" in html and "SCIM" in html
    assert "not live Entra ID" in html
    assert "file dump" in js
    # must not advertise a live connector
    assert "live directory sync" in blob.lower()
    assert blob.lower().count("not live") >= 2


def test_feature_matrix_status_is_verified_file():
    text = (ROOT / "docs" / "FEATURE-MATRIX.md").read_text()
    assert "**Verified (file)**" in text
    assert "directory sync" not in text.split("File directory")[1].split("\n")[0].lower()
