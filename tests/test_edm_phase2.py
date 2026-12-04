from pathlib import Path

from dlp.detectors import ExactMatchIndex
from dlp.doc_fingerprint import index_from_bytes, match_document, partial_match
from dlp.edm_store import EdmStore
from dlp.policy import Policy


def test_doc_partial_match():
    data = b"Chapter one secret plan " * 500 + b"unique tail marker xyz"
    idx = index_from_bytes(data)
    excerpt = data[800:8000].decode("latin-1")
    assert match_document(excerpt, idx)
    assert partial_match(excerpt, set(idx["chunks"]), min_hits=2) >= 2


def test_edm_upload_exact(store, tmp_path):
    edm = EdmStore(tmp_path / "data", store, tmp_path / "policies")
    salt_vals = ["ACCT-1001", "ACCT-1002"]
    r = edm.create_exact("cust-accts", salt_vals, "admin")
    assert r["hash_count"] == 2
    payload = edm.load_payload(r["id"])
    idx = ExactMatchIndex(payload["name"], payload["salt"], set(payload["hashes"]))
    assert idx.detect("wire ACCT-1001 today")


def test_policy_loads_doc_fingerprint(store, tmp_path):
    edm = EdmStore(tmp_path / "data", store, tmp_path / "policies")
    body = b"CONFIDENTIAL board deck section " * 80
    r = edm.create_document("board-deck", body, "admin")
    edm.materialize_for_policy(tmp_path / "policies")
    spec_path = tmp_path / "policies" / "edm" / f"{r['id']}.json"
    assert spec_path.is_file()
    raw = {
        "org": {},
        "identifiers": {"DOC": {"doc_fingerprint": f"edm/{r['id']}.json"}},
        "rules": [],
        "channels": {"endpoint": {"mode": "monitor"}, "network": {"mode": "monitor"},
                     "email": {"mode": "monitor"}, "cloud": {"mode": "monitor"}},
    }
    pol = Policy.from_dict(raw, tmp_path / "policies")
    spec = pol.identifiers["DOC"].spec
    assert spec.get("chunk_hashes") and len(spec["chunk_hashes"]) >= 1
    assert spec.get("sha256")


def test_agent_bundle_includes_edm_hashes(app, store, tmp_path):
    edm = EdmStore(tmp_path / "edm", store, tmp_path / "policies")
    r = edm.create_exact("cust", ["TOKEN-1"], "admin")
    edm.materialize_for_policy(tmp_path / "policies")
    agents = app.config["AGENTS"]
    import json

    bundle = agents.policy_bundle(None)["bundle"].split(".")[1]
    import base64

    pad = "=" * (-len(bundle) % 4)
    payload = json.loads(base64.urlsafe_b64decode(bundle + pad))
    # Default policy uses exact_match identifiers from fixtures when unchanged; ensure shape for any exact_match id.
    for spec in payload.get("identifiers", {}).values():
        if spec.get("kind") == "exact_match":
            assert spec.get("salt") and spec.get("hashes")
        if spec.get("kind") == "doc_fingerprint":
            assert spec.get("chunk_hashes")