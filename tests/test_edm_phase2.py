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
    Policy.from_dict(raw, tmp_path / "policies")