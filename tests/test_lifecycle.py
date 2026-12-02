"""Policy change control: monitor default, test, two-person approval, enforcement, rollback, break-glass,
exceptions through the draft flow, retention purge."""
import datetime as dt

import pytest
import yaml

from dlp.models import Channel
from dlp.service import Forbidden, LifecycleError

from conftest import POLICY, ROOT
from test_channels import emails


def test_bootstrap_is_monitor_only_and_refuses_enforce(svc, tmp_path):
    pol, _ = svc.policy_service.current()
    assert all(s.mode == "monitor" for s in pol.channels.values())
    d = yaml.safe_load(POLICY.read_text())
    d["channels"]["email"]["mode"] = "enforce"
    f = tmp_path / "p.yaml"
    f.write_text(yaml.safe_dump(d))
    svc.store.db.execute("UPDATE policy_versions SET status = 'retired'")
    with pytest.raises(LifecycleError, match="monitor-only"):
        svc.bootstrap_policy(f)


def test_enable_enforcement_flow(svc, P):
    v = svc.propose_channel_mode(Channel.EMAIL, "enforce", P("paul"), "CHG-5000 enable email enforcement")
    with pytest.raises(LifecycleError, match="no passing dry-run"):
        svc.approve(v, P("priya"))
    test = svc.test_version(v, P("paul"))
    assert test["passed"] and test["compared_to"] == 1
    assert any(c["candidate"]["effective"] == "block" for c in test["changed_vs_active"])
    with pytest.raises(Forbidden):
        svc.approve(v, P("paul"))                       # author lacks approve permission
    svc.approve(v, P("priya"), "approved in CAB")
    res = svc.ingest(Channel.EMAIL, emails({"E-001", "E-005"}), P("svc"))
    acts = {d["native_id"]: d["effective_action"] for d in res["decisions"]}
    assert acts == {"E-001": "block", "E-005": "quarantine"}
    inc = svc.store.get(res["incidents"][0])
    assert inc["simulated"] is True and inc["mode"] == "enforce" and "[SIMULATED]" in inc["summary"]["enforcement"]
    entry = svc.store.audit_entries(action="policy.activate")[0]
    assert entry["detail"]["enforcement_enabled"] == ["email"] and entry["actor"] == "priya"


def test_two_person_rule_even_with_both_roles(svc, P):
    v = svc.propose_channel_mode(Channel.NETWORK, "enforce", P("pat"), "self-approve attempt")
    svc.test_version(v, P("pat"))
    with pytest.raises(LifecycleError, match="two-person"):
        svc.approve(v, P("pat"))


def test_stale_test_rejected(svc, P):
    v = svc.propose_channel_mode(Channel.NETWORK, "enforce", P("paul"), "x")
    svc.test_version(v, P("paul"))
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)).isoformat(timespec="seconds")
    svc.store.db.execute("UPDATE policy_tests SET ran_at = ? WHERE version = ?", (old, v))
    with pytest.raises(LifecycleError, match="older than"):
        svc.approve(v, P("priya"))


def test_failing_test_blocks_approval(svc, P):
    d = yaml.safe_load(svc.store.active_policy()["yaml"])
    d["rules"] = [r for r in d["rules"] if r["id"] != "R-PCI-001"]
    v = svc.submit_draft(yaml.safe_dump(d), P("paul"), "drop PCI rule")
    t = svc.test_version(v, P("paul"))
    assert not t["passed"] and any(f["id"] == "N-001" for f in t["failures"])
    with pytest.raises(LifecycleError, match="no passing"):
        svc.approve(v, P("priya"))


def test_invalid_draft_rejected_and_audited(svc, P):
    with pytest.raises(Exception):
        svc.submit_draft("rules: [ {id: X} ]", P("paul"), "broken")
    assert svc.store.audit_entries(action="policy.draft_rejected")


def test_rollback_and_emergency_monitor(svc, P):
    v2 = svc.propose_channel_mode(Channel.ENDPOINT, "enforce", P("paul"), "x")
    svc.test_version(v2, P("paul"))
    svc.approve(v2, P("priya"))
    v3 = svc.rollback(1, P("priya"), "false positives on courier drives")
    pol, _ = svc.policy_service.current()
    assert pol.version == v3 and pol.channels[Channel.ENDPOINT].mode == "monitor"
    with pytest.raises(LifecycleError):
        svc.rollback(999, P("priya"), "x")
    v4 = svc.propose_channel_mode(Channel.EMAIL, "enforce", P("paul"), "y")
    svc.test_version(v4, P("paul"))
    svc.approve(v4, P("priya"))
    v5 = svc.emergency_monitor(P("priya"), "mail flow incident")
    pol, _ = svc.policy_service.current()
    assert pol.version == v5 and all(s.mode == "monitor" for s in pol.channels.values())
    statuses = {r["version"]: r["status"] for r in svc.store.policy_versions()}
    assert statuses[v5] == "active" and list(statuses.values()).count("active") == 1


def test_exception_goes_through_draft_flow(svc, P):
    exc = {"id": "EX-100", "rule": "R-PCI-001", "owner": "frank@acme.example",
           "justification": "Card processor onboarding test data (CHG-6001)", "ticket": "CHG-6001",
           "starts": "2026-11-19T00:00:00Z", "expires": "2026-12-15T00:00:00Z",
           "scope": {"users": ["alice@acme.example"]}}
    v = svc.add_exception(exc, P("paul"), "EX-100")
    assert svc.store.active_policy()["version"] == 1        # not live until approved
    with pytest.raises(Exception, match="owner"):
        svc.add_exception({**exc, "id": "EX-101", "owner": ""}, P("paul"), "no owner")
    t = svc.test_version(v, P("paul"))
    assert not t["passed"]                                   # N-001/E-001 expectations now differ -> reviewer sees it
    assert {c["id"] for c in t["changed_vs_active"]} >= {"N-001", "E-001"}


def test_policy_store_outage_uses_last_known_good(svc, P):
    svc.policy_service.current()
    svc.set_policy_store_available(False, P("sam"))
    res = svc.ingest(Channel.EMAIL, emails({"E-001"}), P("svc"))
    assert res["decisions"][0]["rules"] == ["R-PCI-001", "R-PCI-021"]
    assert any("last-known-good" in n for n in res["decisions"][0]["notes"])
    assert svc.health()["policy_service"]["available"] is False


def test_retention_purge(svc, P):
    res = svc.ingest(Channel.EMAIL, emails({"E-001", "E-003"}), P("svc"))
    future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=400)
    purged = svc.store.purge_expired(future)
    assert set(purged) == set(res["incidents"])              # both high severity: 365 days
    assert svc.store.get(res["incidents"][0]) is None
