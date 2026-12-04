"""Policy validation, scoping, exceptions, modes and failure behaviour."""
import datetime as dt

import pytest
import yaml

from dlp.models import Action, Channel, ContentPart, DlpEvent
from dlp.policy import Engine, Policy, PolicyError, PolicyService

from conftest import POLICY, ROOT


def raw():
    return yaml.safe_load(POLICY.read_text())


def load(d):
    return Policy.from_dict(d, ROOT / "policies")


def ev(channel=Channel.EMAIL, text="card 4111 1111 1111 1111", dest="x@outside.example", user="bob@acme.example",
       groups=("engineering",), ts="2026-11-20T10:00:00Z"):
    return DlpEvent(channel, "test", "outbound_mail", ts, user, list(groups), None, dest, [dest], None,
                    [ContentPart("body", text, len(text))], native_id=f"t-{text}-{dest}-{ts}")


@pytest.mark.parametrize("mutate,msg", [
    (lambda d: d["exceptions"][0].pop("owner"), "'owner' is required"),
    (lambda d: d["exceptions"][0].update(justification="short"), "justification too short"),
    (lambda d: d["exceptions"][0].update(expires="2027-06-01T00:00:00Z"), "longer than 90 days"),
    (lambda d: d["exceptions"][0].update(rule="R-NOPE"), "unknown rule"),
    (lambda d: d["rules"][0]["when"].update(identifiers=["nope"]), "unknown identifier"),
    (lambda d: d["channels"]["email"].update(mode="block-everything"), "mode must be"),
    (lambda d: d["rules"].append(dict(d["rules"][0])), "duplicate rule id"),
    (lambda d: d["rules"][0]["scope"].update(bogus=1), "unknown scope keys"),
])
def test_validation_rejects_bad_policy(mutate, msg):
    d = raw()
    mutate(d)
    with pytest.raises(PolicyError, match=msg):
        load(d)


def test_monitor_mode_never_blocks():
    d = Engine(load(raw())).evaluate(ev())
    assert d.action == Action.BLOCK and d.effective_action == Action.ALERT and d.mode == "monitor"
    assert any("would block" in n for n in d.notes)


def test_enforce_mode_applies_action_and_capability_downgrade():
    d = raw()
    d["channels"]["email"]["mode"] = "enforce"
    d["channels"]["network"]["mode"] = "enforce"
    pol = load(d)
    assert Engine(pol).evaluate(ev()).effective_action == Action.BLOCK
    # quarantine is not available on the network channel -> strongest supported action <= quarantine
    six = "\n".join(["219-09-9999", "078-05-1120", "123-45-6789", "900101-14-5678", "35202-1234567-1"])
    net = ev(Channel.NETWORK, six, "leads.example")
    out = Engine(pol).evaluate(net)
    assert out.action == Action.QUARANTINE and out.effective_action == Action.ENCRYPT
    assert any("not supported on network" in n for n in out.notes)


def test_internal_destination_not_matched():
    d = Engine(load(raw())).evaluate(ev(dest="frank@acme.example"))
    # R-PCI-001 (external only) does not match; PCI DSS 4.2.2 rule R-PCI-021 covers internal email deliberately
    assert [m["id"] for m in d.matched_rules] == ["R-PCI-021"]
    assert not Engine(load(raw())).evaluate(ev(Channel.NETWORK, dest="sharepoint.acme.example")).is_incident


def test_exception_scope_and_expiry():
    pol = load(raw())
    iban = "GB82 WEST 1234 5698 7654 32"
    fin = ev(text=iban, dest="ops@partnerbank.example", user="alice@acme.example", groups=["finance"])
    d = Engine(pol).evaluate(fin)
    assert not d.is_incident and d.exceptions_applied == ["EX-001"]
    # same transfer after the exception expires
    late = ev(text=iban, dest="ops@partnerbank.example", user="alice@acme.example", groups=["finance"],
              ts="2027-01-05T00:00:00Z")
    assert [m["id"] for m in Engine(pol).evaluate(late).matched_rules] == ["R-FIN-004"]
    # wrong group -> not covered
    eng = ev(text=iban, dest="ops@partnerbank.example")
    assert [m["id"] for m in Engine(pol).evaluate(eng).matched_rules] == ["R-FIN-004"]


def test_policy_service_last_known_good_then_fail_modes():
    pol = load(raw())
    calls = {"ok": True}

    def loader():
        if not calls["ok"]:
            raise RuntimeError("store down")
        return pol
    ps = PolicyService(loader)
    assert ps.evaluate(ev()).is_incident
    calls["ok"] = False
    d = ps.evaluate(ev())
    assert d.is_incident and any("last-known-good" in n for n in d.notes)

    from dlp.policy import ChannelSettings
    cold_open = PolicyService(loader, {c: ChannelSettings("enforce", "fail_open") for c in Channel})
    d = cold_open.evaluate(ev())
    assert d.effective_action == Action.ALLOW and d.matched_rules[0]["id"] == "SYS-POLICY-UNAVAILABLE"
    cold_closed = PolicyService(loader, {c: ChannelSettings("enforce", "fail_closed") for c in Channel})
    assert cold_closed.evaluate(ev()).effective_action == Action.BLOCK
    cold_monitor = PolicyService(loader, {c: ChannelSettings("monitor", "fail_closed") for c in Channel})
    assert cold_monitor.evaluate(ev()).effective_action == Action.ALLOW   # monitor never blocks


def test_user_group_and_device_allowlist_ignore_case():
    pol = Policy.from_file(POLICY)
    dev = {"vid": "0781", "pid": "5581", "serial": "FIN-BKP-7"}
    assert pol.org.device_approved(dev, "Alice@Acme.Example")
    assert not pol.org.device_approved(dev, "carol@acme.example")
    assert not pol.org.device_approved({**dev, "serial": "fin-bkp-7"}, "alice@acme.example")
    assert pol.org.is_internal("bob@ACME.example")
    pol.org.internal_domains = ["ACME.example"]
    assert pol.org.is_internal("bob@acme.example")
    d = raw()
    rule = next(r for r in d["rules"] if r["id"] == "R-CRED-005")
    rule["scope"] = {"users": ["Bob@acme.example"], "exclude_groups": ["Engineering"]}
    d["rules"] = [rule]
    d["exceptions"] = []
    scoped = load(d)
    secret = "password = 'S3cr3t!Value#2026'"
    assert Engine(scoped).evaluate(ev(user="bob@acme.example", groups=("sales",), text=secret)).matched_rules
    assert Engine(scoped).evaluate(ev(user="BOB@acme.example", groups=("engineering",), text=secret)).matched_rules == []
    assert Engine(scoped).evaluate(ev(user="carol@acme.example", groups=("sales",), text=secret)).matched_rules == []
