"""Reports: correctness against an independent oracle, date semantics, scoping, quality metrics,
exception usage, CSV export safety, access control, migrations, and moderate-scale behaviour.

Every DB-backed test runs on PostgreSQL 16 and SQLite (see conftest.BACKENDS).
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
import time
from collections import Counter

import pytest
import yaml

from dlp.models import Channel
from dlp.reports import ReportError, ReportParams, Reports
from dlp.store import incident_id, norm_ts

from conftest import POLICY, ROOT, principal

FX = ROOT / "fixtures"
DAY = "2026-11-20"
# Fixed anchor so date-only report windows do not drift when tests run on another calendar day.
REPORT_ANCHOR = dt.datetime(2026, 11, 21, 12, 0, 0, tzinfo=dt.timezone.utc)
CARD = "4111111111111111"
SERIAL = "4C530001230817"
ACTION_RANK = ["allow", "alert", "quarantine", "block"]
SEV_RANK = ["low", "medium", "high", "critical"]


# ---------------------------------------------------------------------------- oracle
def oracle() -> dict:
    """Expected report figures derived WITHOUT the engine or SQL: from expectations.json + the policy file."""
    pol = yaml.safe_load(POLICY.read_text())
    rules = {r["id"]: r for r in pol["rules"]}
    exp = json.loads((FX / "expectations.json").read_text())
    ch_of = {"N": "network", "E": "email", "D": "endpoint", "C": "cloud"}
    out = {"incidents": 0, "by_channel": Counter(), "by_severity": Counter(), "rule_counts": Counter(),
           "would": {c: Counter() for c in ch_of.values()}}
    for eid, e in exp.items():
        if not e["rules"]:
            continue
        ch = ch_of[eid[0]]
        sev = max((rules[r]["severity"] for r in e["rules"]), key=SEV_RANK.index)
        act = max((rules[r]["action"] for r in e["rules"]), key=ACTION_RANK.index)
        out["incidents"] += 1
        out["by_channel"][ch] += 1
        out["by_severity"][sev] += 1
        out["rule_counts"].update(e["rules"])
        if act in ("block", "quarantine"):
            out["would"][ch][act] += 1
    return out


def fixture_users() -> Counter:
    """Incidents per user, derived from the raw fixture files (independent of the engine and SQL)."""
    exp = json.loads((FX / "expectations.json").read_text())
    ipmap = json.loads((FX / "identity" / "ip_user_map.json").read_text())
    who = {}
    for f in ("network_events.jsonl", "endpoint_events.jsonl", "cloud_events.jsonl"):
        for line in (FX / f).read_text().splitlines():
            r = json.loads(line)
            who[r["id"]] = r.get("user") or ipmap.get(r.get("src_ip", ""), {}).get("user")
    for m in json.loads((FX / "email" / "manifest.json").read_text()):
        who[m["envelope"]["message_id"]] = m["envelope"]["sender"]
    return Counter(who[e] for e, v in exp.items() if v["rules"] and who.get(e))


@pytest.fixture
def loaded(svc, P):
    res = {}
    for ch, raw in svc.corpus():
        res[ch.value] = svc.ingest(ch, raw, P("svc"))
    return res


def rep(svc, frm=DAY, to=DAY, channels=None, allowed=None):
    return Reports(svc.store).summary(ReportParams.build(frm, to, channels, allowed, now=REPORT_ANCHOR))


# ---------------------------------------------------------------------------- correctness
def test_summary_matches_independent_oracle(svc, loaded):
    o, r = oracle(), rep(svc)
    t = r["totals"]
    assert t["incidents"] == o["incidents"] == 38              # 9 network + 8 email + 10 endpoint + 11 cloud
    assert t["by_channel"] == dict(o["by_channel"])
    assert {k: v for k, v in t["by_severity"].items() if v} == dict(o["by_severity"])
    assert {x["rule"]: x["incidents"] for x in r["top_rules"]} == dict(o["rule_counts"])
    would = r["enforcement_impact"]["would_have_been_stopped_in_monitor_mode"]
    for ch in ("network", "email", "endpoint", "cloud"):
        assert would[ch]["block"] == o["would"][ch]["block"], ch
        assert would[ch]["quarantine"] == o["would"][ch]["quarantine"], ch
    assert t["duplicate_deliveries"] == 4                     # N-001, E-001, D-004, C-001 each delivered twice
    assert t["open"] == o["incidents"] and t["closed"] == 0
    assert sum(sum(m.values()) for m in t["channel_by_severity"].values()) == o["incidents"]
    assert r["simulated_enforcement"] is True


def test_cross_section_consistency(svc, loaded):
    r = rep(svc)
    t = r["totals"]
    assert sum(t["by_channel"].values()) == sum(t["by_severity"].values()) == sum(t["by_status"].values()) == t["incidents"]
    assert sum(sum(d[c] for c in r["channels"]) for d in r["trend"]) == t["incidents"]
    assert sum(sum(v.values()) for v in r["visibility"].values()) == t["incidents"]
    for ch in r["channels"]:
        assert sum(t["channel_by_severity"][ch].values()) == t["by_channel"][ch]
    # top lists are sorted and capped
    for sec, cap in (("top_rules", 30), ("top_users", 10), ("top_destinations", 10), ("top_devices", 10)):
        ns = [x["incidents"] for x in r[sec]]
        assert ns == sorted(ns, reverse=True) and len(ns) <= cap, sec


def test_top_lists_content(svc, loaded):
    r = rep(svc)
    users = {u["key"]: u["incidents"] for u in r["top_users"]}
    assert users == dict(fixture_users())
    # E-009: To=frank@acme.example (internal), Bcc=alice.home@personal-mail.example -> headline is the external one
    dests = {d["key"] for d in r["top_destinations"]}
    assert "alice.home@personal-mail.example" in dests and "frank@acme.example" not in dests
    assert not any(d["key"].startswith(("0781:", "18d1:")) for d in r["top_destinations"])   # devices excluded
    assert {"anyone", "public"} <= dests                                     # cloud exposure destinations
    devs = {d["key"]: d["incidents"] for d in r["top_devices"]}
    assert devs["0781:5567:••••••••••0817"] == 6


def test_visibility_and_exception_usage(svc, loaded):
    r = rep(svc)
    assert r["visibility"]["network"] == {"content": 5, "metadata": 2, "uninspectable": 2}
    assert r["visibility"]["email"]["uninspectable"] == 2           # E-005 encrypted zip, E-011 PDF
    assert r["visibility"]["endpoint"]["uninspectable"] == 1        # D-009
    ex = {e["exception"]: e for e in r["exceptions"]}
    assert set(ex) == {"EX-001", "EX-003"}
    assert (ex["EX-001"]["rule"], ex["EX-001"]["transfers_allowed"], ex["EX-001"]["distinct_users"]) == ("R-FIN-004", 1, 1)
    assert ex["EX-001"]["first"].startswith("2026-11-20T10:05")
    assert (ex["EX-003"]["rule"], ex["EX-003"]["transfers_allowed"]) == ("R-CLOUD-014", 1)      # C-005


def test_exception_hits_are_idempotent_on_redelivery(svc, P):
    from test_channels import emails
    m = emails({"E-002"})
    for _ in range(3):
        svc.ingest(Channel.EMAIL, m, P("svc"))
    assert rep(svc)["exceptions"][0]["transfers_allowed"] == 1


def test_empty_range_is_all_zero(svc, loaded):
    r = rep(svc, "2026-01-01", "2026-01-31")
    assert r["totals"]["incidents"] == 0 and r["top_rules"] == [] and r["top_users"] == [] and r["exceptions"] == []
    assert r["quality"]["false_positive_rate"] is None and r["quality"]["median_hours_to_close"] is None
    assert len(r["trend"]) == 31 and all(d["network"] == d["email"] == d["endpoint"] == 0 for d in r["trend"])


# ---------------------------------------------------------------------------- date semantics
def test_trend_fills_every_day_and_buckets_in_utc(svc, P):
    # 02:00 at +05:00 on the 21st is 21:00 UTC on the 20th -> must bucket on 2026-11-20
    line = json.dumps({"source": "proxy", "id": "TZ-1", "ts": "2026-11-21T02:00:00+05:00", "src_ip": "10.0.0.21",
                       "method": "POST", "host": "files.personal-cloud.example", "body": f"{CARD}",
                       "bytes_out": 16})
    svc.ingest(Channel.NETWORK, line, P("svc"))
    r = rep(svc, "2026-11-18", "2026-11-22")
    assert [d["day"] for d in r["trend"]] == ["2026-11-18", "2026-11-19", "2026-11-20", "2026-11-21", "2026-11-22"]
    assert {d["day"]: d["network"] for d in r["trend"]}["2026-11-20"] == 1
    inc = svc.store.list_incidents()["items"][0]
    assert inc["event_ts"].startswith("2026-11-20T21:00:00")        # stored normalized to UTC


def test_range_is_half_open_and_date_only_to_is_inclusive(svc, P):
    def ev(i, ts):
        return json.dumps({"source": "proxy", "id": i, "ts": ts, "src_ip": "10.0.0.21", "method": "POST",
                           "host": "files.personal-cloud.example", "body": CARD, "bytes_out": 16})
    svc.ingest(Channel.NETWORK, "\n".join([ev("B-1", "2026-11-10T00:00:00Z"), ev("B-2", "2026-11-10T23:59:59Z"),
                                           ev("B-3", "2026-11-11T00:00:00Z")]), P("svc"))
    assert rep(svc, "2026-11-10", "2026-11-10")["totals"]["incidents"] == 2       # whole day, inclusive
    assert rep(svc, "2026-11-10T00:00:00Z", "2026-11-11T00:00:00Z")["totals"]["incidents"] == 2   # end exclusive
    assert rep(svc, "2026-11-10T00:00:01Z", "2026-11-11T00:00:01Z")["totals"]["incidents"] == 2   # B-2, B-3
    assert rep(svc, "2026-11-11", "2026-11-11")["totals"]["incidents"] == 1


@pytest.mark.parametrize("frm,to,chans,msg", [
    ("2026-11-20", "2026-11-19", None, "must be after"),
    ("2025-01-01", "2026-11-20", None, "longer than"),
    ("20-11-2026", "2026-11-20", None, "invalid date"),
    ("2026-11-20", "2026-11-20", ["fax"], "unknown channel"),
])
def test_param_validation(frm, to, chans, msg):
    with pytest.raises(ReportError, match=msg):
        ReportParams.build(frm, to, chans, None)


def test_default_range_is_last_30_days():
    now = dt.datetime(2026, 11, 25, 13, 0, tzinfo=dt.timezone.utc)
    p = ReportParams.build(None, None, None, None, now=now)
    assert p.end == dt.datetime(2026, 11, 26, tzinfo=dt.timezone.utc) and (p.end - p.start).days == 30


# ---------------------------------------------------------------------------- scoping
def test_channel_filter_and_scope_cannot_be_escalated(svc, loaded):
    assert rep(svc, channels=["email"])["totals"]["incidents"] == 8
    scoped = rep(svc, allowed=["email"])
    assert scoped["channels"] == ["email"] and scoped["totals"]["incidents"] == 8
    assert set(scoped["totals"]["by_channel"]) == {"email"}
    assert all(u["channels"] == 1 for u in scoped["top_users"])
    escalate = rep(svc, channels=["network", "endpoint"], allowed=["email"])
    assert escalate["channels"] == [] and escalate["totals"]["incidents"] == 0 and escalate["exceptions"] == []


# ---------------------------------------------------------------------------- quality metrics
def _set_times(svc, iid, created, resolved):
    svc.store.db.execute("UPDATE incidents SET created_at = ?, resolved_at = ? WHERE seq = ?",
                         (created, resolved, int(iid.split("-")[1])))


def test_false_positive_rate_and_time_to_close(svc, loaded):
    ids = [i["id"] for i in svc.store.list_incidents(limit=10)["items"]][:5]
    for iid, st in zip(ids, ["false_positive", "false_positive", "resolved", "accepted_risk", "in_progress"]):
        svc.store.update(iid, status=st, resolution="test")
    base = "2026-11-20T12:00:00+00:00"
    for iid, hrs in zip(ids[:4], [1, 3, 5, 11]):
        _set_times(svc, iid, base, norm_ts(dt.datetime.fromisoformat(base) + dt.timedelta(hours=hrs)))
    q = rep(svc)["quality"]
    assert q["closed"] == 4 and q["false_positives"] == 2 and q["false_positive_rate"] == 0.5
    assert q["mean_hours_to_close"] == 5.0 and q["median_hours_to_close"] == 4.0     # even count -> avg of 3 and 5
    _set_times(svc, ids[3], base, None)                                               # odd count now: 1,3,5
    svc.store.update(ids[3], status="open")                                           # reopen clears resolved_at
    q = rep(svc)["quality"]
    assert q["median_hours_to_close"] == 3.0 and q["mean_hours_to_close"] == 3.0 and q["closed"] == 3
    row = svc.store.db.execute("SELECT resolved_at FROM incidents WHERE seq = ?", (int(ids[3].split("-")[1]),))
    assert row[0]["resolved_at"] is None
    fp_rules = {x["rule"]: x["false_positives"] for x in rep(svc)["top_rules"]}
    assert sum(fp_rules.values()) >= 2


def test_status_change_sets_resolved_at(svc, loaded):
    iid = next(i["id"] for i in svc.store.list_incidents(limit=100)["items"] if not svc.store.get(i["id"])["checklist"])
    svc.store.update(iid, status="in_progress")
    assert svc.store.get(iid)["resolved_at"] is None
    svc.store.update(iid, status="resolved", resolution="x")
    assert svc.store.get(iid)["resolved_at"] is not None


def test_coverage_gap_overlap(svc, P, monkeypatch):
    import dlp.store as store_mod

    monkeypatch.setattr(store_mod, "utcnow", lambda: REPORT_ANCHOR.isoformat(timespec="seconds"))
    svc.set_connector_available(Channel.EMAIL, False, P("sam"), "gateway down")
    today = REPORT_ANCHOR.date().isoformat()
    r = rep(svc, today, today)
    assert [g["connector"] for g in r["coverage_gaps"]] == ["mail-gateway"]
    assert rep(svc, "2026-01-01", "2026-01-02")["coverage_gaps"] == []
    assert rep(svc, today, today, allowed=["network"])["coverage_gaps"] == []   # scoped


def test_enforce_mode_counts_applied_actions(svc, P):
    v = svc.propose_channel_mode(Channel.EMAIL, "enforce", P("paul"), "x")
    svc.test_version(v, P("paul"))
    svc.approve(v, P("priya"))
    from test_channels import emails
    svc.ingest(Channel.EMAIL, emails({"E-001", "E-005", "E-003"}), P("svc"))
    imp = rep(svc)["enforcement_impact"]
    assert imp["applied_in_enforce_mode_simulated"]["email"] == {"block": 2, "quarantine": 1, "alert": 0}
    assert imp["would_have_been_stopped_in_monitor_mode"]["email"] == {"block": 0, "quarantine": 0}


# ---------------------------------------------------------------------------- CSV
def test_incidents_csv_complete_and_batched(svc, loaded):
    p = ReportParams.build(DAY, DAY, None, None, now=REPORT_ANCHOR)
    rows = list(csv.reader(io.StringIO("".join(Reports(svc.store).incidents_csv(p)))))
    n = oracle()["incidents"]
    assert rows[0] == Reports.INCIDENT_CSV_COLS and len(rows) - 1 == n
    ids = [r[0] for r in rows[1:]]
    assert len(set(ids)) == n and ids == sorted(ids)
    batched = [r["seq"] for r in Reports(svc.store).iter_incidents(p, batch=5)]   # crosses 6 batch boundaries
    assert len(batched) == len(set(batched)) == n


def test_csv_formula_injection_neutralized(svc, P):
    evil = '=HYPERLINK("http://evil.example","x")'
    for i, user in enumerate([evil, "+cmd|' /C calc'!A0", "-2+3", "@SUM(A1)"]):
        svc.ingest(Channel.NETWORK, json.dumps(
            {"source": "proxy", "id": f"X-{i}", "ts": "2026-11-20T08:00:00Z", "user": user, "method": "POST",
             "host": "files.personal-cloud.example", "body": CARD, "bytes_out": 16}), P("svc"))
    p = ReportParams.build(DAY, DAY, None, None, now=REPORT_ANCHOR)
    rows = list(csv.reader(io.StringIO("".join(Reports(svc.store).incidents_csv(p)))))
    users = [r[5] for r in rows[1:]]
    assert len(users) == 4 and all(u.startswith("'") for u in users)
    summ = Reports(svc.store).summary_csv(Reports(svc.store).summary(p))
    for line in csv.reader(io.StringIO(summ)):
        assert not any(c[:1] in "=+-@" for c in line if c), line


def test_summary_csv_round_trips_totals(svc, loaded):
    s = rep(svc)
    rows = list(csv.reader(io.StringIO(Reports(svc.store).summary_csv(s))))
    d = {(r[0], r[1], r[2]): r[3] for r in rows[1:]}
    assert int(d[("totals", "incidents", "")]) == oracle()["incidents"]
    assert int(d[("totals", "by_channel", "endpoint")]) == 10
    assert d[("exceptions", "EX-001", "R-FIN-004")] == "1"


def test_reports_never_contain_evidence(svc, loaded):
    p = ReportParams.build(DAY, DAY, None, None, now=REPORT_ANCHOR)
    blob = json.dumps(rep(svc)) + "".join(Reports(svc.store).incidents_csv(p)) + \
        Reports(svc.store).summary_csv(rep(svc))
    for secret in (CARD, "5555555555554444", SERIAL, SERIAL.lower(), "AKIAIOSFODNN7EXAMPLE", "FIN-BKP-7",
                   "fin-bkp-7", "GB82WEST12345698765432", "219-09-9999", "BEGIN RSA PRIVATE KEY"):
        assert secret not in blob, secret


# ---------------------------------------------------------------------------- API + access control
@pytest.fixture
def api_loaded(client, H):
    assert client.post("/api/dev/load-fixtures", headers=H("sam")).status_code == 200


Q = f"from={DAY}&to={DAY}"


def test_api_access_control(client, H, api_loaded):
    assert client.get(f"/api/reports/summary?{Q}").status_code == 401
    assert client.get(f"/api/reports/summary?{Q}", headers={"Authorization": "Bearer bad"}).status_code == 401
    assert client.get(f"/api/reports/summary?{Q}", headers=H("svc")).status_code == 403
    for who in ("val", "ana", "eli", "ivy", "paul", "priya", "aud", "sam"):
        assert client.get(f"/api/reports/summary?{Q}", headers=H(who)).status_code == 200, who
    for who, code in (("val", 403), ("paul", 403), ("priya", 403), ("svc", 403), ("ana", 200), ("aud", 200),
                      ("ivy", 200), ("sam", 200)):
        assert client.get(f"/api/reports/incidents.csv?{Q}", headers=H(who)).status_code == code, who
        assert client.get(f"/api/reports/summary.csv?{Q}", headers=H(who)).status_code == code, who


def test_api_scoped_user_and_exports_audited(client, H, api_loaded):
    r = client.get(f"/api/reports/summary?{Q}&channel=network,email,endpoint", headers=H("eli")).json
    assert r["channels"] == ["email"] and r["totals"]["incidents"] == 7
    body = client.get(f"/api/reports/incidents.csv?{Q}", headers=H("eli")).get_data(as_text=True)
    rows = list(csv.reader(io.StringIO(body)))[1:]
    assert len(rows) == 7 and {r[3] for r in rows} == {"email"}
    resp = client.get(f"/api/reports/incidents.csv?{Q}", headers=H("ana"))
    assert resp.mimetype == "text/csv"
    assert 'filename="dlp-incidents-2026-11-20_to_2026-11-20.csv"' in resp.headers["Content-Disposition"]
    assert resp.headers["Cache-Control"] == "no-store"
    audit = client.get("/api/audit?action=report.export", headers=H("aud")).json["entries"]
    who = {(e["actor"], e["target"]) for e in audit}
    assert ("eli", "incidents.csv") in who and ("ana", "incidents.csv") in who
    assert audit[0]["detail"]["start"].startswith("2026-11-20")


def test_api_bad_params_return_400(client, H):
    for q in ("from=2026-11-20&to=2026-11-01", "from=junk", "from=2020-01-01&to=2026-11-20", "channel=fax"):
        r = client.get(f"/api/reports/summary?{q}", headers=H("ana"))
        assert r.status_code == 400 and "error" in r.json, q


def test_api_summary_json_matches_store(client, H, api_loaded, app):
    via_api = client.get(f"/api/reports/summary?{Q}", headers=H("ana")).json
    direct = app.config["REPORTS"].summary(ReportParams.build(DAY, DAY, None, None))
    via_api.pop("generated_at"); direct.pop("generated_at")
    assert json.loads(json.dumps(direct)) == via_api


# ---------------------------------------------------------------------------- migration + scale
def test_v1_database_is_migrated(db):
    """A database created by v1 (no resolved_at, no exception_hits) must be upgraded in place."""
    from cryptography.fernet import Fernet
    from dlp.store import Store
    if db.dialect == "sqlite":
        db.execute("CREATE TABLE incidents (seq INTEGER PRIMARY KEY AUTOINCREMENT, dedup_key TEXT NOT NULL UNIQUE, "
                   "created_at TEXT NOT NULL, event_ts TEXT NOT NULL, channel TEXT NOT NULL, source TEXT NOT NULL, "
                   "event_type TEXT NOT NULL, severity TEXT NOT NULL, user_id TEXT, destination TEXT, "
                   "desired_action TEXT NOT NULL, effective_action TEXT NOT NULL, mode TEXT NOT NULL, "
                   "simulated INTEGER NOT NULL DEFAULT 1, visibility TEXT NOT NULL, rules TEXT NOT NULL, "
                   "summary TEXT NOT NULL, notes TEXT NOT NULL, evidence_enc TEXT, policy_version INTEGER, "
                   "status TEXT NOT NULL DEFAULT 'open', assignee TEXT, resolution TEXT, "
                   "duplicate_deliveries INTEGER NOT NULL DEFAULT 0, retention_until TEXT NOT NULL, "
                   "updated_at TEXT NOT NULL)")
    else:
        Store(db, Fernet.generate_key())
        db.execute("DROP TABLE exception_hits")
        db.execute("ALTER TABLE incidents DROP COLUMN resolved_at")
    Store(db, Fernet.generate_key())
    Store(db, Fernet.generate_key())                       # idempotent second run
    cols = {r["name"] for r in db.execute("PRAGMA table_info(incidents)")} if db.dialect == "sqlite" else \
        {r["column_name"] for r in db.execute("SELECT column_name FROM information_schema.columns "
                                              "WHERE table_name = 'incidents'")}
    assert "resolved_at" in cols
    assert db.execute("SELECT COUNT(*) AS n FROM exception_hits")[0]["n"] == 0


def test_moderate_scale_correct_and_fast(svc):
    """20,000 incidents over 200 days: report totals equal raw SQL counts; summary well under 2 s."""
    db = svc.store.db
    n = 20_000
    base = dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc)
    rows = []
    for g in range(n):
        ts = norm_ts(base + dt.timedelta(minutes=14 * g + (g % 7)))
        rows.append((f"k{g}", ts, ts, ("network", "email", "endpoint")[g % 3],
                     ("low", "medium", "high", "critical")[g % 4], f"u{g % 97}@acme.example",
                     f"d{g % 50}.example", json.dumps([{"id": f"R-{g % 9}", "name": f"rule {g % 9}"}]),
                     ("open", "resolved", "false_positive")[g % 3], ts))
    for i in range(0, n, 2000):
        chunk = rows[i:i + 2000]
        db.execute("INSERT INTO incidents (dedup_key, created_at, event_ts, channel, source, event_type, severity, "
                   "user_id, destination, desired_action, effective_action, mode, simulated, visibility, rules, "
                   "summary, notes, status, retention_until, updated_at) VALUES " +
                   ",".join(["(?,?,?,?,'bench','x',?,?,?,'block','alert','monitor',?,'content',?,'{}','[]',?,"
                             "'2099-01-01T00:00:00+00:00',?)"] * len(chunk)),
                   [v for r in chunk for v in (r[0], r[1], r[2], r[3], r[4], r[5], r[6], True, r[7], r[8], r[9])])
    if db.dialect == "postgresql":
        db.execute("ANALYZE incidents")
    t = time.perf_counter()
    r = rep(svc, "2026-05-01", "2026-11-16")
    took = time.perf_counter() - t
    raw = db.execute("SELECT COUNT(*) AS n FROM incidents WHERE event_ts >= ? AND event_ts < ?",
                     ("2026-05-01T00:00:00+00:00", "2026-11-17T00:00:00+00:00"))[0]["n"]
    assert r["totals"]["incidents"] == int(raw) == n
    assert sum(x["incidents"] for x in r["top_rules"]) == n
    assert len(r["trend"]) == 200
    assert took < 2.0, f"summary took {took:.2f}s"
