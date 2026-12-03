"""Organisation risk score, compliance rate, and daily overview snapshots (fast aggregates)."""
from __future__ import annotations

import datetime as dt
import json
import os
from dataclasses import dataclass
from typing import Any

from . import pdpa, rmit
from .db.database import Database
from .reports import ReportParams, Reports

DEFAULT_WEIGHTS: dict[str, float] = {
    "open_severity": 0.28,
    "critical_age": 0.18,
    "would_block": 0.15,
    "agents_unhealthy": 0.15,
    "mfa_gap": 0.12,
    "compliance_fail": 0.12,
}

SEV_POINTS = {"critical": 100.0, "high": 70.0, "medium": 40.0, "low": 15.0}
BANDS = ((24, "low"), (49, "medium"), (74, "high"), (100, "critical"))


def load_weights() -> dict[str, float]:
    raw = os.environ.get("DLP_RISK_WEIGHTS", "").strip()
    if not raw:
        return dict(DEFAULT_WEIGHTS)
    try:
        w = json.loads(raw)
        out = dict(DEFAULT_WEIGHTS)
        for k, v in w.items():
            if k in out and isinstance(v, (int, float)):
                out[k] = float(v)
        return out
    except json.JSONDecodeError:
        return dict(DEFAULT_WEIGHTS)


def risk_band(score: float) -> str:
    for hi, name in BANDS:
        if score <= hi:
            return name
    return "critical"


def ensure_snapshot_table(db: Database) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS overview_daily_snapshots ("
        "day TEXT PRIMARY KEY, risk_score REAL NOT NULL, risk_components_json TEXT NOT NULL DEFAULT '{}', "
        "compliance_json TEXT NOT NULL DEFAULT '{}', recorded_at TEXT NOT NULL)"
    )


def _channel_where(allowed: list[str] | None) -> tuple[str, list]:
    if not allowed:
        return "", []
    return f" AND channel IN ({','.join('?' * len(allowed))})", list(allowed)


@dataclass
class OverviewContext:
    store: Any
    accounts: Any | None
    svc: Any
    agents: Any
    pci: Any
    settings: Any


class OverviewInsights:
    def __init__(self, ctx: OverviewContext):
        self.ctx = ctx
        self.db = ctx.store.db
        ensure_snapshot_table(self.db)

    def risk_payload(self, principal, days_trend: int = 90) -> dict:
        w = load_weights()
        allowed = principal.channels or None
        components = self._risk_components(allowed)
        score = round(sum(components[k] * w[k] for k in w if k in components), 1)
        score = min(100.0, max(0.0, score))
        today = dt.datetime.now(dt.timezone.utc).date().isoformat()
        self._upsert_snapshot(today, score, components, self._compliance_frameworks(allowed, principal))
        trend = self._risk_trend(days_trend)
        delta_7 = self._delta_days(score, 7)
        kpis = self._extra_kpis(allowed)
        return {
            "score": score,
            "band": risk_band(score),
            "weights": w,
            "components": {k: round(v, 2) for k, v in components.items()},
            "delta_7d": delta_7,
            "delta_30d": self._delta_days(score, 30),
            "trend": trend,
            "top_risky_users": self._top_users(allowed),
            "top_risky_endpoints": self._top_endpoints(allowed),
            "kpis": kpis,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }

    def compliance_payload(self, principal, days_trend: int = 90) -> dict:
        allowed = principal.channels or None
        frameworks = self._compliance_frameworks(allowed, principal)
        overall = round(sum(f["pct"] for f in frameworks.values()) / max(len(frameworks), 1), 1)
        today = dt.datetime.now(dt.timezone.utc).date().isoformat()
        snap = self.db.execute("SELECT risk_score, risk_components_json FROM overview_daily_snapshots WHERE day = ?", (today,))
        risk_score = float(snap[0]["risk_score"]) if snap else 0.0
        comp_json = snap[0]["risk_components_json"] if snap else "{}"
        self._upsert_snapshot(today, risk_score, json.loads(comp_json) if comp_json else {}, frameworks)
        trend = self._compliance_trend(days_trend)
        return {
            "overall_pct": overall,
            "frameworks": frameworks,
            "trend": trend,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }

    def _risk_components(self, allowed: list[str] | None) -> dict[str, float]:
        wh, args = _channel_where(allowed)
        open_rows = self.db.execute(
            f"SELECT severity, COUNT(*) AS n FROM incidents WHERE status IN ('open','in_progress'){wh} GROUP BY severity", args)
        sev_score = 0.0
        for r in open_rows:
            sev_score += SEV_POINTS.get(r["severity"], 20.0) * int(r["n"])
        open_severity = min(100.0, sev_score / 2.0)  # ~2 critical-open ~= 100

        if self.db.dialect == "postgresql":
            age_sql = (
                f"SELECT AVG(EXTRACT(EPOCH FROM (NOW() AT TIME ZONE 'UTC' - created_at::timestamptz)) / 3600) AS h "
                f"FROM incidents WHERE severity = 'critical' AND status IN ('open','in_progress'){wh}"
            )
        else:
            age_sql = (
                f"SELECT AVG((julianday('now') - julianday(created_at)) * 24) AS h FROM incidents "
                f"WHERE severity = 'critical' AND status IN ('open','in_progress'){wh}"
            )
        age_rows = self.db.execute(age_sql, args)
        hours = float(age_rows[0]["h"] or 0) if age_rows else 0.0
        critical_age = min(100.0, hours / 168.0 * 100.0)

        end = dt.datetime.now(dt.timezone.utc).date().isoformat()
        start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).date().isoformat()
        rep = Reports(self.ctx.store).summary(ReportParams.build(start, end, allowed, allowed))
        would = 0
        for ch in rep.get("enforcement_impact", {}).get("would_have_been_stopped_in_monitor_mode", {}).values():
            would += int(ch.get("block", 0)) + int(ch.get("quarantine", 0))
        would_block = min(100.0, would * 4.0)

        agents_unhealthy = 0.0
        if self.ctx.agents:
            from .agents import summarize

            items = self.ctx.agents.list()
            s = summarize(items)
            act = max(int(s.get("active", 0)), 1)
            bad = int(s.get("stale", 0)) + int(s.get("policy_stale", 0))
            agents_unhealthy = min(100.0, bad / act * 100.0)

        mfa_gap = 0.0
        if self.ctx.accounts:
            users = self.ctx.accounts.list_users()
            if users:
                mfa_gap = 100.0 - (sum(1 for u in users if u.get("mfa_enrolled")) / len(users) * 100.0)

        fail = 0.0
        try:
            summ = self.ctx.pci.report(allowed)["summary"]
            total = sum(int(summ.get(k, 0)) for k in ("PASS", "ACTION", "FAIL", "INFO"))
            if total:
                fail = min(100.0, (int(summ.get("FAIL", 0)) * 100 + int(summ.get("ACTION", 0)) * 50) / total)
        except Exception:  # noqa: BLE001
            fail = 0.0

        return {
            "open_severity": open_severity,
            "critical_age": critical_age,
            "would_block": would_block,
            "agents_unhealthy": agents_unhealthy,
            "mfa_gap": mfa_gap,
            "compliance_fail": fail,
        }

    def _compliance_frameworks(self, allowed, principal) -> dict:
        out: dict = {}
        pci_rep = self.ctx.pci.report(allowed)
        out["pci"] = _pack_summary(pci_rep["summary"])
        out["rmit"] = _pack_summary(rmit.report(self.ctx.svc, principal.channels).get("summary", {}))
        out["pdpa"] = _pack_summary(
            pdpa.report(self.ctx.svc, self.ctx.store, self.ctx.settings, principal.channels, None).get("summary", {}))
        return out

    def _upsert_snapshot(self, day: str, risk_score: float, components: dict, compliance: dict) -> None:
        now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        self.db.execute(
            "INSERT INTO overview_daily_snapshots(day, risk_score, risk_components_json, compliance_json, recorded_at) "
            "VALUES (?,?,?,?,?) ON CONFLICT(day) DO UPDATE SET risk_score = excluded.risk_score, "
            "risk_components_json = excluded.risk_components_json, compliance_json = excluded.compliance_json, "
            "recorded_at = excluded.recorded_at",
            (day, risk_score, json.dumps(components), json.dumps(compliance), now),
        )

    def _risk_trend(self, days: int) -> list[dict]:
        start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days - 1)).date().isoformat()
        rows = self.db.execute(
            "SELECT day, risk_score FROM overview_daily_snapshots WHERE day >= ? ORDER BY day", (start,))
        return [{"day": r["day"], "score": round(float(r["risk_score"]), 1)} for r in rows]

    def _compliance_trend(self, days: int) -> list[dict]:
        start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days - 1)).date().isoformat()
        rows = self.db.execute(
            "SELECT day, compliance_json FROM overview_daily_snapshots WHERE day >= ? ORDER BY day", (start,))
        trend = []
        for r in rows:
            fw = json.loads(r["compliance_json"] or "{}")
            if not fw:
                continue
            overall = round(sum(x.get("pct", 0) for x in fw.values()) / max(len(fw), 1), 1)
            trend.append({"day": r["day"], "overall_pct": overall, **{f"{k}_pct": v.get("pct") for k, v in fw.items()}})
        return trend

    def _delta_days(self, current: float, back: int) -> float | None:
        day = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=back)).date().isoformat()
        rows = self.db.execute("SELECT risk_score FROM overview_daily_snapshots WHERE day = ?", (day,))
        if not rows:
            return None
        return round(current - float(rows[0]["risk_score"]), 1)

    def _top_users(self, allowed: list[str] | None, limit: int = 8) -> list[dict]:
        wh, args = _channel_where(allowed)
        rows = self.db.execute(
            f"SELECT user_id, severity, COUNT(*) AS n FROM incidents WHERE status IN ('open','in_progress') "
            f"AND user_id IS NOT NULL AND user_id != ''{wh} GROUP BY user_id, severity", args)
        scores: dict[str, float] = {}
        counts: dict[str, int] = {}
        for r in rows:
            u = r["user_id"]
            scores[u] = scores.get(u, 0.0) + SEV_POINTS.get(r["severity"], 15.0) * int(r["n"])
            counts[u] = counts.get(u, 0) + int(r["n"])
        ranked = sorted(scores.items(), key=lambda x: -x[1])[:limit]
        return [{"key": k, "score": round(v, 1), "incidents": counts.get(k, 0)} for k, v in ranked]

    def _top_endpoints(self, allowed: list[str] | None, limit: int = 8) -> list[dict]:
        wh, args = _channel_where(allowed)
        rows = self.db.execute(
            f"SELECT COALESCE(NULLIF(destination,''), 'unknown') AS ep, severity, COUNT(*) AS n "
            f"FROM incidents WHERE status IN ('open','in_progress'){wh} GROUP BY ep, severity", args)
        scores: dict[str, float] = {}
        counts: dict[str, int] = {}
        for r in rows:
            ep = r.get("ep") or "unknown"
            if ep == "unknown":
                continue
            scores[ep] = scores.get(ep, 0.0) + SEV_POINTS.get(r["severity"], 15.0) * int(r["n"])
            counts[ep] = counts.get(ep, 0) + int(r["n"])
        ranked = sorted(scores.items(), key=lambda x: -x[1])[:limit]
        return [{"key": k, "score": round(v, 1), "incidents": counts.get(k, 0)} for k, v in ranked]

    def _extra_kpis(self, allowed: list[str] | None) -> dict:
        wh, args = _channel_where(allowed)
        end = dt.datetime.now(dt.timezone.utc).date().isoformat()
        start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).date().isoformat()
        rep = Reports(self.ctx.store).summary(ReportParams.build(start, end, allowed, allowed))
        qual = rep.get("quality", {})
        actions = {"block": 0, "warn": 0, "audit": 0}
        rows = self.db.execute(
            f"SELECT effective_action, COUNT(*) AS n FROM incidents WHERE created_at >= ?{wh} GROUP BY effective_action",
            [start] + args)
        for r in rows:
            a = (r["effective_action"] or "alert").lower()
            if a in ("block", "quarantine"):
                actions["block"] += int(r["n"])
            elif a in ("warn", "alert"):
                actions["warn"] += int(r["n"])
            else:
                actions["audit"] += int(r["n"])
        policy_cov = None
        mfa_cov = None
        if self.ctx.agents:
            from .agents import summarize

            s = summarize(self.ctx.agents.list())
            act = int(s.get("active", 0))
            if act:
                policy_cov = round((act - int(s.get("policy_stale", 0))) / act * 100, 1)
        if self.ctx.accounts:
            users = self.ctx.accounts.list_users()
            if users:
                mfa_cov = round(sum(1 for u in users if u.get("mfa_enrolled")) / len(users) * 100, 1)
        return {
            "mttr_hours": qual.get("median_hours_to_close") or qual.get("mean_hours_to_close"),
            "mttc_hours": qual.get("mean_hours_to_close"),
            "actions": actions,
            "by_channel": rep.get("totals", {}).get("by_channel", {}),
            "policy_coverage_pct": policy_cov,
            "mfa_coverage_pct": mfa_cov,
        }


def _pack_summary(summ: dict) -> dict:
    summ = summ or {}
    p, a, f = int(summ.get("PASS", 0)), int(summ.get("ACTION", 0)), int(summ.get("FAIL", 0))
    denom = max(p + a + f, 1)
    pct = round(p / denom * 100, 1)
    return {"pct": pct, "pass": p, "action": a, "fail": f, "info": int(summ.get("INFO", 0))}