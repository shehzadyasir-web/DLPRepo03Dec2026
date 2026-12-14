"""Organisation risk score, compliance rate, KPIs, and daily overview snapshots (fast aggregates)."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
from dataclasses import dataclass
from typing import Any

from . import ueba
from .db.database import Database
from .reports import ReportParams, Reports

DEFAULT_WEIGHTS: dict[str, float] = {
    "open_severity": 0.20,
    "critical_age": 0.13,
    "would_block": 0.11,
    "data_exposure": 0.13,
    "agents_unhealthy": 0.12,
    "mfa_gap": 0.09,
    "compliance_fail": 0.13,
    "ueba_anomaly": 0.09,
}

SEV_POINTS = {"critical": 100.0, "high": 70.0, "medium": 40.0, "low": 15.0}
# Organisation bands (industry-style thresholds)
BANDS = ((39, "low"), (69, "medium"), (89, "high"), (100, "critical"))

_DATA_TYPE_PATTERNS = {
    "nric_mykad": re.compile(r"(?i)mykad|my_kad|nric|cnic"),
    "credentials": re.compile(r"(?i)credential|password|secret|api[_-]?key|token|sad|cvv"),
    "pii": re.compile(r"(?i)\b(pii|ssn|personal\s+data|pdpa)\b"),
}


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


def adaptive_level(score: float) -> str:
    """Per-user/endpoint adaptive risk (Purview / Forcepoint style)."""
    if score >= 70:
        return "elevated"
    if score >= 40:
        return "moderate"
    return "minor"


def entity_score(points: float) -> float:
    return round(min(100.0, max(0.0, points / 2.0)), 1)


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
    notifier: Any | None = None
    compliance_reports: Any | None = None  # callable(channels) -> pci/rmit/pdpa reports (same as /api/compliance/*)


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
        return {
            "score": score,
            "band": risk_band(score),
            "bands": {"low": "0-39", "medium": "40-69", "high": "70-89", "critical": "90-100"},
            "weights": w,
            "components": {k: round(v, 2) for k, v in components.items()},
            "delta_7d": self._delta_days(score, 7),
            "delta_30d": self._delta_days(score, 30),
            "trend": self._risk_trend(days_trend),
            "top_risky_users": self._top_entities("user_id", allowed),
            "top_risky_endpoints": self._top_entities("destination", allowed, skip_empty=True),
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
        return {
            "overall_pct": overall,
            "frameworks": frameworks,
            "trend": self._compliance_trend(days_trend),
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }

    def kpis_payload(self, principal, days: int = 30) -> dict:
        allowed = principal.channels or None
        days = max(1, min(90, int(days)))
        body = self._extra_kpis(allowed, days)
        body["range_days"] = days
        body["generated_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        return body

    def _risk_components(self, allowed: list[str] | None) -> dict[str, float]:
        wh, args = _channel_where(allowed)
        open_rows = self.db.execute(
            f"SELECT severity, COUNT(*) AS n FROM incidents WHERE status IN ('open','in_progress'){wh} GROUP BY severity", args)
        sev_score = 0.0
        for r in open_rows:
            sev_score += SEV_POINTS.get(r["severity"], 20.0) * int(r["n"])
        open_severity = min(100.0, sev_score / 2.0)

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

        start30 = start
        pan_sad = (
            "(has_pan IS TRUE OR has_sad IS TRUE)"
            if self.db.dialect == "postgresql"
            else "(has_pan = 1 OR has_sad = 1)"
        )
        exp_row = self.db.execute(
            f"SELECT COUNT(*) AS n FROM incidents WHERE created_at >= ? AND {pan_sad}{wh}",
            [start30] + args,
        )
        exp_n = int(exp_row[0]["n"]) if exp_row else 0
        if exp_n < 5:
            like_rows = self.db.execute(
                f"SELECT rules FROM incidents WHERE created_at >= ?{wh} LIMIT 500",
                [start30] + args,
            )
            for r in like_rows:
                blob = (r.get("rules") or "") if isinstance(r.get("rules"), str) else json.dumps(r.get("rules") or "")
                if _DATA_TYPE_PATTERNS["nric_mykad"].search(blob) or _DATA_TYPE_PATTERNS["credentials"].search(blob):
                    exp_n += 1
        data_exposure = min(100.0, exp_n * 2.5)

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

        ueba_anomaly = ueba.ueba_component_score(self.db, allowed)

        return {
            "open_severity": open_severity,
            "critical_age": critical_age,
            "would_block": would_block,
            "data_exposure": data_exposure,
            "agents_unhealthy": agents_unhealthy,
            "mfa_gap": mfa_gap,
            "compliance_fail": fail,
            "ueba_anomaly": ueba_anomaly,
        }

    def _compliance_frameworks(self, _allowed, principal) -> dict:
        from .compliance_evidence import build_compliance_reports, compliance_framework_rings

        if self.ctx.compliance_reports is not None:
            reports = self.ctx.compliance_reports(principal.channels)
        else:
            reports = build_compliance_reports(
                svc=self.ctx.svc,
                store=self.ctx.store,
                settings=self.ctx.settings,
                pci=self.ctx.pci,
                notifier=self.ctx.notifier,
                channels=principal.channels,
            )
        rings = compliance_framework_rings(reports)
        for key in ("pci", "rmit", "pdpa"):
            rings[key]["pct"] = reports[key]["pass_rate_pct"]
        return rings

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

    def _day_expr(self) -> str:
        return "substr(created_at, 1, 10)" if self.db.dialect != "postgresql" else "date_trunc('day', created_at AT TIME ZONE 'UTC')::date"

    def _top_entities(self, col: str, allowed: list[str] | None, limit: int = 8, skip_empty: bool = False) -> list[dict]:
        wh, args = _channel_where(allowed)
        extra = f" AND {col} IS NOT NULL AND {col} != ''" if skip_empty or col == "user_id" else ""
        open_rows = self.db.execute(
            f"SELECT {col} AS k, severity, COUNT(*) AS n FROM incidents WHERE status IN ('open','in_progress'){extra}{wh} "
            f"GROUP BY {col}, severity",
            args,
        )
        points: dict[str, float] = {}
        counts: dict[str, int] = {}
        for r in open_rows:
            k = r["k"]
            if skip_empty and (not k or k == "unknown"):
                continue
            points[k] = points.get(k, 0.0) + SEV_POINTS.get(r["severity"], 15.0) * int(r["n"])
            counts[k] = counts.get(k, 0) + int(r["n"])
        ranked = sorted(points.items(), key=lambda x: -x[1])[:limit]
        keys = [k for k, _ in ranked]
        spark = self._entity_sparklines(col, keys, allowed, 7)
        out = []
        for k, pts in ranked:
            sc = entity_score(pts)
            out.append({
                "key": k,
                "score": sc,
                "band": risk_band(sc),
                "adaptive_level": adaptive_level(sc),
                "incidents": counts.get(k, 0),
                "sparkline": spark.get(k, []),
            })
        return out

    def _entity_sparklines(self, col: str, keys: list[str], allowed: list[str] | None, days: int) -> dict[str, list[dict]]:
        if not keys:
            return {}
        wh, args = _channel_where(allowed)
        start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days - 1)).date().isoformat()
        day_sql = self._day_expr()
        ph = ",".join("?" * len(keys))
        rows = self.db.execute(
            f"SELECT {col} AS k, {day_sql} AS day, severity, COUNT(*) AS n FROM incidents "
            f"WHERE created_at >= ? AND {col} IN ({ph}){wh} GROUP BY {col}, day, severity",
            [start] + keys + args,
        )
        per: dict[str, dict[str, float]] = {k: {} for k in keys}
        for r in rows:
            k, day = r["k"], str(r["day"])[:10]
            per[k][day] = per.get(k, {}).get(day, 0.0) + SEV_POINTS.get(r["severity"], 15.0) * int(r["n"])
        out: dict[str, list[dict]] = {}
        for k in keys:
            series = []
            d0 = dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=days - 1)
            for i in range(days):
                day = (d0 + dt.timedelta(days=i)).isoformat()
                series.append({"day": day, "score": entity_score(per.get(k, {}).get(day, 0.0))})
            out[k] = series
        return out

    def _kpi_range(self, days: int) -> tuple[str, str]:
        now = dt.datetime.now(dt.timezone.utc)
        if days == 1:
            start = now - dt.timedelta(hours=24)
            return start.isoformat(timespec="seconds"), now.isoformat(timespec="seconds")
        start = (now - dt.timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
        return start.date().isoformat(), now.isoformat(timespec="seconds")

    def _extra_kpis(self, allowed: list[str] | None, days: int = 30) -> dict:
        frm, to = self._kpi_range(days)
        params = ReportParams.build(frm, to, allowed, allowed)
        w, a = params.where()
        rep = Reports(self.ctx.store).summary(params)
        qual = rep.get("quality", {})
        actions = {"block": 0, "warn": 0, "audit": 0}
        rows = self.db.execute(
            f"SELECT effective_action, COUNT(*) AS n FROM incidents WHERE {w} GROUP BY effective_action",
            a,
        )
        for r in rows:
            act = (r["effective_action"] or "alert").lower()
            if act in ("block", "quarantine"):
                actions["block"] += int(r["n"])
            elif act in ("warn", "alert"):
                actions["warn"] += int(r["n"])
            else:
                actions["audit"] += int(r["n"])

        by_type = {"pan": 0, "nric_mykad": 0, "credentials": 0, "pii": 0}
        type_rows = self.db.execute(
            f"SELECT has_pan, has_sad, rules FROM incidents WHERE {w}",
            a,
        )
        for r in type_rows:
            if int(r.get("has_pan") or 0):
                by_type["pan"] += 1
            if int(r.get("has_sad") or 0):
                by_type["credentials"] += 1
            blob = r.get("rules") or ""
            if isinstance(blob, (list, dict)):
                blob = json.dumps(blob)
            blob = str(blob)
            if _DATA_TYPE_PATTERNS["nric_mykad"].search(blob):
                by_type["nric_mykad"] += 1
            if _DATA_TYPE_PATTERNS["credentials"].search(blob):
                by_type["credentials"] += 1
            if _DATA_TYPE_PATTERNS["pii"].search(blob):
                by_type["pii"] += 1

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

        top_rules = [
            {"id": t.get("rule"), "name": t.get("name"), "incidents": t.get("incidents", 0),
             "false_positives": t.get("false_positives", 0)}
            for t in (rep.get("top_rules") or [])[:8]
        ]

        users_row = self.db.execute(f"SELECT COUNT(DISTINCT user_id) AS n FROM incidents WHERE {w}", a)
        users_involved = int(users_row[0]["n"]) if users_row else 0

        return {
            "mttr_hours": qual.get("median_hours_to_close"),
            "mttc_hours": qual.get("mean_hours_to_close"),
            "mttir_hours": qual.get("median_hours_to_close"),
            "users_involved": users_involved,
            "actions": actions,
            "by_channel": rep.get("totals", {}).get("by_channel", {}),
            "by_data_type": by_type,
            "false_positive_rate": qual.get("false_positive_rate"),
            "top_triggered_policies": top_rules,
            "policy_coverage_pct": policy_cov,
            "mfa_coverage_pct": mfa_cov,
        }

