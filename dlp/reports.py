"""Management reporting over the incident store.

All figures are computed in the database (GROUP BY / JSON array expansion), so report cost scales with
the date range via the event_ts index, not with the whole table. Dialect-specific SQL is limited to
JSON array expansion, day bucketing and the median.

Conventions
  * The reporting date is the *event time* (when the transfer happened), in UTC.
  * Ranges are half-open [start, end). A date-only `to` is inclusive of that whole day.
  * Channel scoping of the caller is always applied (an email-only analyst gets email-only numbers).
  * Values in reports are the redacted ones already stored in clear (users, destinations, redacted device ids);
    no evidence is decrypted for reporting.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
from dataclasses import dataclass
from typing import Any, Iterator

from .store import Store, incident_id, norm_ts

MAX_RANGE_DAYS = 400
DEFAULT_RANGE_DAYS = 30
CHANNELS = ("network", "email", "endpoint", "cloud")
SEVERITIES = ("critical", "high", "medium", "low")
STATUSES_ALL = ("open", "in_progress", "resolved", "false_positive", "accepted_risk")


class ReportError(ValueError):
    pass


def _parse_bound(v: str, is_end: bool) -> dt.datetime:
    v = v.strip()
    try:
        if len(v) == 10:                                   # YYYY-MM-DD
            d = dt.datetime.strptime(v, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
            return d + dt.timedelta(days=1) if is_end else d
        t = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    except ValueError as e:
        raise ReportError(f"invalid date '{v}': use YYYY-MM-DD or ISO-8601") from e


@dataclass
class ReportParams:
    start: dt.datetime
    end: dt.datetime
    channels: list[str]

    @classmethod
    def build(cls, frm: str | None, to: str | None, channels: list[str] | None,
              allowed: list[str] | None, now: dt.datetime | None = None) -> "ReportParams":
        now = now or dt.datetime.now(dt.timezone.utc)
        end = _parse_bound(to, True) if to else (now.replace(hour=0, minute=0, second=0, microsecond=0)
                                                 + dt.timedelta(days=1))
        start = _parse_bound(frm, False) if frm else end - dt.timedelta(days=DEFAULT_RANGE_DAYS)
        if end <= start:
            raise ReportError("'to' must be after 'from'")
        if (end - start).days > MAX_RANGE_DAYS:
            raise ReportError(f"range longer than {MAX_RANGE_DAYS} days; narrow it or use the CSV export per period")
        bad = [c for c in (channels or []) if c not in CHANNELS]
        if bad:
            raise ReportError(f"unknown channel(s): {bad}")
        chans = list(channels or CHANNELS)
        if allowed:
            chans = [c for c in chans if c in allowed]
        return cls(start, end, chans)

    def where(self, alias: str = "") -> tuple[str, list[Any]]:
        a = f"{alias}." if alias else ""
        if not self.channels:
            return "1 = 0", []
        sql = (f"{a}event_ts >= ? AND {a}event_ts < ? AND {a}channel IN ({','.join('?' * len(self.channels))})")
        return sql, [norm_ts(self.start), norm_ts(self.end), *self.channels]


def _i(v: Any) -> int:
    return int(v or 0)


def _f(v: Any) -> float | None:
    return None if v is None else round(float(v), 2)


class Reports:
    def __init__(self, store: Store):
        self.store = store
        self.db = store.db

    # ------------------------------------------------------------------ dialect helpers
    def _rules_from(self) -> tuple[str, str, str]:
        """FROM-clause fragment that expands incidents.rules into one row per matched rule."""
        if self.db.dialect == "postgresql":
            return "incidents i CROSS JOIN LATERAL jsonb_array_elements(i.rules) AS r", "r->>'id'", "r->>'name'"
        return "incidents i, json_each(i.rules) AS r", "json_extract(r.value, '$.id')", "json_extract(r.value, '$.name')"

    def _day(self, col: str) -> str:
        if self.db.dialect == "postgresql":
            return f"date_trunc('day', {col} AT TIME ZONE 'UTC')"
        return f"substr({col}, 1, 10)"     # timestamps are normalized to UTC ISO at write time

    def _hours(self, a: str, b: str) -> str:
        if self.db.dialect == "postgresql":
            return f"EXTRACT(EPOCH FROM ({b} - {a})) / 3600.0"
        return f"(julianday({b}) - julianday({a})) * 24.0"

    # ------------------------------------------------------------------ summary
    def summary(self, p: ReportParams) -> dict:
        w, a = p.where()
        wi, ai = p.where("i")
        q = self.db.execute
        out: dict[str, Any] = {
            "range": {"from": norm_ts(p.start), "to": norm_ts(p.end), "basis": "event time (UTC), [from, to)"},
            "channels": p.channels,
            "generated_at": norm_ts(dt.datetime.now(dt.timezone.utc)),
            "simulated_enforcement": True,
        }

        # totals ---------------------------------------------------------------------------------
        rows = q(f"SELECT channel, severity, status, COUNT(*) AS n, SUM(duplicate_deliveries) AS dups "
                 f"FROM incidents WHERE {w} GROUP BY channel, severity, status", a)
        by_ch = {c: 0 for c in p.channels}
        by_sev = {s: 0 for s in SEVERITIES}
        by_status = {s: 0 for s in STATUSES_ALL}
        matrix = {c: {s: 0 for s in SEVERITIES} for c in p.channels}
        total = dups = 0
        for r in rows:
            n = _i(r["n"])
            total += n
            dups += _i(r["dups"])
            by_ch[r["channel"]] = by_ch.get(r["channel"], 0) + n
            by_sev[r["severity"]] += n
            by_status[r["status"]] += n
            matrix[r["channel"]][r["severity"]] += n
        out["totals"] = {"incidents": total, "open": by_status["open"] + by_status["in_progress"],
                         "closed": total - by_status["open"] - by_status["in_progress"],
                         "high_or_critical": by_sev["critical"] + by_sev["high"],
                         "duplicate_deliveries": dups, "by_channel": by_ch, "by_severity": by_sev,
                         "by_status": by_status, "channel_by_severity": matrix}

        # daily trend ------------------------------------------------------------------------------
        day = self._day("event_ts")
        rows = q(f"SELECT {day} AS day, channel, COUNT(*) AS n FROM incidents WHERE {w} "
                 f"GROUP BY {day}, channel", a)
        counts = {(str(r["day"])[:10], r["channel"]): _i(r["n"]) for r in rows}
        days, d = [], p.start.date()
        last = (p.end - dt.timedelta(microseconds=1)).date()
        while d <= last:
            k = d.isoformat()
            days.append({"day": k, **{c: counts.get((k, c), 0) for c in p.channels}})
            d += dt.timedelta(days=1)
        out["trend"] = days

        # top rules (with false-positive counts) ---------------------------------------------------
        frm, rid, rname = self._rules_from()
        rows = q(f"SELECT {rid} AS rule, MAX({rname}) AS name, COUNT(*) AS n, "
                 f"SUM(CASE WHEN i.status = 'false_positive' THEN 1 ELSE 0 END) AS fp, "
                 f"SUM(CASE WHEN i.severity IN ('critical','high') THEN 1 ELSE 0 END) AS hc "
                 f"FROM {frm} WHERE {wi} GROUP BY {rid} ORDER BY n DESC, rule LIMIT 30", ai)
        out["top_rules"] = [{"rule": r["rule"], "name": r["name"], "incidents": _i(r["n"]),
                             "high_or_critical": _i(r["hc"]), "false_positives": _i(r["fp"])} for r in rows]

        # top users / destinations / devices --------------------------------------------------------
        def top(col: str, extra: str = "", limit: int = 10) -> list[dict]:
            rs = q(f"SELECT {col} AS k, COUNT(*) AS n, "
                   f"SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) AS hc, "
                   # channel count without COUNT(DISTINCT) (which forces a sort on large ranges)
                   + " + ".join(f"MAX(CASE WHEN channel = '{c}' THEN 1 ELSE 0 END)" for c in CHANNELS)
                   + f" AS ch FROM incidents WHERE {w} AND {col} IS NOT NULL {extra} "
                   f"GROUP BY {col} ORDER BY n DESC, k LIMIT {int(limit)}", a)
            return [{"key": r["k"], "incidents": _i(r["n"]), "high_or_critical": _i(r["hc"]),
                     "channels": _i(r["ch"])} for r in rs]
        out["top_users"] = top("user_id")
        out["top_destinations"] = top("destination", "AND channel <> 'endpoint'")
        out["top_devices"] = top("destination", "AND channel = 'endpoint'")

        # enforcement impact ------------------------------------------------------------------------
        rows = q(f"SELECT channel, mode, desired_action, effective_action, COUNT(*) AS n FROM incidents "
                 f"WHERE {w} GROUP BY channel, mode, desired_action, effective_action", a)
        would = {c: {"block": 0, "quarantine": 0} for c in p.channels}
        applied = {c: {"block": 0, "quarantine": 0, "alert": 0} for c in p.channels}
        for r in rows:
            n = _i(r["n"])
            if r["mode"] == "monitor" and r["desired_action"] in ("block", "quarantine"):
                would[r["channel"]][r["desired_action"]] += n
            if r["mode"] == "enforce" and r["effective_action"] in applied[r["channel"]]:
                applied[r["channel"]][r["effective_action"]] += n
        out["enforcement_impact"] = {
            "would_have_been_stopped_in_monitor_mode": would,
            "applied_in_enforce_mode_simulated": applied,
            "note": "Monitor-mode incidents show what enforcement would have done. All enforcement is simulated.",
        }

        # quality: false positives and time to resolve ---------------------------------------------
        closed = by_status["resolved"] + by_status["false_positive"] + by_status["accepted_risk"]
        hours = self._hours("created_at", "resolved_at")
        r = q(f"SELECT COUNT(*) AS n, AVG({hours}) AS avg_h FROM incidents "
              f"WHERE {w} AND resolved_at IS NOT NULL", a)[0]
        median = None
        if _i(r["n"]):
            if self.db.dialect == "postgresql":
                median = q(f"SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY {hours}) AS m FROM incidents "
                           f"WHERE {w} AND resolved_at IS NOT NULL", a)[0]["m"]
            else:
                n = _i(r["n"])
                vals = [x["h"] for x in q(f"SELECT {hours} AS h FROM incidents WHERE {w} AND resolved_at IS NOT NULL "
                                          f"ORDER BY h LIMIT 2 OFFSET {(n - 1) // 2}", a)]
                median = vals[0] if n % 2 else (vals[0] + vals[1]) / 2
        out["quality"] = {
            "closed": closed, "false_positives": by_status["false_positive"],
            "false_positive_rate": round(by_status["false_positive"] / closed, 4) if closed else None,
            "resolved_with_timestamp": _i(r["n"]),
            "mean_hours_to_close": _f(r["avg_h"]), "median_hours_to_close": _f(median),
        }

        # visibility (what could not be inspected) --------------------------------------------------
        rows = q(f"SELECT channel, visibility, COUNT(*) AS n FROM incidents WHERE {w} GROUP BY channel, visibility", a)
        vis = {c: {"content": 0, "metadata": 0, "uninspectable": 0} for c in p.channels}
        for r in rows:
            vis[r["channel"]][r["visibility"]] = _i(r["n"])
        out["visibility"] = vis

        # exception usage ---------------------------------------------------------------------------
        rows = q(f"SELECT exception_id, rule_id, COUNT(*) AS n, COUNT(DISTINCT user_id) AS users, "
                 f"MIN(event_ts) AS first_ts, MAX(event_ts) AS last_ts FROM exception_hits WHERE {w} "
                 f"GROUP BY exception_id, rule_id ORDER BY n DESC, exception_id", a)
        out["exceptions"] = [{"exception": r["exception_id"], "rule": r["rule_id"], "transfers_allowed": _i(r["n"]),
                              "distinct_users": _i(r["users"]), "first": r["first_ts"], "last": r["last_ts"]}
                             for r in rows]

        # coverage gaps that overlapped the range -----------------------------------------------------
        if p.channels:
            ph = ",".join("?" * len(p.channels))
            rows = q(f"SELECT connector, channel, detail, buffered_events, ts, resolved_at FROM coverage_gaps "
                     f"WHERE channel IN ({ph}) AND ts < ? AND (resolved_at IS NULL OR resolved_at >= ?) ORDER BY ts",
                     [*p.channels, norm_ts(p.end), norm_ts(p.start)])
            out["coverage_gaps"] = [{**g, "buffered_events": _i(g["buffered_events"])} for g in rows]
        else:
            out["coverage_gaps"] = []
        return out

    # ------------------------------------------------------------------ CSV
    @staticmethod
    def csv_safe(v: Any) -> str:
        """Neutralize spreadsheet formula injection (CWE-1236)."""
        s = "" if v is None else str(v)
        return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s

    def iter_incidents(self, p: ReportParams, batch: int = 1000) -> Iterator[dict]:
        w, a = p.where()
        last = 0
        while True:
            rows = self.db.execute(
                f"SELECT seq, event_ts, created_at, channel, severity, user_id, destination, rules, desired_action, "
                f"effective_action, mode, simulated, visibility, status, assignee, resolved_at, duplicate_deliveries, "
                f"policy_version FROM incidents WHERE {w} AND seq > ? ORDER BY seq LIMIT ?", [*a, last, batch])
            if not rows:
                return
            for r in rows:
                yield r
            last = rows[-1]["seq"]

    INCIDENT_CSV_COLS = ["id", "event_time_utc", "detected_utc", "channel", "severity", "user", "destination",
                         "rules", "policy_action", "applied_action", "mode", "simulated", "visibility", "status",
                         "assignee", "resolved_utc", "duplicate_deliveries", "policy_version"]

    def incidents_csv(self, p: ReportParams) -> Iterator[str]:
        buf = io.StringIO()
        wr = csv.writer(buf)
        wr.writerow(self.INCIDENT_CSV_COLS)
        yield buf.getvalue()
        for r in self.iter_incidents(p):
            buf.seek(0)
            buf.truncate()
            rules = r["rules"] if not isinstance(r["rules"], str) else json.loads(r["rules"])
            wr.writerow([self.csv_safe(x) for x in (
                incident_id(r["seq"]), r["event_ts"], r["created_at"], r["channel"], r["severity"], r["user_id"],
                r["destination"], ";".join(x["id"] for x in rules), r["desired_action"], r["effective_action"],
                r["mode"], bool(r["simulated"]), r["visibility"], r["status"], r["assignee"], r["resolved_at"],
                r["duplicate_deliveries"], r["policy_version"])])
            yield buf.getvalue()

    def summary_csv(self, s: dict) -> str:
        buf = io.StringIO()
        wr = csv.writer(buf)
        wr.writerow(["section", "key", "subkey", "value"])
        row = lambda *x: wr.writerow([self.csv_safe(v) for v in x])  # noqa: E731
        row("range", "from", "", s["range"]["from"])
        row("range", "to", "", s["range"]["to"])
        row("range", "channels", "", ";".join(s["channels"]))
        for k in ("incidents", "open", "closed", "high_or_critical", "duplicate_deliveries"):
            row("totals", k, "", s["totals"][k])
        for grp in ("by_channel", "by_severity", "by_status"):
            for k, v in s["totals"][grp].items():
                row("totals", grp, k, v)
        for d in s["trend"]:
            for c in s["channels"]:
                row("trend", d["day"], c, d[c])
        for r in s["top_rules"]:
            row("top_rules", r["rule"], "incidents", r["incidents"])
            row("top_rules", r["rule"], "false_positives", r["false_positives"])
        for sec in ("top_users", "top_destinations", "top_devices"):
            for r in s[sec]:
                row(sec, r["key"], "incidents", r["incidents"])
        for c, v in s["enforcement_impact"]["would_have_been_stopped_in_monitor_mode"].items():
            for k, n in v.items():
                row("would_have_been_stopped", c, k, n)
        for k, v in s["quality"].items():
            row("quality", k, "", v)
        for c, v in s["visibility"].items():
            for k, n in v.items():
                row("visibility", c, k, n)
        for e in s["exceptions"]:
            row("exceptions", e["exception"], e["rule"], e["transfers_allowed"])
        return buf.getvalue()

    def summary_pdf(self, s: dict) -> bytes:
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas

        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=letter)
        y = 750
        c.setFont("Helvetica-Bold", 14)
        from .brand import PRODUCT_NAME

        c.drawString(72, y, f"{PRODUCT_NAME} incident summary report")
        y -= 24
        c.setFont("Helvetica", 10)
        c.drawString(72, y, f"Range: {s['range']['from']} to {s['range']['to']}")
        y -= 16
        for k, v in s["totals"].items():
            if isinstance(v, dict):
                continue
            c.drawString(72, y, f"{k}: {v}")
            y -= 14
            if y < 72:
                c.showPage()
                y = 750
        c.save()
        return buf.getvalue()

    def compliance_pdf(self, title: str, rep: dict) -> bytes:
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas

        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=letter)
        y = 750
        c.setFont("Helvetica-Bold", 14)
        c.drawString(72, y, title)
        y -= 20
        c.setFont("Helvetica", 10)
        c.drawString(72, y, f"Pass rate: {rep.get('pass_rate_pct', 'n/a')}%")
        y -= 18
        for ctrl in rep.get("controls", [])[:40]:
            line = f"{ctrl.get('requirement', '')}: {ctrl.get('status', '')}"[:110]
            c.drawString(72, y, line)
            y -= 12
            if y < 72:
                c.showPage()
                y = 750
        c.save()
        return buf.getvalue()
