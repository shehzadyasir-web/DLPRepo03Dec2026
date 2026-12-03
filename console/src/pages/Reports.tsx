import { useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { Me, api, getToken } from "../api";
import { can } from "../lib/perm";
import { fmtTs } from "../lib/format";

const CHANNELS = ["network", "email", "endpoint", "cloud"];

type TrendDay = { day: string; network?: number; email?: number; endpoint?: number; cloud?: number };
type ReportSummary = {
  range?: { from: string; to: string; basis?: string };
  totals?: {
    incidents: number;
    high_or_critical?: number;
    by_channel?: Record<string, number>;
  };
  trend?: TrendDay[];
  top_rules?: { rule: string; name: string; incidents: number; high_or_critical: number }[];
  top_users?: { key: string; incidents: number }[];
  quality?: { median_hours_to_close?: number; mean_hours_to_close?: number };
  enforcement_impact?: { would_have_been_stopped_in_monitor_mode?: Record<string, { block?: number; quarantine?: number }> };
};

function isoDay(d: Date) {
  return d.toISOString().slice(0, 10);
}

function fmtRange(from?: string, to?: string) {
  if (!from || !to) return "—";
  return `${fmtTs(from).slice(0, 10)} through ${fmtTs(to).slice(0, 10)}`;
}

function wouldHaveBlocked(data: ReportSummary | null) {
  if (!data?.enforcement_impact?.would_have_been_stopped_in_monitor_mode) return 0;
  return Object.values(data.enforcement_impact.would_have_been_stopped_in_monitor_mode).reduce(
    (sum, ch) => sum + (ch.block || 0) + (ch.quarantine || 0),
    0,
  );
}

export default function ReportsPage({ me }: { me: Me }) {
  const [from, setFrom] = useState(() => {
    const d = new Date();
    d.setDate(d.getDate() - 13);
    return isoDay(d);
  });
  const [to, setTo] = useState(() => isoDay(new Date()));
  const [chans, setChans] = useState<string[]>(CHANNELS);
  const [data, setData] = useState<ReportSummary | null>(null);
  const [err, setErr] = useState("");

  const scope = me.channels?.length ? me.channels : CHANNELS;

  async function run() {
    setErr("");
    const selected = chans.length ? chans.join(",") : "none";
    const qs = new URLSearchParams({ from, to, channel: selected });
    try {
      setData(await api<ReportSummary>(`/api/reports/summary?${qs}`));
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load report");
    }
  }

  useEffect(() => {
    run();
  }, []);

  async function exportCsv(kind: "summary.csv" | "incidents.csv") {
    const selected = chans.length ? chans.join(",") : "none";
    const qs = new URLSearchParams({ from, to, channel: selected });
    const res = await fetch(`/api/reports/${kind}?${qs}`, { headers: { Authorization: `Bearer ${getToken()}` } });
    if (!res.ok) throw new Error("Export failed");
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = kind;
    a.click();
    URL.revokeObjectURL(url);
  }

  const mttc = data?.quality?.median_hours_to_close ?? data?.quality?.mean_hours_to_close;

  return (
    <div>
      <PageHeader title="Reports">
        <p className="muted">Incident trends and KPIs for the selected date range and channels.</p>
      </PageHeader>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      <div className="card" style={{ marginBottom: "1rem", display: "flex", flexWrap: "wrap", gap: "0.75rem", alignItems: "end" }}>
        <label>
          <span className="muted">From</span>
          <input type="date" value={from} onChange={(e) => setFrom(e.target.value)} style={{ display: "block" }} />
        </label>
        <label>
          <span className="muted">To</span>
          <input type="date" value={to} onChange={(e) => setTo(e.target.value)} style={{ display: "block" }} />
        </label>
        <div>
          <span className="muted">Channels</span>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            {scope.map((c) => (
              <label key={c} style={{ display: "flex", gap: "0.25rem", alignItems: "center" }}>
                <input
                  type="checkbox"
                  checked={chans.includes(c)}
                  onChange={() => setChans((prev) => (prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c]))}
                />
                {c}
              </label>
            ))}
          </div>
        </div>
        <button type="button" onClick={run}>Apply</button>
        {can(me, "report.export") && (
          <>
            <button type="button" className="secondary" onClick={() => exportCsv("summary.csv")}>Export summary CSV</button>
            <button type="button" className="secondary" onClick={() => exportCsv("incidents.csv")}>Export incidents CSV</button>
          </>
        )}
      </div>
      {data && (
        <div className="card">
          <p className="muted">Range: {fmtRange(data.range?.from, data.range?.to)} ({data.range?.basis || "UTC"})</p>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(140px,1fr))", gap: "0.75rem", margin: "1rem 0" }}>
            <Kpi label="Incidents" value={data.totals?.incidents} />
            <Kpi label="High / critical" value={data.totals?.high_or_critical} />
            <Kpi label="Would-have-blocked" value={wouldHaveBlocked(data)} />
            <Kpi label="MTTC (hours)" value={mttc != null ? Math.round(mttc * 10) / 10 : undefined} />
          </div>
          {data.trend && data.trend.length > 0 && <TrendChart days={data.trend} channels={scope} />}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(260px,1fr))", gap: "1rem", marginTop: "1rem" }}>
            {data.top_rules?.length ? (
              <motionTable title="Top rules" headers={["Rule", "Incidents"]} rows={data.top_rules.slice(0, 8).map((r) => [r.rule, String(r.incidents)])} />
            ) : null}
            {data.top_users?.length ? (
              <motionTable title="Top users" headers={["User", "Incidents"]} rows={data.top_users.slice(0, 8).map((u) => [u.key, String(u.incidents)])} />
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}

function Kpi({ label, value }: { label: string; value?: number }) {
  return (
    <div className="card" style={{ padding: "0.75rem" }}>
      <div className="muted">{label}</div>
      <div style={{ fontSize: "1.5rem", fontWeight: 600 }}>{value ?? "—"}</div>
    </div>
  );
}

function motionTable({ title, headers, rows }: { title: string; headers: string[]; rows: string[][] }) {
  return (
    <div>
      <h3>{title}</h3>
      <table className="grid">
        <thead><tr>{headers.map((h) => <th key={h}>{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{c}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

const COLORS: Record<string, string> = { network: "#257de0", email: "#f47230", endpoint: "#00b894", cloud: "#f2a600" };

function TrendChart({ days, channels }: { days: TrendDay[]; channels: string[] }) {
  const max = Math.max(1, ...days.flatMap((d) => channels.map((c) => (d as Record<string, number>)[c] || 0)));
  const barW = 22;
  const gap = 6;
  const w = Math.max(320, days.length * (barW + gap) + 40);
  const h = 160;
  const totalSeries = days.map((d) => channels.reduce((s, ch) => s + ((d as Record<string, number>)[ch] || 0), 0));
  const linePts = totalSeries.map((n, i) => `${20 + i * (barW + gap) + barW / 2},${h - 20 - (n / max) * (h - 40)}`).join(" ");
  return (
    <div style={{ marginTop: "1rem" }}>
      <h3>Daily trend</h3>
      <div className="card" style={{ overflowX: "auto" }}>
        <svg width={w} height={h + 28} role="img" aria-label="Incidents per day by channel">
          <polyline fill="none" stroke="var(--text)" strokeWidth={1.5} opacity={0.35} points={linePts} />
          {days.map((d, i) => {
            let y0 = h - 20;
            const x = 20 + i * (barW + gap);
            return (
              <g key={d.day}>
                {channels.map((ch) => {
                  const n = (d as Record<string, number>)[ch] || 0;
                  const bh = (n / max) * (h - 50);
                  y0 -= bh;
                  return (
                    <rect key={ch} x={x} y={y0} width={barW} height={bh} fill={COLORS[ch] || "var(--accent)"} rx={2}>
                      <title>{`${d.day} ${ch}: ${n}`}</title>
                    </rect>
                  );
                })}
                <text x={x + barW / 2} y={h + 8} fontSize={8} textAnchor="middle" fill="var(--muted)">{d.day}</text>
              </g>
            );
          })}
        </svg>
        <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap", marginTop: "0.5rem" }}>
          {channels.map((c) => (
            <span key={c} className="muted"><span style={{ display: "inline-block", width: 10, height: 10, background: COLORS[c], marginRight: 4 }} />{c}</span>
          ))}
        </div>
      </div>
    </div>
  );
}