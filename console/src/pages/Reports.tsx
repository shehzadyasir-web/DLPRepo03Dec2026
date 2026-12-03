import { useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { Me, api, getToken } from "../api";
import { can } from "../lib/perm";

const CHANNELS = ["network", "email", "endpoint", "cloud"];

type TrendDay = { day: string; network?: number; email?: number; endpoint?: number; cloud?: number };
type ReportSummary = {
  range?: { from: string; to: string };
  totals?: { incidents: number; by_channel?: Record<string, number> };
  trend?: TrendDay[];
};

function isoDay(d: Date) {
  return d.toISOString().slice(0, 10);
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

  return (
    <div>
      <PageHeader title="Reports">
        <p className="muted">Aggregated incident metrics (report engine still on Python; React replaces the legacy layout).</p>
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
          <p className="muted">
            Range {data.range?.from} → {data.range?.to}
          </p>
          <p style={{ fontSize: "1.75rem", fontWeight: 600 }}>{data.totals?.incidents ?? "—"} incidents</p>
          {data.trend && data.trend.length > 0 && <TrendChart days={data.trend} channels={scope} />}
          {data.totals?.by_channel && (
            <table className="grid" style={{ marginTop: "1rem" }}>
              <thead>
                <tr><th>Channel</th><th>Count</th></tr>
              </thead>
              <tbody>
                {Object.entries(data.totals.by_channel).map(([ch, n]) => (
                  <tr key={ch}><td>{ch}</td><td>{n}</td></tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
}

const COLORS: Record<string, string> = { network: "#257de0", email: "#f47230", endpoint: "#00b894", cloud: "#f2a600" };

function TrendChart({ days, channels }: { days: TrendDay[]; channels: string[] }) {
  const max = Math.max(1, ...days.flatMap((d) => channels.map((c) => (d as Record<string, number>)[c] || 0)));
  const w = Math.min(720, days.length * 36);
  const h = 140;
  return (
    <div style={{ marginTop: "1rem" }}>
      <h3>Daily trend</h3>
      <div className="card" style={{ overflowX: "auto" }}>
        <svg width={w} height={h + 24} role="img" aria-label="Incidents per day by channel">
          {days.map((d, i) => {
            let y0 = h;
            return (
              <g key={d.day} transform={`translate(${12 + i * 32},0)`}>
                {channels.map((ch) => {
                  const n = (d as Record<string, number>)[ch] || 0;
                  const bh = (n / max) * (h - 8);
                  y0 -= bh;
                  return (
                    <rect key={ch} x={0} y={y0} width={24} height={bh} fill={COLORS[ch] || "var(--accent)"} rx={2}>
                      <title>{`${d.day} ${ch}: ${n}`}</title>
                    </rect>
                  );
                })}
                <text x={12} y={h + 14} fontSize={9} textAnchor="middle" fill="var(--muted)">{d.day.slice(5)}</text>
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