import { useEffect, useMemo, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import PageHeader from "../components/PageHeader";
import KpiTile from "../components/KpiTile";
import ExportCsvModal from "../components/ExportCsvModal";
import { Me, api, getToken, Incident } from "../api";
import { can } from "../lib/perm";
import { fmtTs } from "../lib/format";

const CHANNELS = ["network", "email", "endpoint", "cloud"];

type TrendDay = { day: string; network?: number; email?: number; endpoint?: number; cloud?: number };
type ReportSummary = {
  range?: { from: string; to: string; basis?: string };
  channels?: string[];
  totals?: {
    incidents: number;
    high_or_critical?: number;
    by_channel?: Record<string, number>;
    by_severity?: Record<string, number>;
  };
  trend?: TrendDay[];
};

function isoDay(d: Date) {
  return d.toISOString().slice(0, 10);
}

function downloadBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export default function ReportsPage({ me }: { me: Me }) {
  const [from, setFrom] = useState(() => {
    const d = new Date();
    d.setDate(d.getDate() - 29);
    return isoDay(d);
  });
  const [to, setTo] = useState(() => isoDay(new Date()));
  const [chans, setChans] = useState<string[]>(CHANNELS);
  const [data, setData] = useState<ReportSummary | null>(null);
  const [err, setErr] = useState("");
  const [modal, setModal] = useState(false);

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

  const trendDual = useMemo(() => {
    if (!data?.trend?.length) return [];
    return data.trend.map((d) => ({
      day: d.day.slice(5),
      volume: scope.reduce((s, c) => s + ((d as unknown as Record<string, number>)[c] || 0), 0),
      items: scope.reduce((s, c) => s + ((d as unknown as Record<string, number>)[c] || 0), 0),
    }));
  }, [data, scope]);

  const byChannel = useMemo(() => Object.entries(data?.totals?.by_channel || {}).map(([name, value]) => ({ name, value })), [data]);
  const bySeverity = useMemo(() => Object.entries(data?.totals?.by_severity || {}).map(([name, value]) => ({ name, value })), [data]);

  async function exportServer(kind: "summary.csv" | "incidents.csv") {
    const selected = chans.length ? chans.join(",") : "none";
    const qs = new URLSearchParams({ from, to, channel: selected });
    const res = await fetch(`/api/reports/${kind}?${qs}`, { headers: { Authorization: `Bearer ${getToken()}` } });
    if (!res.ok) throw new Error("Export failed");
    downloadBlob(await res.blob(), kind);
  }

  async function exportFindingsDetail() {
    const selected = chans.length ? chans.join(",") : "none";
    const header = ["incident_id", "event_time", "channel", "severity", "detector", "part", "count", "samples_redacted"];
    const lines = [header.join(",")];
    const now = Date.now();
    let cursor: number | null = null;
    for (let page = 0; page < 50; page++) {
      const qs = new URLSearchParams({ from, to, channel: selected, limit: "100" });
      if (cursor) qs.set("cursor", String(cursor));
      const batch = await api<{ items: Incident[]; next_cursor: number | null }>(`/api/incidents?${qs}`);
      const fromMs = Date.parse(`${from}T00:00:00Z`);
      const toMs = Date.parse(`${to}T23:59:59Z`);
      for (const inc of batch.items) {
        const t = Date.parse(inc.created_at);
        if (!Number.isNaN(fromMs) && t < fromMs) continue;
        if (!Number.isNaN(toMs) && t > toMs) continue;
        const detail = await api<{
          retention_until?: string;
          summary?: { findings?: { detector?: string; part?: string; count?: number; samples_redacted?: string[] }[] };
          event_ts?: string;
        }>(`/api/incidents/${encodeURIComponent(inc.id)}`);
        if (detail.retention_until && Date.parse(detail.retention_until) < now) continue;
        const findings = detail.summary?.findings || [];
        if (!findings.length) {
          lines.push([inc.id, detail.event_ts || inc.created_at, inc.channel, inc.severity, "", "", "0", ""].map(csv).join(","));
          continue;
        }
        for (const f of findings) {
          lines.push([
            inc.id,
            detail.event_ts || inc.created_at,
            inc.channel,
            inc.severity,
            f.detector || "",
            f.part || "",
            String(f.count ?? 0),
            (f.samples_redacted || []).join(" | "),
          ].map(csv).join(","));
        }
      }
      cursor = batch.next_cursor;
      if (!cursor) break;
    }
    downloadBlob(new Blob([lines.join("\n")], { type: "text/csv" }), "incidents-findings-detail.csv");
  }

  return (
    <div>
      <PageHeader title="Reports" description="Incident trends, dual-axis volume, and audited CSV export.">
        {can(me, "report.export") ? (
          <>
            <button type="button" className="secondary" onClick={() => exportServer("summary.csv")}>Export summary</button>
            <button type="button" onClick={() => setModal(true)}>Export incidents CSV</button>
          </>
        ) : null}
      </PageHeader>
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      <div className="card" style={{ marginBottom: 16, display: "flex", flexWrap: "wrap", gap: 12, alignItems: "end" }}>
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
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {scope.map((c) => (
              <label key={c} style={{ display: "flex", gap: 4, alignItems: "center" }}>
                <input type="checkbox" checked={chans.includes(c)} onChange={() => setChans((p) => (p.includes(c) ? p.filter((x) => x !== c) : [...p, c]))} />
                {c}
              </label>
            ))}
          </div>
        </div>
        <button type="button" onClick={run}>Apply</button>
      </div>
      {data && (
        <>
          <p className="muted">Range {fmtTs(data.range?.from)} — {fmtTs(data.range?.to)}</p>
          <div className="kpi-row">
            <KpiTile label="Incidents" value={data.totals?.incidents ?? "—"} />
            <KpiTile label="High / critical" value={data.totals?.high_or_critical ?? "—"} />
          </div>
          {trendDual.length > 0 && (
            <div className="card" style={{ marginBottom: 16 }}>
              <h3 className="card-title">Incidents over time</h3>
              <ResponsiveContainer width="100%" height={280}>
                <AreaChart data={trendDual}>
                  <CartesianGrid stroke={css("chart-grid")} vertical={false} />
                  <XAxis dataKey="day" stroke={css("text-muted")} fontSize={12} />
                  <YAxis yAxisId="a" stroke={css("accent-bar")} fontSize={12} />
                  <YAxis yAxisId="b" orientation="right" stroke={css("chart-b")} fontSize={12} />
                  <Tooltip />
                  <Legend verticalAlign="bottom" />
                  <Area yAxisId="a" type="monotone" dataKey="volume" name="Volume" fill={css("accent-bar")} stroke={css("accent-bar")} fillOpacity={0.35} />
                  <Area yAxisId="b" type="monotone" dataKey="items" name="Items" fill={css("chart-b")} stroke={css("chart-b")} fillOpacity={0.35} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(280px,1fr))", gap: 16 }}>
            <div className="card">
              <h3 className="card-title">By channel</h3>
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={byChannel} layout="vertical">
                  <CartesianGrid stroke={css("chart-grid")} horizontal={false} />
                  <XAxis type="number" hide />
                  <YAxis type="category" dataKey="name" width={72} fontSize={12} />
                  <Bar dataKey="value" fill={css("accent-bar")} radius={4} />
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div className="card">
              <h3 className="card-title">By severity</h3>
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={bySeverity}>
                  <CartesianGrid stroke={css("chart-grid")} vertical={false} />
                  <XAxis dataKey="name" fontSize={12} />
                  <YAxis fontSize={12} />
                  <Bar dataKey="value" fill={css("chart-b")} radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </>
      )}
      <ExportCsvModal
        open={modal}
        title="Export incidents as CSV"
        onClose={() => setModal(false)}
        onExport={async (mode) => {
          if (mode === "redacted") await exportServer("incidents.csv");
          else await exportFindingsDetail();
        }}
      />
    </div>
  );
}

function css(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(`--${name}`).trim() || "#5e15d4";
}

function csv(v: string): string {
  const s = v ?? "";
  if (/^[=+\-@\t\r]/.test(s)) return `'${s.replace(/"/g, '""')}`;
  if (s.includes(",") || s.includes('"') || s.includes("\n")) return `"${s.replace(/"/g, '""')}"`;
  return s;
}