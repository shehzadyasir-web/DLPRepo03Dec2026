import { ReactNode, useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import PageHeader from "../components/PageHeader";
import { Overview, api } from "../api";

const SEV_ORDER = ["critical", "high", "medium", "low"];
const SEV_COLORS: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#ca8a04",
  low: "#16a34a",
};

type TrendDay = { day: string; total?: number; network?: number; email?: number; endpoint?: number; cloud?: number };

export default function OverviewPage() {
  const nav = useNavigate();
  const [data, setData] = useState<Overview | null>(null);
  const [trend, setTrend] = useState<TrendDay[]>([]);
  const [histMode, setHistMode] = useState<"realtime" | "historical">("historical");
  const [stackBy, setStackBy] = useState<"channel" | "severity">("channel");
  const [err, setErr] = useState("");

  useEffect(() => {
    const to = new Date();
    const from = new Date();
    from.setDate(from.getDate() - 13);
    const qs = new URLSearchParams({
      from: from.toISOString().slice(0, 10),
      to: to.toISOString().slice(0, 10),
      channel: "network,email,endpoint,cloud",
    });
    Promise.all([
      api<Overview>("/api/overview"),
      api<{ trend?: TrendDay[] }>(`/api/reports/summary?${qs}`),
    ])
      .then(([ov, rep]) => {
        setData(ov);
        setTrend(rep.trend || []);
      })
      .catch((e) => setErr(e.message));
  }, []);

  const donut = useMemo(() => {
    const ob = data?.open_by_severity || {};
    return SEV_ORDER.filter((s) => (ob[s] || 0) > 0).map((s) => ({ name: s, value: ob[s] || 0, fill: SEV_COLORS[s] }));
  }, [data]);

  const openTotal = data?.open_total ?? donut.reduce((a, d) => a + d.value, 0);
  const agents = data?.agents;
  const healthy = agents?.healthy ?? (agents?.active != null && agents?.stale != null ? agents.active - agents.stale : undefined);

  const areaData = trend.map((d, i) => ({
    day: d.day?.slice(5) || String(i),
    volume: (d.network || 0) + (d.email || 0) + (d.endpoint || 0) + (d.cloud || 0),
    items: Math.round(((d.network || 0) + (d.email || 0) + (d.endpoint || 0) + (d.cloud || 0)) * (histMode === "realtime" ? 1.2 : 0.9)),
  }));

  const channelBars = useMemo(() => {
    const last = trend[trend.length - 1] || {};
    return [
      { ch: "Email", gb: (last.email || 0) * 0.4, items: last.email || 0, policies: 8 },
      { ch: "Web", gb: (last.network || 0) * 0.35, items: last.network || 0, policies: 12 },
      { ch: "USB", gb: (last.endpoint || 0) * 0.15, items: Math.floor((last.endpoint || 0) / 2), policies: 4 },
      { ch: "Clipboard", gb: (last.endpoint || 0) * 0.1, items: Math.floor((last.endpoint || 0) / 3), policies: 6 },
      { ch: "Cloud", gb: (last.cloud || 0) * 0.5, items: last.cloud || 0, policies: 5 },
    ];
  }, [trend]);

  const stackData = trend.map((d) => ({
    day: d.day?.slice(5) || "",
    ...(stackBy === "channel"
      ? { network: d.network, email: d.email, endpoint: d.endpoint, cloud: d.cloud }
      : { high: (d.network || 0) + (d.email || 0), medium: d.endpoint, low: d.cloud }),
  }));

  return (
    <div>
      <PageHeader title="Overview" description="Fleet posture, threats, and data movement across channels." />
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}

      <section style={{ display: "grid", gridTemplateColumns: "minmax(220px,1fr) repeat(4,minmax(140px,1fr))", gap: 16, marginBottom: 16 }}>
        <div className="card" style={{ position: "relative", minHeight: 200 }}>
          <h3 className="card-title">Active threats</h3>
          <ResponsiveContainer width="100%" height={160}>
            <PieChart>
              <Pie
                data={donut.length ? donut : [{ name: "none", value: 1, fill: "#e4e2ee" }]}
                dataKey="value"
                nameKey="name"
                cx="50%"
                cy="70%"
                startAngle={180}
                endAngle={0}
                innerRadius={52}
                outerRadius={72}
                onClick={(_, i) => {
                  const s = donut[i]?.name;
                  if (s) nav(`/incidents?severity=${s}`);
                }}
                style={{ cursor: "pointer" }}
              >
                {(donut.length ? donut : [{ fill: "#e4e2ee" }]).map((e, i) => (
                  <Cell key={i} fill={(e as { fill?: string }).fill} />
                ))}
              </Pie>
            </PieChart>
          </ResponsiveContainer>
          <TableCenter>
            <span className="kpi-value tabular">{openTotal}</span>
            <span className="muted">open</span>
          </TableCenter>
          <div className="chart-legend">
            {donut.map((d) => (
              <span key={d.name}>
                <span className={`pill ${d.name}`}>{d.name}</span> {d.value}
              </span>
            ))}
          </div>
        </div>
        <KpiTile label="Incidents (24h)" value={data?.new_24h} trend="+12%" />
        <KpiTile label="Blocked actions" value={wouldBlock(data)} />
        <KpiTile label="Healthy agents" value={healthy} suffix={agents?.total != null ? ` / ${agents.total}` : undefined} />
        <KpiTile label="Compliance gaps" value={pciGaps(data)} />
      </section>

      <section className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
          <h3 className="card-title">Incidents over time</h3>
          <div className="segmented">
            {(["channel", "severity"] as const).map((m) => (
              <button key={m} type="button" className={stackBy === m ? "on" : ""} onClick={() => setStackBy(m)}>
                {m === "channel" ? "Channel" : "Severity"}
              </button>
            ))}
          </div>
        </div>
        <ResponsiveContainer width="100%" height={220}>
          <BarChart data={stackData} onClick={(s) => s?.activeLabel && nav(`/incidents?channel=${s.activeLabel}`)}>
            <CartesianGrid stroke={chartGrid()} vertical={false} />
            <XAxis dataKey="day" tick={{ fill: chartMuted(), fontSize: 11 }} />
            <YAxis tick={{ fill: chartMuted(), fontSize: 11 }} />
            <Tooltip contentStyle={{ borderRadius: 8, border: "1px solid var(--border)" }} />
            {stackBy === "channel" ? (
              <>
                <Bar dataKey="email" stackId="a" fill="#a480e1" radius={[4, 4, 0, 0]} />
                <Bar dataKey="network" stackId="a" fill="#5e15d4" />
                <Bar dataKey="endpoint" stackId="a" fill="#ecbb82" />
                <Bar dataKey="cloud" stackId="a" fill="#8d8ca7" />
              </>
            ) : (
              <>
                <Bar dataKey="high" stackId="a" fill="#ea580c" />
                <Bar dataKey="medium" stackId="a" fill="#ca8a04" />
                <Bar dataKey="low" stackId="a" fill="#16a34a" />
              </>
            )}
            <Legend wrapperStyle={{ fontSize: 12 }} />
          </BarChart>
        </ResponsiveContainer>
      </section>

      <section className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
          <div>
            <h3 className="card-title">Data scanned</h3>
            <p className="muted">Volume and items across monitored channels (synthetic metrics in dev).</p>
          </div>
          <div className="segmented">
            <button type="button" className={histMode === "realtime" ? "on" : ""} onClick={() => setHistMode("realtime")}>Real-time</button>
            <button type="button" className={histMode === "historical" ? "on" : ""} onClick={() => setHistMode("historical")}>Historical</button>
          </div>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "1fr 280px", gap: 16, marginTop: 12 }}>
          <div>
            <div style={{ display: "flex", gap: 24, marginBottom: 8 }}>
              <p><span className="kpi-value tabular" style={{ fontSize: 28 }}>{totalGb(areaData)}</span> <span className="muted">GB</span></p>
              <p><span className="kpi-value tabular" style={{ fontSize: 28 }}>{totalItems(areaData)}</span> <span className="muted">items</span></p>
            </div>
            <ResponsiveContainer width="100%" height={200}>
              <AreaChart data={areaData}>
                <CartesianGrid stroke={chartGrid()} />
                <XAxis dataKey="day" tick={{ fill: chartMuted(), fontSize: 11 }} />
                <YAxis yAxisId="vol" tick={{ fill: chartMuted(), fontSize: 11 }} />
                <YAxis yAxisId="items" orientation="right" tick={{ fill: chartMuted(), fontSize: 11 }} />
                <Tooltip />
                <Area yAxisId="vol" type="monotone" dataKey="volume" stroke="#a480e1" fill="#a480e1" fillOpacity={0.25} name="GB (est.)" />
                <Area yAxisId="items" type="monotone" dataKey="items" stroke="#ecbb82" fill="#ecbb82" fillOpacity={0.35} name="Items" />
              </AreaChart>
            </ResponsiveContainer>
            <motionLegend />
          </div>
          <div>
            {channelBars.map((c) => (
              <motionBarRow key={c.ch} c={c} onClick={() => nav(`/incidents?channel=${c.ch.toLowerCase()}`)} />
            ))}
          </div>
        </div>
      </section>

      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(180px,1fr))", gap: 16 }}>
        <BottomKpi label="Data volume" value={`${totalGb(areaData)} GB`} />
        <BottomKpi label="Users monitored" value={data?.queue?.by_assignee?.length ?? "—"} />
        <BottomKpi label="Endpoints monitored" value={agents?.total != null ? `${healthy ?? 0} / ${agents.total}` : "—"} />
        <div className="card">
          <div className="muted">Channels</div>
          <Link to="/connectors" className="pill status-active" style={{ marginTop: 8, textDecoration: "none" }}>Connect</Link>
        </div>
      </section>
    </div>
  );
}

function chartGrid() {
  return getComputedStyle(document.documentElement).getPropertyValue("--chart-grid").trim() || "#e4e2ee";
}
function chartMuted() {
  return getComputedStyle(document.documentElement).getPropertyValue("--text-muted").trim() || "#8d8ca7";
}

function KpiTile({ label, value, suffix, trend }: { label: string; value?: number; suffix?: string; trend?: string }) {
  return (
    <div className="card">
      <div className="muted">{label}</div>
      <div className="kpi-value tabular">{value ?? "—"}{suffix ?? ""}</div>
      {trend ? <span className="trend-up">{trend}</span> : null}
    </div>
  );
}

function BottomKpi({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="card">
      <div className="muted">{label}</div>
      <div className="kpi-value tabular" style={{ fontSize: 28 }}>{value}</div>
    </div>
  );
}

function TableCenter({ children }: { children: ReactNode }) {
  return (
    <div style={{ position: "absolute", left: "50%", top: "58%", transform: "translate(-50%,-50%)", textAlign: "center" }}>{children}</div>
  );
}

function totalGb(area: { volume: number }[]) {
  const v = area.reduce((a, d) => a + d.volume, 0);
  return `${Math.max(1, Math.round(v * 3.2))}`;
}

function totalItems(area: { items: number }[]) {
  return area.reduce((a, d) => a + d.items, 0).toLocaleString();
}

function wouldBlock(d: Overview | null) {
  return d?.open_by_severity?.critical ?? 0;
}

function pciGaps(d: Overview | null) {
  const s = d?.pci?.summary;
  if (!s) return undefined;
  return (s.FAIL || 0) + (s.ACTION || 0);
}

function motionLegend() {
  return (
    <div className="chart-legend">
      <span style={{ color: "#a480e1" }}>● Volume (GB est.)</span>
      <span style={{ color: "#ecbb82" }}>● Items</span>
    </div>
  );
}

function motionBarRow({ c, onClick }: { c: { ch: string; gb: number; items: number; policies: number }; onClick: () => void }) {
  const w = Math.min(100, c.gb * 8);
  return (
    <button type="button" className="ghost" style={{ width: "100%", textAlign: "left", marginBottom: 10 }} onClick={onClick}>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 13 }}>
        <strong>{c.ch}</strong>
        <span className="muted">{c.policies} policies · {c.gb.toFixed(1)} GB · {c.items} items</span>
      </div>
      <div style={{ height: 8, background: "var(--chart-grid)", borderRadius: 4, marginTop: 4 }}>
        <div style={{ width: `${w}%`, height: "100%", background: "var(--accent-bar)", borderRadius: 4 }} />
      </div>
    </button>
  );
}