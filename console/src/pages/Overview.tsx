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
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import PageHeader from "../components/PageHeader";
import { Overview, OverviewComplianceRate, OverviewKpis, OverviewRisk, RiskEntity, api } from "../api";
import { overviewRangeChartSuffix, useOverviewRange } from "../lib/overviewRange";
import { fmtPassRatePct } from "../lib/pct";

const SEV_ORDER = ["critical", "high", "medium", "low"];
const SEV_COLORS: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#ca8a04",
  low: "#16a34a",
};

const BAND_COLORS: Record<string, string> = {
  low: "#16a34a",
  medium: "#ca8a04",
  high: "#ea580c",
  critical: "#dc2626",
};

const FW_META: { id: string; label: string; path: string }[] = [
  { id: "pci", label: "PCI DSS", path: "/compliance" },
  { id: "rmit", label: "BNM RMiT", path: "/compliance" },
  { id: "pdpa", label: "PDPA", path: "/compliance" },
];

const ADAPTIVE_CLS: Record<string, string> = {
  elevated: "critical",
  moderate: "medium",
  minor: "low",
};

const DATA_TYPE_LABELS: Record<string, string> = {
  pan: "PAN",
  nric_mykad: "NRIC / MyKad",
  credentials: "Credentials",
  pii: "PII",
};

type TrendDay = { day: string; total?: number; network?: number; email?: number; endpoint?: number; cloud?: number };

function trendDayLabel(day: string | undefined) {
  if (!day) return "";
  const d = day.slice(0, 10);
  return d.length === 10 ? d.slice(5) : day;
}

export default function OverviewPage() {
  const nav = useNavigate();
  const [data, setData] = useState<Overview | null>(null);
  const [risk, setRisk] = useState<OverviewRisk | null>(null);
  const [kpis, setKpis] = useState<OverviewKpis | null>(null);
  const [compliance, setCompliance] = useState<OverviewComplianceRate | null>(null);
  const [trend, setTrend] = useState<TrendDay[]>([]);
  const { days: trendRange, setDays: setTrendRange } = useOverviewRange();
  const [histMode, setHistMode] = useState<"realtime" | "historical">("historical");
  const [stackBy, setStackBy] = useState<"channel" | "severity">("channel");
  const [err, setErr] = useState("");

  useEffect(() => {
    const to = new Date();
    const from = new Date();
    if (trendRange === 1) {
      from.setTime(to.getTime() - 24 * 60 * 60 * 1000);
    } else {
      from.setDate(from.getDate() - (trendRange - 1));
      from.setHours(0, 0, 0, 0);
    }
    const qs = new URLSearchParams({
      from: trendRange === 1 ? from.toISOString() : from.toISOString().slice(0, 10),
      to: to.toISOString(),
      channel: "network,email,endpoint,cloud",
    });
    Promise.all([
      api<Overview>("/api/overview"),
      api<{ trend?: TrendDay[] }>(`/api/reports/summary?${qs}`),
      api<OverviewRisk>(`/api/overview/risk?days=${trendRange}`).catch(() => null),
      api<OverviewComplianceRate>(`/api/overview/compliance-rate?days=${trendRange}`).catch(() => null),
      api<OverviewKpis>(`/api/overview/kpis?days=${trendRange}`).catch(() => null),
    ])
      .then(([ov, rep, rk, comp, kpi]) => {
        setData(ov);
        setTrend(rep.trend || []);
        if (rk) setRisk(rk);
        if (comp) setCompliance(comp);
        if (kpi) setKpis(kpi);
      })
      .catch((e) => setErr(e.message));
  }, [trendRange]);

  const donut = useMemo(() => {
    const ob = data?.open_by_severity || {};
    return SEV_ORDER.filter((s) => (ob[s] || 0) > 0).map((s) => ({ name: s, value: ob[s] || 0, fill: SEV_COLORS[s] }));
  }, [data]);

  const openTotal = data?.open_total ?? donut.reduce((a, d) => a + d.value, 0);
  const agents = data?.agents;
  const healthy = agents?.healthy ?? (agents?.active != null && agents?.stale != null ? agents.active - agents.stale : undefined);

  const areaData = trend.map((d, i) => ({
    day: trendDayLabel(d.day) || String(i),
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
    day: trendDayLabel(d.day),
    ...(stackBy === "channel"
      ? { network: d.network, email: d.email, endpoint: d.endpoint, cloud: d.cloud }
      : { high: (d.network || 0) + (d.email || 0), medium: d.endpoint, low: d.cloud }),
  }));

  return (
    <div>
      <PageHeader title="Overview" description="Fleet posture, threats, and data movement across channels." />
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}

      <section style={{ display: "grid", gridTemplateColumns: "1.1fr 1.4fr", gap: 16, marginBottom: 16 }}>
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8 }}>
            <div>
              <h3 className="card-title" style={{ marginBottom: 4 }}>Organisation risk score</h3>
              <p className="muted" style={{ margin: 0, fontSize: 12 }}>Current posture (open queue &amp; fleet now)</p>
            </div>
            <div className="segmented">
              {([1, 7, 30] as const).map((d) => (
                <button key={d} type="button" className={trendRange === d ? "on" : ""} onClick={() => setTrendRange(d)}>
                  {d === 1 ? "24h" : `${d}d`}
                </button>
              ))}
            </div>
          </div>
          <div style={{ position: "relative" }}>
            <RiskGauge score={risk?.score ?? 0} band={risk?.band ?? "low"} />
            <TableCenter>
              <span className="kpi-value tabular" style={{ fontSize: 32 }}>{risk?.score ?? "—"}</span>
              <span className={`pill ${risk?.band ?? "low"}`}>{risk?.band ?? "—"}</span>
              {risk?.delta_7d != null ? (
                <DeltaBadge delta={risk.delta_7d} />
              ) : null}
            </TableCenter>
          </div>
          <ResponsiveContainer width="100%" height={90}>
            <LineChart data={risk?.trend || []}>
              <CartesianGrid stroke={chartGrid()} vertical={false} />
              <XAxis dataKey="day" hide />
              <YAxis domain={[0, 100]} hide />
              <Tooltip formatter={(v: number) => [`${v}`, "Risk"]} />
              <Line type="monotone" dataKey="score" stroke={BAND_COLORS[risk?.band ?? "low"]} dot={false} strokeWidth={2} />
            </LineChart>
          </ResponsiveContainer>
          <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>
            Risk trend {overviewRangeChartSuffix(trendRange)} · UEBA anomaly component:{" "}
            <span className="tabular">{risk?.components?.ueba_anomaly != null ? risk.components.ueba_anomaly.toFixed(1) : "—"}</span>
            <span className="muted"> / 100</span>
          </p>
        </div>
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <h3 className="card-title" title="Pass rate from compliance framework checks in the selected range; not tied to incident closure times.">
              Compliance rate
            </h3>
            <span className="kpi-value tabular">{fmtPassRatePct(compliance?.overall_pct)}%</span>
          </div>
          <p className="muted" style={{ fontSize: 11, marginTop: 4 }}>
            Framework pass rates are independent of MTTIR below (incident response vs. control posture).
          </p>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: 12, marginTop: 8 }}>
            {FW_META.map((fw) => {
              const ring = compliance?.frameworks?.[fw.id];
              const pct = ring?.pct ?? 0;
              const donutData = [
                { name: "pass", value: pct, fill: "#16a34a" },
                { name: "rest", value: Math.max(0, 100 - pct), fill: "var(--chart-grid)" },
              ];
              return (
                <Link key={fw.id} to={fw.path} className="card" style={{ textDecoration: "none", padding: 12 }}>
                  <div className="muted" style={{ fontSize: 12 }}>{fw.label}</div>
                  <ResponsiveContainer width="100%" height={88}>
                    <PieChart>
                      <Pie data={donutData} dataKey="value" startAngle={90} endAngle={-270} innerRadius={28} outerRadius={40} stroke="none">
                        {donutData.map((d, i) => (
                          <Cell key={i} fill={d.fill} />
                        ))}
                      </Pie>
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="tabular" style={{ textAlign: "center", fontWeight: 600 }}>{fmtPassRatePct(pct)}%</div>
                  <div className="muted" style={{ fontSize: 11, textAlign: "center" }}>
                    {ring ? `${ring.pass} pass · ${ring.action} action · ${ring.fail} fail` : "—"}
                  </div>
                </Link>
              );
            })}
          </div>
          <ResponsiveContainer width="100%" height={72} style={{ marginTop: 8 }}>
            <LineChart data={compliance?.trend || []}>
              <Line type="monotone" dataKey="overall_pct" stroke="#5e15d4" dot={false} strokeWidth={2} />
              <Tooltip />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </section>

      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(150px,1fr))", gap: 16, marginBottom: 16 }}>
        <KpiTile
          label="MTTIR (h)"
          value={fmtHours(kpis?.mttir_hours ?? kpis?.mttr_hours)}
          emptyLabel="No closed incidents"
          hint="Mean time to incident resolution from closed incidents only; unrelated to compliance % above."
        />
        <KpiTile
          label="MTTC (h)"
          value={fmtHours(kpis?.mttc_hours)}
          emptyLabel="No closed incidents"
        />
        <KpiTile label="Blocked" value={kpis?.actions?.block} />
        <KpiTile label="Warned" value={kpis?.actions?.warn} />
        <KpiTile label="Audited" value={kpis?.actions?.audit} />
        <KpiTile label="Policy coverage" value={kpis?.policy_coverage_pct ?? undefined} suffix="%" />
        <KpiTile label="MFA coverage" value={kpis?.mfa_coverage_pct ?? undefined} suffix="%" />
        <KpiTile
          label="False-positive rate"
          value={kpis?.false_positive_rate != null ? Math.round(kpis.false_positive_rate * 1000) / 10 : undefined}
          suffix={kpis?.false_positive_rate != null ? "%" : undefined}
        />
        <KpiTile label="Open incidents (current)" value={openTotal} />
        <KpiTile label="New (24h)" value={data?.new_24h} />
      </section>

      <section style={{ display: "grid", gridTemplateColumns: "1fr 1fr minmax(200px,0.9fr)", gap: 16, marginBottom: 16 }}>
        <ActionsSplit actions={kpis?.actions} rangeSuffix={overviewRangeChartSuffix(trendRange)} />
        <DataTypeChart byType={kpis?.by_data_type} rangeSuffix={overviewRangeChartSuffix(trendRange)} />
        <TopPolicies items={kpis?.top_triggered_policies} rangeSuffix={overviewRangeChartSuffix(trendRange)} onPick={(id) => nav(`/policy?rule=${encodeURIComponent(id)}`)} />
      </section>

      <section style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 16 }}>
        <RankList title="Top risky users" items={risk?.top_risky_users} onPick={(k) => nav(`/incidents?user=${encodeURIComponent(k)}`)} />
        <RankList title="Top risky endpoints" items={risk?.top_risky_endpoints} onPick={(k) => nav(`/incidents?destination=${encodeURIComponent(k)}`)} />
      </section>

      <section style={{ display: "grid", gridTemplateColumns: "minmax(220px,1fr) repeat(3,minmax(140px,1fr))", gap: 16, marginBottom: 16 }}>
        <div className="card" style={{ position: "relative", minHeight: 180 }}>
          <h3 className="card-title">Open by severity <span className="muted" style={{ fontWeight: 400, fontSize: 13 }}>(current)</span></h3>
          <ResponsiveContainer width="100%" height={140}>
            <PieChart>
              <Pie
                data={donut.length ? donut : [{ name: "none", value: 1, fill: "#e4e2ee" }]}
                dataKey="value"
                nameKey="name"
                cx="50%"
                cy="70%"
                startAngle={180}
                endAngle={0}
                innerRadius={48}
                outerRadius={66}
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
        </div>
        <ChannelKpis byChannel={kpis?.by_channel} rangeSuffix={overviewRangeChartSuffix(trendRange)} />
        <KpiTile label="Healthy agents" value={healthy} suffix={agents?.total != null ? ` / ${agents.total}` : undefined} />
        <KpiTile label="Compliance gaps" value={pciGaps(data)} />
      </section>

      <section className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
          <h3 className="card-title">Incidents over time</h3>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
            <div className="segmented">
              {([1, 7, 30] as const).map((d) => (
                <button key={d} type="button" className={trendRange === d ? "on" : ""} onClick={() => setTrendRange(d)}>
                  {d === 1 ? "24h" : `${d}d`}
                </button>
              ))}
            </div>
            <div className="segmented">
              {(["channel", "severity"] as const).map((m) => (
                <button key={m} type="button" className={stackBy === m ? "on" : ""} onClick={() => setStackBy(m)}>
                  {m === "channel" ? "Channel" : "Severity"}
                </button>
              ))}
            </div>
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
            {([1, 7, 30] as const).map((d) => (
              <button key={`data-${d}`} type="button" className={trendRange === d ? "on" : ""} onClick={() => setTrendRange(d)}>
                {d === 1 ? "24h" : `${d}d`}
              </button>
            ))}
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
            <MotionLegend />
          </div>
          <div>
            {channelBars.map((c) => (
              <MotionBarRow key={c.ch} c={c} onClick={() => nav(`/incidents?channel=${c.ch.toLowerCase()}`)} />
            ))}
          </div>
        </div>
      </section>

      <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(180px,1fr))", gap: 16 }}>
        <BottomKpi label="Data volume" value={`${totalGb(areaData)} GB`} />
        <BottomKpi
          label="Users involved"
          value={kpis?.users_involved != null ? kpis.users_involved.toLocaleString() : "No users in range"}
        />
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

function KpiTile({
  label,
  value,
  suffix,
  trend,
  emptyLabel = "—",
  hint,
}: {
  label: string;
  value?: number;
  suffix?: string;
  trend?: string;
  emptyLabel?: string;
  hint?: string;
}) {
  const display = value != null && !Number.isNaN(value) ? `${value}${suffix ?? ""}` : emptyLabel;
  return (
    <div className="card" title={hint}>
      <div className="muted">{label}</div>
      <div className="kpi-value tabular" style={display === emptyLabel ? { fontSize: 18 } : undefined}>{display}</div>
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

function fmtHours(v?: number | null) {
  if (v == null || Number.isNaN(v)) return undefined;
  return Math.round(v * 10) / 10;
}

function RiskGauge({ score, band }: { score: number; band: string }) {
  const bg = [
    { name: "low", value: 39, fill: "#16a34a33" },
    { name: "med", value: 30, fill: "#ca8a0433" },
    { name: "high", value: 20, fill: "#ea580c33" },
    { name: "crit", value: 11, fill: "#dc262633" },
  ];
  const needle = [{ name: "score", value: Math.min(50, score / 2), fill: BAND_COLORS[band] || "#5e15d4" }];
  return (
    <ResponsiveContainer width="100%" height={130}>
      <PieChart>
        <Pie data={bg} dataKey="value" cx="50%" cy="85%" startAngle={180} endAngle={0} innerRadius={55} outerRadius={78} stroke="none">
          {bg.map((e, i) => (
            <Cell key={i} fill={e.fill} />
          ))}
        </Pie>
        <Pie data={needle} dataKey="value" cx="50%" cy="85%" startAngle={180} endAngle={180 - score * 1.8} innerRadius={0} outerRadius={55} fill={BAND_COLORS[band]} stroke="none" />
      </PieChart>
    </ResponsiveContainer>
  );
}

function DeltaBadge({ delta }: { delta: number }) {
  const up = delta > 0;
  const cls = up ? "trend-down" : delta < 0 ? "trend-up" : "muted";
  const sign = delta > 0 ? "+" : "";
  return (
    <span className={cls} style={{ fontSize: 12, marginLeft: 6 }}>
      {sign}{delta} (7d)
    </span>
  );
}

function RankList({
  title,
  items,
  onPick,
}: {
  title: string;
  items?: RiskEntity[];
  onPick: (key: string) => void;
}) {
  return (
    <div className="card">
      <h3 className="card-title">{title}</h3>
      <ul style={{ margin: 0, paddingLeft: 0, listStyle: "none" }}>
        {(items || []).slice(0, 8).map((row) => (
          <li key={row.key}>
            <button
              type="button"
              className="ghost"
              style={{ width: "100%", display: "grid", gridTemplateColumns: "1fr 88px 72px auto", gap: 8, alignItems: "center", padding: "6px 0" }}
              onClick={() => onPick(row.key)}
            >
              <span style={{ textAlign: "left" }}>{row.key}</span>
              <span className={`pill ${ADAPTIVE_CLS[row.adaptive_level] || "low"}`} style={{ fontSize: 11 }}>
                {row.adaptive_level}
              </span>
              <Sparkline data={row.sparkline} />
              <span className="muted tabular" style={{ textAlign: "right" }}>
                {row.score} · {row.incidents}
              </span>
            </button>
          </li>
        ))}
        {!items?.length ? <li className="muted">No open risk in scope.</li> : null}
      </ul>
    </div>
  );
}

function Sparkline({ data }: { data: { day: string; score: number }[] }) {
  if (!data?.length) return <span className="muted">—</span>;
  return (
    <ResponsiveContainer width={72} height={28}>
      <LineChart data={data}>
        <Line type="monotone" dataKey="score" stroke="var(--accent-bar)" dot={false} strokeWidth={1.5} />
      </LineChart>
    </ResponsiveContainer>
  );
}

function ActionsSplit({ actions, rangeSuffix }: { actions?: OverviewKpis["actions"]; rangeSuffix: string }) {
  const row = [{ block: actions?.block ?? 0, warn: actions?.warn ?? 0, audit: actions?.audit ?? 0 }];
  return (
    <div className="card">
      <h3 className="card-title">Enforcement mix {rangeSuffix}</h3>
      <ResponsiveContainer width="100%" height={100}>
        <BarChart data={row} layout="vertical">
          <XAxis type="number" hide />
          <YAxis type="category" dataKey="block" hide width={0} />
          <Tooltip />
          <Bar dataKey="block" stackId="a" fill="#dc2626" name="Blocked" />
          <Bar dataKey="warn" stackId="a" fill="#ca8a04" name="Warned" />
          <Bar dataKey="audit" stackId="a" fill="#5e15d4" name="Audited" radius={[0, 4, 4, 0]} />
        </BarChart>
      </ResponsiveContainer>
      <div className="chart-legend">
        <span>Blocked {actions?.block ?? 0}</span>
        <span>Warned {actions?.warn ?? 0}</span>
        <span>Audited {actions?.audit ?? 0}</span>
      </div>
    </div>
  );
}

function DataTypeChart({ byType, rangeSuffix }: { byType?: Record<string, number>; rangeSuffix: string }) {
  const data = Object.entries(byType || {}).map(([k, v]) => ({
    type: DATA_TYPE_LABELS[k] || k,
    n: v,
  }));
  return (
    <div className="card">
      <h3 className="card-title">By sensitive data type {rangeSuffix}</h3>
      <ResponsiveContainer width="100%" height={120}>
        <BarChart data={data}>
          <CartesianGrid stroke={chartGrid()} vertical={false} />
          <XAxis dataKey="type" tick={{ fill: chartMuted(), fontSize: 10 }} interval={0} angle={-12} textAnchor="end" height={44} />
          <YAxis tick={{ fill: chartMuted(), fontSize: 11 }} allowDecimals={false} />
          <Tooltip />
          <Bar dataKey="n" fill="#a480e1" radius={[4, 4, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

function TopPolicies({
  items,
  onPick,
  rangeSuffix,
}: {
  items?: OverviewKpis["top_triggered_policies"];
  onPick: (id: string) => void;
  rangeSuffix: string;
}) {
  return (
    <div className="card">
      <h3 className="card-title">Top triggered policies {rangeSuffix}</h3>
      <ul style={{ margin: 0, paddingLeft: 0, listStyle: "none" }}>
        {(items || []).slice(0, 6).map((p) => (
          <li key={p.id || p.name}>
            <button type="button" className="ghost" style={{ width: "100%", display: "flex", justifyContent: "space-between", padding: "5px 0", fontSize: 13 }} onClick={() => p.id && onPick(p.id)}>
              <span>{p.name || p.id}</span>
              <span className="muted tabular">{p.incidents ?? 0}</span>
            </button>
          </li>
        ))}
        {!items?.length ? <li className="muted">—</li> : null}
      </ul>
    </div>
  );
}

function ChannelKpis({ byChannel, rangeSuffix }: { byChannel?: Record<string, number>; rangeSuffix: string }) {
  const rows = Object.entries(byChannel || {}).sort((a, b) => b[1] - a[1]).slice(0, 4);
  return (
    <div className="card">
      <div className="muted">Incidents by channel {rangeSuffix}</div>
      {rows.length ? (
        rows.map(([ch, n]) => (
          <div key={ch} style={{ display: "flex", justifyContent: "space-between", marginTop: 8, fontSize: 13 }}>
            <span className="pill">{ch}</span>
            <span className="tabular">{n}</span>
          </div>
        ))
      ) : (
        <div className="muted" style={{ marginTop: 8 }}>—</div>
      )}
    </div>
  );
}

function pciGaps(d: Overview | null) {
  const s = d?.pci?.summary;
  if (!s) return undefined;
  return (s.FAIL || 0) + (s.ACTION || 0);
}

function MotionLegend() {
  return (
    <div className="chart-legend">
      <span style={{ color: "#a480e1" }}>● Volume (GB est.)</span>
      <span style={{ color: "#ecbb82" }}>● Items</span>
    </div>
  );
}

function MotionBarRow({ c, onClick }: { c: { ch: string; gb: number; items: number; policies: number }; onClick: () => void }) {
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