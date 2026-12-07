import { useEffect, useMemo, useState } from "react";
import { Cell, Pie, PieChart, ResponsiveContainer } from "recharts";
import PageHeader from "../components/PageHeader";
import { fmtPassRatePct } from "../lib/pct";
import { api } from "../api";

type Control = {
  requirement?: string;
  reference?: string;
  title?: string;
  topic?: string;
  status?: string;
  evidence?: string;
  application_evidence?: string;
  responsibility?: string;
};
type Pack = {
  framework?: string;
  standard?: { name?: string; version?: string };
  controls?: Control[];
  summary?: Record<string, number>;
};

const TABS = [
  { id: "pci", label: "PCI DSS" },
  { id: "rmit", label: "BNM RMiT" },
  { id: "pdpa", label: "PDPA" },
] as const;

const STATUS_CLS: Record<string, string> = { PASS: "low", FAIL: "critical", ACTION: "high", INFO: "medium" };

type NormControl = {
  id: string;
  title: string;
  status: string;
  evidence: string;
  responsibility?: string;
};
const RING_COLORS: Record<string, string> = { PASS: "#16a34a", FAIL: "#dc2626", ACTION: "#ea580c", INFO: "#6b7280" };

export default function CompliancePage() {
  const [tab, setTab] = useState<(typeof TABS)[number]["id"]>("pci");
  const [pci, setPci] = useState<Pack | null>(null);
  const [rmit, setRmit] = useState<Pack | null>(null);
  const [pdpa, setPdpa] = useState<Pack | null>(null);
  const [drawer, setDrawer] = useState<NormControl | null>(null);

  useEffect(() => {
    api<Pack>("/api/compliance/pci").then(setPci).catch(() => undefined);
    api<Pack>("/api/compliance/rmit").then(setRmit).catch(() => undefined);
    api<Pack>("/api/compliance/pdpa").then(setPdpa).catch(() => undefined);
  }, []);

  const pack = tab === "pci" ? pci : tab === "rmit" ? rmit : pdpa;
  const controls = useMemo(() => normalize(pack?.controls), [pack]);
  const ring = useMemo(() => {
    const s = pack?.summary || {};
    return ["PASS", "ACTION", "FAIL"].map((k) => ({ name: k, value: s[k] ?? 0 })).filter((x) => x.value > 0);
  }, [pack]);
  const score = useMemo(() => {
    const p = pack as (Pack & { pass_rate_pct?: number }) | null;
    if (p?.pass_rate_pct != null) return p.pass_rate_pct;
    const s = pack?.summary || {};
    const scored = (s.PASS || 0) + (s.ACTION || 0) + (s.FAIL || 0);
    return scored ? Math.round(((s.PASS || 0) / scored) * 1000) / 10 : 0;
  }, [pack]);

  return (
    <div>
      <PageHeader title="Compliance" description="PCI DSS v4.0.1, BNM RMiT, and Malaysia PDPA application evidence." />
      <div className="tab-row">
        {TABS.map((t) => (
          <button key={t.id} type="button" className={tab === t.id ? "on" : ""} onClick={() => setTab(t.id)}>{t.label}</button>
        ))}
      </div>
      {pack && (
        <div style={{ display: "grid", gridTemplateColumns: "minmax(200px, 260px) 1fr", gap: 16, marginBottom: 16 }}>
          <div className="card">
            <h3 className="card-title">Score</h3>
            <div className="kpi-value">{fmtPassRatePct(score)}%</div>
            <ResponsiveContainer width="100%" height={160}>
              <PieChart>
                <Pie data={ring} dataKey="value" nameKey="name" innerRadius={45} outerRadius={70}>
                  {ring.map((e) => <Cell key={e.name} fill={RING_COLORS[e.name] || "#a480e1"} />)}
                </Pie>
              </PieChart>
            </ResponsiveContainer>
            <p className="muted">
              Pass rate excludes INFO controls (same as Overview compliance rate).
            </p>
            <p className="muted" style={{ fontSize: 12 }}>
              Pass {pack.summary?.PASS ?? 0} · Action {pack.summary?.ACTION ?? 0} · Fail {pack.summary?.FAIL ?? 0}
              {(pack.summary?.INFO ?? 0) > 0 ? ` · Info ${pack.summary?.INFO} (not scored)` : ""}
            </p>
          </div>
          <div className="card table-wrap" style={{ overflow: "auto", maxHeight: "70vh" }}>
            <table className="grid table-sticky">
              <thead>
                <tr>
                  <th>Control</th>
                  <th>Title</th>
                  <th>Status</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {controls.map((c) => (
                  <tr key={c.id} className="table-clickable" onClick={() => setDrawer(c)}>
                    <td><code>{c.id}</code></td>
                    <td>{c.title}</td>
                    <td><span className={`pill ${STATUS_CLS[c.status || "INFO"] || "medium"}`}>{c.status || "—"}</span></td>
                    <td className="muted" style={{ maxWidth: 280 }}>{trunc(c.evidence)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {drawer && (
        <aside className="drawer" role="dialog">
          <MotionHead drawer={drawer} onClose={() => setDrawer(null)} />
          <p className="muted">{drawer.evidence}</p>
          {drawer.responsibility ? <p><strong>Owner:</strong> {drawer.responsibility}</p> : null}
        </aside>
      )}
    </div>
  );
}

function MotionHead({ drawer, onClose }: { drawer: NormControl; onClose: () => void }) {
  return (
    <div className="drawer-head">
      <h2 style={{ margin: 0 }}>{drawer.id}</h2>
      <button type="button" className="secondary" onClick={onClose}>Close</button>
    </div>
  );
}

function normalize(rows?: Control[]): NormControl[] {
  return (rows || []).map((c, i) => ({
    id: c.requirement || c.reference || `CTL-${i + 1}`,
    title: c.title || c.topic || "—",
    status: (c.status || "INFO").toUpperCase(),
    evidence: c.evidence || c.application_evidence || "—",
    responsibility: c.responsibility,
  }));
}

function trunc(s: string, n = 90) {
  return s.length > n ? `${s.slice(0, n)}…` : s;
}