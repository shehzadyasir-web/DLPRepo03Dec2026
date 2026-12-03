import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Overview, api } from "../api";
import { fmtTs } from "../lib/format";

export default function OverviewPage() {
  const [data, setData] = useState<Overview | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api<Overview>("/api/overview")
      .then(setData)
      .catch((e) => setErr(e.message));
  }, []);

  const agents = data?.agents;
  const healthy =
    agents?.healthy ??
    (agents?.active != null && agents?.stale != null ? agents.active - agents.stale : undefined);
  const enrolled = agents?.enrolled ?? agents?.total ?? agents?.active;

  return (
    <div>
      <h1>Overview</h1>
      <p className="muted">Fleet and incident posture at a glance.</p>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(160px,1fr))", gap: "1rem", marginTop: "1rem" }}>
        <Metric label="Open backlog" value={data?.open_total} />
        <Metric label="Incidents (24h)" value={data?.new_24h} />
        <Metric label="Healthy agents" value={healthy} suffix={enrolled != null ? ` / ${enrolled}` : undefined} />
      </div>
      {data?.open_by_severity && (
        <div className="card" style={{ marginTop: "1rem" }}>
          <h3 style={{ marginTop: 0 }}>Open incidents by severity</h3>
          <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap" }}>
            {Object.entries(data.open_by_severity).map(([k, n]) => (
              <span key={k}><span className={`badge ${k}`}>{k}</span> {n}</span>
            ))}
          </div>
        </div>
      )}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(280px,1fr))", gap: "1rem", marginTop: "1rem" }}>
        {data?.queue && (
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Open queue</h3>
            <p>Unassigned: <strong>{data.queue.unassigned ?? "—"}</strong></p>
            {data.queue.by_assignee?.length ? (
              <ul className="tight">
                {data.queue.by_assignee.slice(0, 5).map((a) => (
                  <li key={a.assignee || "—"}>{a.assignee || "(unassigned)"}: {a.open}</li>
                ))}
              </ul>
            ) : <p className="muted">No assigned backlog.</p>}
          </div>
        )}
        {data?.pci?.summary && (
          <div className="card">
            <h3 style={{ marginTop: 0 }}>PCI controls</h3>
            <p>Pass {data.pci.summary.PASS ?? 0} · Action {data.pci.summary.ACTION ?? 0} · Fail {data.pci.summary.FAIL ?? 0}</p>
            <Link to="/compliance">Full PCI table →</Link>
          </div>
        )}
        {data?.top_rules?.length ? (
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Top rules (open)</h3>
            <ul className="tight">
              {data.top_rules.map((r) => (
                <li key={r.id}><code>{r.id}</code> {r.name} — {r.open}</li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
      {data?.latest?.length ? (
        <div className="card" style={{ marginTop: "1rem", overflowX: "auto" }}>
          <h3 style={{ marginTop: 0 }}>Latest incidents</h3>
          <table className="grid">
            <thead>
              <tr><th>ID</th><th>Severity</th><th>Channel</th><th>When</th><th>Summary</th></tr>
            </thead>
            <tbody>
              {data.latest.map((i) => (
                <tr key={i.id}>
                  <td><Link to={`/incidents?id=${encodeURIComponent(i.id)}`}><code>{i.id}</code></Link></td>
                  <td><span className={`badge ${i.severity}`}>{i.severity}</span></td>
                  <td>{i.channel}</td>
                  <td className="muted">{fmtTs(i.created_at)}</td>
                  <td className="muted">{i.summary?.slice(0, 80) || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <p style={{ marginTop: "1.5rem" }}>
        <Link to="/incidents">Review incidents →</Link> · <Link to="/compliance">Compliance evidence →</Link>
      </p>
    </div>
  );
}

function Metric({ label, value, suffix }: { label: string; value?: number; suffix?: string }) {
  return (
    <div className="card">
      <div className="muted">{label}</div>
      <div style={{ fontSize: "2rem", fontWeight: 600 }}>{value ?? "—"}{suffix ?? ""}</div>
    </div>
  );
}