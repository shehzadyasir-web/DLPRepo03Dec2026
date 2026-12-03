import { useEffect, useMemo, useState } from "react";
import PageHeader from "../components/PageHeader";
import KpiTile from "../components/KpiTile";
import { fmtTs, relativeTime } from "../lib/format";
import { Incident, api } from "../api";

type Agent = {
  agent_id: string;
  host: string;
  os?: string;
  version?: string;
  last_seen?: string;
  status: string;
  stale?: boolean;
  policy_stale?: boolean;
  policy_serial?: number;
  tamper_count?: number;
  channels?: Record<string, boolean>;
  user?: string;
};

type AgentsResp = {
  items: Agent[];
  summary: { total?: number; active?: number; stale?: number; healthy?: number; policy_stale?: number };
};

export default function AgentsPage() {
  const [data, setData] = useState<AgentsResp | null>(null);
  const [selected, setSelected] = useState<Agent | null>(null);
  const [recent, setRecent] = useState<Incident[]>([]);
  const [err, setErr] = useState("");

  const reload = () => {
    api<AgentsResp>("/api/agents")
      .then(setData)
      .catch((e) => setErr(e.message));
  };

  useEffect(() => {
    reload();
  }, []);

  useEffect(() => {
    if (!selected) {
      setRecent([]);
      return;
    }
    api<{ items: Incident[] }>(`/api/incidents?channel=endpoint&q=${encodeURIComponent(selected.host)}&limit=8`)
      .then((r) => setRecent(r.items))
      .catch(() => setRecent([]));
  }, [selected]);

  const online = useMemo(() => data?.summary?.healthy ?? 0, [data]);
  const offline = useMemo(() => data?.summary?.stale ?? 0, [data]);

  return (
    <div className={selected ? "incident-split with-drawer" : ""}>
      <div>
        <PageHeader title="Agents" description="Endpoint fleet health, policy bundle versions, and enrollment.">
          <button type="button" className="secondary" onClick={reload}>Refresh</button>
        </PageHeader>
        {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
        {data?.summary && (
          <div className="kpi-row">
            <KpiTile label="Total" value={data.summary.total ?? data.items.length} />
            <KpiTile label="Online" value={online} />
            <KpiTile label="Offline / stale" value={offline} />
            <KpiTile label="Needs update" value={data.summary.policy_stale ?? 0} hint="Policy bundle stale" />
          </div>
        )}
        <div className="card table-wrap" style={{ overflowX: "auto" }}>
          <table className="grid table-clickable table-sticky">
            <thead>
              <tr>
                <th>Hostname</th>
                <th>OS</th>
                <th>Version</th>
                <th>Last seen</th>
                <th>Policy serial</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {(data?.items ?? []).length === 0 ? (
                <tr><td colSpan={6} className="empty-state">Install the MSI or Linux agent to enroll endpoints.</td></tr>
              ) : null}
              {(data?.items ?? []).map((a) => (
                <tr key={a.agent_id} className={selected?.agent_id === a.agent_id ? "row-active" : ""} onClick={() => setSelected(a)}>
                  <td><strong>{a.host}</strong></td>
                  <td>{a.os || "—"}</td>
                  <td>{a.version || "—"}</td>
                  <td className="muted" title={fmtTs(a.last_seen)}>{relativeTime(a.last_seen)}</td>
                  <td>{a.policy_serial ?? "—"}</td>
                  <td>
                    <span className={`pill ${a.stale ? "high" : a.policy_stale ? "medium" : "status-active"}`}>
                      {a.status}{a.stale ? " · stale" : ""}{a.policy_stale ? " · policy stale" : ""}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      {selected && (
        <aside className="drawer" aria-label="Agent detail">
          <div className="drawer-head">
            <h2 style={{ margin: 0 }}>{selected.host}</h2>
            <button type="button" className="secondary" onClick={() => setSelected(null)}>Close</button>
          </div>
          <dl className="detail-list">
            <dt>Agent ID</dt><dd><code>{selected.agent_id}</code></dd>
            <dt>OS</dt><dd>{selected.os || "—"}</dd>
            <dt>Version</dt><dd>{selected.version || "—"}</dd>
            <dt>Last check-in</dt><dd>{relativeTime(selected.last_seen)}</dd>
            <dt>Channels</dt><dd>{selected.channels ? Object.keys(selected.channels).join(", ") : "endpoint"}</dd>
            <dt>Tamper events</dt><dd>{selected.tamper_count ?? 0}</dd>
          </dl>
          <h4 className="card-title">Recent incidents</h4>
          <ul className="tight">
            {recent.map((i) => <li key={i.id}><code>{i.id}</code> · {i.severity} · {relativeTime(i.created_at)}</li>)}
            {recent.length === 0 ? <li className="muted">No incidents for this host in the current window.</li> : null}
          </ul>
          <p className="muted" style={{ marginTop: 16 }}>Enrollment tokens and release promotion remain on the fleet admin API.</p>
        </aside>
      )}
    </div>
  );
}