import { useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { fmtTs } from "../lib/format";
import { api } from "../api";

type Agent = {
  agent_id: string;
  host: string;
  os?: string;
  version?: string;
  last_seen?: string;
  status: string;
  stale?: boolean;
  queue_depth?: number;
  tamper_count?: number;
};

type AgentsResp = { items: Agent[]; summary: { total: number; active: number; stale: number } };

export default function AgentsPage() {
  const [data, setData] = useState<AgentsResp | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api<AgentsResp>("/api/agents")
      .then(setData)
      .catch((e) => setErr(e.message));
  }, []);

  return (
    <div>
      <PageHeader title="Agents">
        <p className="muted">Endpoint agent fleet (read view; approvals and release actions use the same API as the legacy console).</p>
      </PageHeader>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      {data?.summary && (
        <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap", marginBottom: "1rem" }}>
          <div className="card"><Completion label="Total" value={data.summary.total} /></div>
          <div className="card"><Completion label="Active" value={data.summary.active} /></div>
          <div className="card"><Completion label="Stale" value={data.summary.stale} /></div>
        </div>
      )}
      <div className="card" style={{ overflowX: "auto" }}>
        <table className="grid">
          <thead>
            <tr>
              <th>Host</th>
              <th>Agent ID</th>
              <th>OS</th>
              <th>Version</th>
              <th>Last seen</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {(data?.items ?? []).map((a) => (
              <tr key={a.agent_id}>
                <td>{a.host}</td>
                <td><code>{a.agent_id}</code></td>
                <td>{a.os || "—"}</td>
                <td>{a.version || "—"}</td>
                <td className="muted">{fmtTs(a.last_seen)}</td>
                <td>
                  {a.status}
                  {a.stale ? <span className="badge medium" style={{ marginLeft: "0.35rem" }}>stale</span> : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Completion({ label, value }: { label: string; value: number }) {
  return (
    <>
      <div className="muted">{label}</div>
      <div style={{ fontSize: "1.5rem", fontWeight: 600 }}>{value}</div>
    </>
  );
}