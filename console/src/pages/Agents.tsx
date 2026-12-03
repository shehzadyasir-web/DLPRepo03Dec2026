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

  const [releases, setReleases] = useState<{ serial: number; version: string; ring: string; created_at: string }[]>([]);
  const [tokens, setTokens] = useState<{ label: string; uses_left: number; expires_at?: string; revoked: boolean }[]>([]);

  useEffect(() => {
    api<AgentsResp>("/api/agents")
      .then(setData)
      .catch((e) => setErr(e.message));
    api<{ items: typeof releases }>("/api/agent-releases")
      .then((r) => setReleases(r.items))
      .catch(() => {});
    api<{ items: typeof tokens }>("/api/agent-enrollment-tokens")
      .then((r) => setTokens(r.items))
      .catch(() => {});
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
      {(releases.length > 0 || tokens.length > 0) && (
        <div style={{ display: "grid", gap: "1rem", gridTemplateColumns: "repeat(auto-fit,minmax(280px,1fr))", marginTop: "1rem" }}>
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Releases</h3>
            <p className="muted">Promote/rollback still uses Flask step-up APIs.</p>
            <table className="grid">
              <thead><tr><th>Ver</th><th>Ring</th><th>When</th></tr></thead>
              <tbody>
                {releases.map((r) => (
                  <tr key={r.serial}><td>{r.version}</td><td>{r.ring}</td><td className="muted">{fmtTs(r.created_at)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Enrollment tokens</h3>
            <table className="grid">
              <thead><tr><th>Label</th><th>Uses</th><th>Expires</th></tr></thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.label}><td>{t.label}</td><td>{t.uses_left}</td><td className="muted">{fmtTs(t.expires_at)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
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