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
  const [tokens, setTokens] = useState<{ id: number; label: string; uses_left: number; expires_at?: string; revoked: boolean }[]>([]);
  const [enLabel, setEnLabel] = useState("");
  const [busy, setBusy] = useState(false);

  const reload = () => {
    api<AgentsResp>("/api/agents")
      .then(setData)
      .catch((e) => setErr(e.message));
    api<{ items: typeof releases }>("/api/agent-releases")
      .then((r) => setReleases(r.items))
      .catch(() => {});
    api<{ items: typeof tokens }>("/api/agent-enrollment-tokens")
      .then((r) => setTokens(r.items))
      .catch(() => {});
  };

  useEffect(() => {
    reload();
  }, []);

  return (
    <div>
      <PageHeader title="Agents">
        <p className="muted">Endpoint agent fleet. Release promote/rollback and enrollment tokens use the same Flask JSON API until dlpd owns agent writes.</p>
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
            <table className="grid">
              <thead><tr><th>Ver</th><th>Ring</th><th>When</th><th></th></tr></thead>
              <tbody>
                {releases.map((r) => (
                  <tr key={r.serial}>
                    <td>{r.version}</td><td>{r.ring}</td><td className="muted">{fmtTs(r.created_at)}</td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      {r.ring !== "broad" ? (
                        <button type="button" className="secondary" disabled={busy} onClick={async () => {
                          setBusy(true);
                          try { await api(`/api/agent-releases/${r.serial}/promote`, { method: "POST" }); reload(); }
                          catch (e) { setErr(String(e)); } finally { setBusy(false); }
                        }}>Promote to all</button>
                      ) : null}
                      <button type="button" className="secondary" disabled={busy} style={{ marginLeft: "0.35rem" }} onClick={async () => {
                        setBusy(true);
                        try { await api(`/api/agent-releases/${r.serial}/rollback`, { method: "POST", body: JSON.stringify({ ring: "broad" }) }); reload(); }
                        catch (e) { setErr(String(e)); } finally { setBusy(false); }
                      }}>Rollback</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Enrollment tokens</h3>
            <motionRow label={enLabel} onLabel={setEnLabel} busy={busy} onCreate={async () => {
              setBusy(true);
              try {
                await api("/api/agent-enrollment-tokens", { method: "POST", body: JSON.stringify({ label: enLabel, uses: 5, ttl_hours: 168 }) });
                setEnLabel("");
                reload();
              } catch (e) { setErr(String(e)); } finally { setBusy(false); }
            }} />
            <table className="grid">
              <thead><tr><th>Label</th><th>Uses</th><th>Expires</th><th></th></tr></thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td>{t.label}</td><td>{t.uses_left}</td><td className="muted">{fmtTs(t.expires_at)}</td>
                    <td>
                      {!t.revoked ? (
                        <button type="button" className="secondary" disabled={busy} onClick={async () => {
                          setBusy(true);
                          try { await api(`/api/agent-enrollment-tokens/${t.id}/revoke`, { method: "POST" }); reload(); }
                          catch (e) { setErr(String(e)); } finally { setBusy(false); }
                        }}>Revoke</button>
                      ) : <span className="muted">revoked</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

function motionRow({ label, onLabel, busy, onCreate }: { label: string; onLabel: (s: string) => void; busy: boolean; onCreate: () => void }) {
  return (
    <div style={{ display: "flex", gap: "0.5rem", marginBottom: "0.75rem", flexWrap: "wrap" }}>
      <input value={label} onChange={(e) => onLabel(e.target.value)} placeholder="Token label" aria-label="Enrollment token label" />
      <button type="button" disabled={busy || !label.trim()} onClick={onCreate}>Create token</button>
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