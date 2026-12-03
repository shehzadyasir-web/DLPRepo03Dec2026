import { useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { fmtTs } from "../lib/format";
import { Me, api } from "../api";
import { can } from "../lib/perm";

type Conn = { connector: string; channel: string; available: boolean; detail?: string; last_event_at?: string };

const LABELS: Record<string, string> = {
  email: "Email",
  network: "Web",
  endpoint: "USB & endpoint",
  cloud: "Cloud",
  clipboard: "Clipboard",
};

export default function ConnectorsPage({ me }: { me?: Me }) {
  const [items, setItems] = useState<Conn[]>([]);
  const [err, setErr] = useState("");

  const load = () => {
    api<{ connectors?: Conn[] }>("/api/health")
      .then((h) => setItems(h.connectors || []))
      .catch((e) => setErr(e.message));
  };

  useEffect(() => { load(); }, []);

  return (
    <div>
      <PageHeader title="Connectors" description="Channel integrations for inspection and enforcement.">
        <span className="pill status-active">Connect</span>
      </PageHeader>
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      <div className="card table-wrap" style={{ overflowX: "auto" }}>
        <table className="grid table-sticky">
          <thead>
            <tr>
              <th>Channel</th>
              <th>Integration</th>
              <th>Status</th>
              <th>Last event</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 ? (
              <tr><td colSpan={5} className="empty-state">No connector telemetry yet.</td></tr>
            ) : items.map((c) => (
              <tr key={c.connector + c.channel}>
                <td><strong>{LABELS[c.channel] || c.channel}</strong></td>
                <td className="muted">{c.connector}</td>
                <td><span className={`pill ${c.available ? "status-active" : "medium"}`}>{c.available ? "Active" : "Pending"}</span></td>
                <td className="muted">{fmtTs(c.last_event_at)}</td>
                <td>
                  {can(me || { roles: [] } as Me, "connector.manage") ? (
                    <button type="button" className="secondary" onClick={async () => {
                      await api(`/api/admin/connectors/${c.channel}`, {
                        method: "POST",
                        body: JSON.stringify({ available: !c.available, reason: "connector page" }),
                      });
                      load();
                    }}>{c.available ? "Configure" : "Connect"}</button>
                  ) : (
                    <button type="button" className="secondary" disabled>{c.available ? "Configure" : "Connect"}</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}