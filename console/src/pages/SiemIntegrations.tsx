import { useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { Me, api } from "../api";
import { can } from "../lib/perm";

type Destination = {
  id: string;
  name: string;
  enabled: boolean;
  preset?: string;
  config: Record<string, unknown>;
  stats?: { sent?: number; failed?: number; last_success_at?: string; last_error?: string };
  healthy?: boolean;
  queue_depth?: number;
};

type Preset = { id: string; title: string; vendor: string; description: string; config: Record<string, unknown> };

export default function SiemIntegrationsPage({ me }: { me: Me }) {
  const [items, setItems] = useState<Destination[]>([]);
  const [presets, setPresets] = useState<Preset[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const load = () => {
    Promise.all([
      api<{ items: Destination[] }>("/api/admin/siem/destinations"),
      api<Preset[]>("/api/admin/siem/presets"),
    ])
      .then(([d, p]) => {
        setItems(d.items);
        setPresets(p);
      })
      .catch((e) => setError(e.message));
  };

  useEffect(() => {
    if (can(me, "integrations.manage")) load();
  }, [me]);

  if (!can(me, "integrations.manage")) {
    return <p className="muted">Admin permission required.</p>;
  }

  async function addFromPreset(p: Preset) {
    setBusy(p.id);
    try {
      await api("/api/admin/siem/destinations", {
        method: "POST",
        body: JSON.stringify({ name: p.title, preset: p.id, config: p.config, enabled: true }),
      });
      load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function sendTest(id: string) {
    setBusy(id);
    try {
      await api(`/api/admin/siem/destinations/${id}/test`, { method: "POST", body: "{}" });
      load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function toggleEnabled(row: Destination) {
    await api(`/api/admin/siem/destinations/${row.id}`, {
      method: "PUT",
      body: JSON.stringify({ enabled: !row.enabled }),
    });
    load();
  }

  return (
    <div>
      <PageHeader
        title="SIEM integrations"
        description="Forward audit log entries and DLP incidents to Wazuh, QRadar, Splunk, Elastic, Sentinel, or any syslog/CEF collector. Secrets stay in environment variables referenced by auth_secret_env."
      />
      {error && <p style={{ color: "var(--trend-down-fg)" }}>{error}</p>}
      <section className="card" style={{ marginBottom: 16 }}>
        <h3 className="card-title">Presets</h3>
        <div style={{ display: "grid", gap: 8, gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))" }}>
          {presets.map((p) => (
            <div key={p.id} className="card" style={{ padding: 12 }}>
              <strong>{p.vendor}</strong>
              <div>{p.title}</div>
              <p className="muted" style={{ fontSize: 13 }}>{p.description}</p>
              <button type="button" className="secondary" disabled={busy === p.id} onClick={() => addFromPreset(p)}>
                Add destination
              </button>
            </div>
          ))}
        </div>
      </section>
      <section className="card">
        <h3 className="card-title">Destinations</h3>
        <table className="data-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Transport</th>
              <th>Format</th>
              <th>Health</th>
              <th>Sent</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {items.map((d) => (
              <tr key={d.id}>
                <td>
                  {d.name}
                  {!d.enabled && <span className="muted"> (disabled)</span>}
                </td>
                <td>{String(d.config.transport || "")}</td>
                <td>{String(d.config.format || "")}</td>
                <td>
                  {d.healthy === false
                    ? `degraded${d.stats?.last_error ? `: ${d.stats.last_error}` : ""}`
                    : d.healthy
                      ? "healthy"
                      : d.stats?.last_error
                        ? `degraded: ${d.stats.last_error}`
                        : "pending"}
                </td>
                <td>{d.stats?.sent ?? 0}</td>
                <td style={{ whiteSpace: "nowrap" }}>
                  <button type="button" className="secondary" disabled={!!busy} onClick={() => sendTest(d.id)}>
                    Send test
                  </button>{" "}
                  <button type="button" className="secondary" onClick={() => toggleEnabled(d)}>
                    {d.enabled ? "Disable" : "Enable"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}