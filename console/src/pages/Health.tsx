import { useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { fmtTs } from "../lib/format";
import { Me, api } from "../api";
import { can } from "../lib/perm";

type Health = {
  coverage?: Record<string, unknown>;
  connectors?: { connector: string; channel: string; available: boolean; detail?: string; last_event_at?: string; buffered_batches?: number }[];
  policy_service?: { available: boolean; last_error?: string };
  database?: { dialect: string; driver?: string };
  integrations?: { queue_depth?: number; durable_outbox?: boolean; siem?: boolean; webhook?: boolean; email_recipients?: number };
};

export default function HealthPage({ me }: { me: Me }) {
  const [hl, setHl] = useState<Health | null>(null);
  const [err, setErr] = useState("");

  const load = () => {
    api<Health>("/api/health")
      .then(setHl)
      .catch((e) => setErr(e.message));
  };

  useEffect(() => { load(); }, []);

  const tiles = [
    { name: "API", ok: true, detail: "Console origin" },
    { name: "Database", ok: !!hl?.database?.dialect, detail: hl?.database ? `${hl.database.dialect} (${hl.database.driver || "default"})` : "—" },
    { name: "Notify outbox", ok: (hl?.integrations?.queue_depth ?? 0) < 50, detail: hl?.integrations ? `depth ${hl.integrations.queue_depth ?? 0}` : "not configured" },
    { name: "Policy compiler", ok: hl?.policy_service?.available !== false, detail: hl?.policy_service?.last_error || "serving bundles" },
    { name: "Agent ingest", ok: (hl?.coverage as { policy_stale_agents?: number })?.policy_stale_agents !== undefined, detail: `${(hl?.coverage as { policy_stale_agents?: number })?.policy_stale_agents ?? 0} stale agents` },
  ];

  return (
    <div>
      <PageHeader title="Health" description="Operational posture for API, datastore, notify outbox, policy service, and connectors.">
        <button type="button" className="secondary" onClick={load}>Refresh</button>
      </PageHeader>
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      <div className="kpi-row">
        {tiles.map((t) => (
          <motionTile key={t.name} title={t.name} ok={t.ok} detail={t.detail} />
        ))}
      </div>
      {hl?.connectors && (
        <div className="card table-wrap" style={{ marginTop: 16, overflowX: "auto" }}>
          <h3 className="card-title">Connectors</h3>
          <table className="grid">
            <thead>
              <tr>
                <th>Service</th>
                <th>Channel</th>
                <th>Status</th>
                <th>Last success</th>
                <th>Queue</th>
              </tr>
            </thead>
            <tbody>
              {hl.connectors.map((x) => (
                <tr key={x.connector + x.channel}>
                  <td>{x.connector}</td>
                  <td>{x.channel}</td>
                  <td><span className={`pill ${x.available ? "status-active" : "critical"}`}>{x.available ? "healthy" : x.detail || "degraded"}</span></td>
                  <td className="muted">{fmtTs(x.last_event_at)}</td>
                  <td>{x.buffered_batches ?? "—"}</td>
                  {can(me, "connector.manage") ? (
                    <td>
                      <button type="button" className="secondary" onClick={async () => {
                        await api(`/api/admin/connectors/${x.channel}`, {
                          method: "POST",
                          body: JSON.stringify({ available: !x.available, reason: "console toggle (synthetic)" }),
                        });
                        load();
                      }}>{x.available ? "Simulate fail" : "Restore"}</button>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function motionTile({ title, ok, detail }: { title: string; ok: boolean; detail: string }) {
  return (
    <div className="card kpi-tile">
      <div className="kpi-label muted">{title}</div>
      <div><span className={`pill ${ok ? "status-active" : "high"}`}>{ok ? "up" : "check"}</span></div>
      <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>{detail}</div>
    </div>
  );
}