import { useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import KpiTile from "../components/KpiTile";
import { fmtTs } from "../lib/format";
import { Me, api } from "../api";
import { can } from "../lib/perm";

type Health = {
  coverage?: Record<string, unknown>;
  connectors?: { connector: string; channel: string; available: boolean; degraded?: boolean; detail?: string; last_event_at?: string; buffered_batches?: number }[];
  policy_service?: { available: boolean; last_error?: string };
  database?: { dialect: string; driver?: string };
  integrations?: { queue_depth?: number; durable_outbox?: boolean; siem?: boolean; webhook?: boolean; email_recipients?: number };
  audit_forward?: { enabled?: boolean; healthy?: boolean; http?: string; syslog?: string; sent?: number; last_success_at?: string; last_error?: string };
  siem_forward?: {
    enabled?: boolean;
    healthy?: boolean;
    queue_depth?: number;
    destinations?: { id: string; name: string; transport?: string; healthy?: boolean; queue_depth?: number; last_success_at?: string; last_error?: string }[];
  };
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

  const dbDetail = hl?.database ? `${hl.database.dialect} (${hl.database.driver || "default"})` : "loading…";
  const outboxDepth = hl?.integrations?.queue_depth ?? 0;
  const outboxDetail = hl?.integrations ? `depth ${outboxDepth}` : "not configured";
  const policyOk = hl?.policy_service?.available !== false;
  const af = hl?.audit_forward;
  const afLabel = !af?.enabled ? "off" : af.healthy ? "healthy" : "degraded";

  return (
    <div>
      <PageHeader title="Health" description="Operational posture for API, datastore, notify outbox, policy service, and connectors.">
        <button type="button" className="secondary" onClick={load}>Refresh</button>
      </PageHeader>
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      <div className="kpi-row health-kpi-row">
        <KpiTile label="API" value="up" hint="Console origin" />
        <KpiTile label="Database" value={hl?.database?.dialect ? "up" : "…"} hint={dbDetail} />
        <KpiTile label="Notify outbox" value={outboxDepth < 50 ? "ok" : "high"} hint={outboxDetail} />
        <KpiTile label="Policy compiler" value={policyOk ? "up" : "down"} hint={hl?.policy_service?.last_error || "serving bundles"} />
        <KpiTile
          label="Agent ingest"
          value={(hl?.coverage as { heartbeat_stale_agents?: number })?.heartbeat_stale_agents ?? 0}
          hint={`${(hl?.coverage as { heartbeat_stale_agents?: number })?.heartbeat_stale_agents ?? 0} stale agents (heartbeat)`}
        />
        <KpiTile
          label="SIEM forward"
          value={hl?.siem_forward?.enabled ? (hl.siem_forward.healthy ? "healthy" : "degraded") : "off"}
          hint={
            hl?.siem_forward?.enabled
              ? `${hl.siem_forward.destinations?.length ?? 0} dest · queue ${hl.siem_forward.queue_depth ?? 0}`
              : "Admin → SIEM or env bootstrap"
          }
        />
      </div>
      {hl?.siem_forward?.destinations && hl.siem_forward.destinations.length > 0 && (
        <div className="card table-wrap" style={{ marginTop: 16 }}>
          <h3 className="card-title">SIEM destinations</h3>
          <table className="grid">
            <thead>
              <tr>
                <th>Name</th>
                <th>Transport</th>
                <th>Health</th>
                <th>Queue</th>
                <th>Last success</th>
              </tr>
            </thead>
            <tbody>
              {hl.siem_forward.destinations.map((d) => (
                <tr key={d.id}>
                  <td>{d.name}</td>
                  <td>{d.transport}</td>
                  <td>{d.healthy ? "healthy" : "degraded"}</td>
                  <td>{d.queue_depth ?? 0}</td>
                  <td>{d.last_success_at ? fmtTs(d.last_success_at) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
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
                <th></th>
              </tr>
            </thead>
            <tbody>
              {hl.connectors.map((x) => (
                <tr key={x.connector + x.channel}>
                  <td>{x.connector}</td>
                  <td>{x.channel}</td>
                  <td><span className={`pill ${!x.available ? "critical" : x.degraded ? "status-degraded" : "status-active"}`}>{!x.available ? (x.detail || "unavailable") : x.degraded ? "degraded" : "healthy"}</span></td>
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
                  ) : (
                    <td />
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}