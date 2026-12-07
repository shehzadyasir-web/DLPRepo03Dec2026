import { useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import KpiTile from "../components/KpiTile";
import { fmtTs } from "../lib/format";
import { Me, api } from "../api";
import { can } from "../lib/perm";

type Health = {
  coverage?: Record<string, unknown>;
  connectors?: { connector: string; channel: string; available: boolean; detail?: string; last_event_at?: string; buffered_batches?: number }[];
  policy_service?: { available: boolean; last_error?: string };
  database?: { dialect: string; driver?: string };
  integrations?: { queue_depth?: number; durable_outbox?: boolean; siem?: boolean; webhook?: boolean; email_recipients?: number };
  audit_forward?: { enabled?: boolean; healthy?: boolean; http?: string; syslog?: string; sent?: number; last_success_at?: string; last_error?: string };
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
          value={(hl?.coverage as { policy_stale_agents?: number })?.policy_stale_agents ?? 0}
          hint={`${(hl?.coverage as { policy_stale_agents?: number })?.policy_stale_agents ?? 0} stale agents`}
        />
        <KpiTile
          label="Audit forward"
          value={afLabel}
          hint={
            af?.enabled
              ? `${af.sent ?? 0} sent · last OK ${af.last_success_at || "—"}${af.last_error && !af.healthy ? ` · ${af.last_error}` : ""}`
              : "Set DLP_AUDIT_FORWARD_URL or DLP_AUDIT_FORWARD_SYSLOG"
          }
        />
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
                <th></th>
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