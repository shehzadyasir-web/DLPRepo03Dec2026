import { useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { fmtTs } from "../lib/format";
import { Me, api } from "../api";
import { can } from "../lib/perm";

type Health = {
  coverage?: {
    fail_open_misses?: { reported?: boolean; count?: number; note?: string };
    unsigned_binaries?: { warning?: boolean; note?: string };
    policy_stale_agents?: number;
    usb?: { enforcement?: string; note?: string };
  };
  connectors?: { connector: string; channel: string; available: boolean; detail?: string; last_event_at?: string; buffered_batches?: number }[];
  policy_service?: { available: boolean; last_error?: string };
  database?: { dialect: string; driver?: string };
  gaps?: { ts: string; connector: string; detail: string; buffered_events?: number; resolved_at?: string }[];
};

export default function HealthPage({ me }: { me: Me }) {
  const [hl, setHl] = useState<Health | null>(null);
  const [cov, setCov] = useState<Record<string, unknown> | null>(null);
  const [err, setErr] = useState("");

  const load = () => {
    Promise.all([
      api<Health>("/api/health"),
      api<Record<string, unknown>>("/api/coverage").catch(() => ({})),
    ])
      .then(([h, c]) => {
        setHl(h);
        setCov(c);
      })
      .catch((e) => setErr(e.message));
  };

  useEffect(() => {
    load();
  }, []);

  const c = hl?.coverage || {};

  return (
    <div>
      <PageHeader title="Health &amp; coverage">
        <p className="muted">Connector posture, coverage matrix, and simulated enforcement chips (served by Flask; not yet in Go).</p>
      </PageHeader>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(160px,1fr))", gap: "0.75rem", marginBottom: "1rem" }}>
        <Chip title="Fail-open misses" value={c.fail_open_misses?.reported ? String(c.fail_open_misses.count ?? 0) : "—"} tone={c.fail_open_misses?.count ? "bad" : "ok"} />
        <Chip title="Policy stale agents" value={String(c.policy_stale_agents ?? 0)} tone={(c.policy_stale_agents ?? 0) > 0 ? "bad" : "ok"} />
        <Chip title="USB enforcement" value={(c.usb?.enforcement || "—").replace(/_/g, " ")} tone="warn" />
        <Chip title="Policy service" value={hl?.policy_service?.available ? "up" : "down"} tone={hl?.policy_service?.available ? "ok" : "bad"} />
      </div>
      {hl?.connectors && (
        <div className="card" style={{ marginBottom: "1rem", overflowX: "auto" }}>
          <h3 style={{ marginTop: 0 }}>Connectors</h3>
          <table className="grid">
            <thead>
              <tr>
                <th>Name</th>
                <th>Channel</th>
                <th>Status</th>
                <th>Last event</th>
                <th>Buffered</th>
                {can(me, "connector.manage") ? <th></th> : null}
              </tr>
            </thead>
            <tbody>
              {hl.connectors.map((x) => (
                <tr key={x.connector + x.channel}>
                  <td>{x.connector}</td>
                  <td>{x.channel}</td>
                  <td><span className={`badge ${x.available ? "low" : "critical"}`}>{x.available ? "available" : x.detail || "down"}</span></td>
                  <td className="muted">{fmtTs(x.last_event_at)}</td>
                  <td>{x.buffered_batches ?? "—"}</td>
                  {can(me, "connector.manage") ? (
                    <td>
                      <button
                        type="button"
                        className="secondary"
                        onClick={async () => {
                          try {
                            await api(`/api/admin/connectors/${x.channel}`, {
                              method: "POST",
                              body: JSON.stringify({
                                available: !x.available,
                                reason: "simulated outage from console",
                              }),
                            });
                            load();
                          } catch (e) {
                            setErr(String(e));
                          }
                        }}
                      >
                        {x.available ? "Simulate outage" : "Restore + replay"}
                      </button>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {cov && Object.keys(cov).length > 0 && (
        <div className="card">
          <h3>Coverage by channel</h3>
          {Object.entries(cov).map(([ch, raw]) => (
            <details key={ch} style={{ marginBottom: "0.5rem" }}>
              <summary><strong>{ch}</strong></summary>
              <pre style={{ whiteSpace: "pre-wrap", fontSize: "0.85rem" }}>{JSON.stringify(raw, null, 2)}</pre>
            </details>
          ))}
        </div>
      )}
    </div>
  );
}

function Chip({ title, value, tone }: { title: string; value: string; tone: "ok" | "bad" | "warn" }) {
  const cls = tone === "bad" ? "critical" : tone === "warn" ? "medium" : "low";
  return (
    <div className="card">
      <div className="muted">{title}</div>
      <div style={{ fontSize: "1.35rem", fontWeight: 600 }}><span className={`badge ${cls}`}>{value}</span></div>
    </div>
  );
}