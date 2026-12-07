import { useEffect, useMemo, useState } from "react";
import PageHeader from "../components/PageHeader";
import KpiTile from "../components/KpiTile";
import { fmtTs, relativeTime } from "../lib/format";
import { Incident, api } from "../api";

type SilenceEpisode = {
  id: string;
  disposition?: string;
  owner?: string;
  notes?: string;
  review_until?: string;
  opened_at?: string;
  silent_since?: string;
};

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
  device_group?: string | null;
  update_ring?: string | null;
  silence_episode?: SilenceEpisode;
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
  const [groupFilter, setGroupFilter] = useState("");

  const reload = () => {
    api<AgentsResp>("/api/agents")
      .then((resp) => {
        setData(resp);
        if (selected) {
          const fresh = resp.items.find((a) => a.agent_id === selected.agent_id);
          if (fresh) setSelected(fresh);
        }
      })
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
  const groups = useMemo(() => {
    const g = new Set<string>();
    (data?.items ?? []).forEach((a) => { if (a.device_group) g.add(a.device_group); });
    return [...g].sort();
  }, [data]);
  const rows = useMemo(
    () => (data?.items ?? []).filter((a) => !groupFilter || a.device_group === groupFilter),
    [data, groupFilter],
  );

  const isolate = async (aid: string, unisolate: boolean) => {
    const reason = window.prompt(unisolate ? "Reason to release isolation (min 10 chars):" : "Reason to isolate host (min 10 chars):");
    if (!reason || reason.trim().length < 10) return;
    setErr("");
    try {
      const path = `/api/agents/${encodeURIComponent(aid)}/${unisolate ? "unisolate" : "isolate"}`;
      await api(path, { method: "POST", body: JSON.stringify({ reason: reason.trim() }) });
      reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "isolate command failed");
    }
  };

  const setRing = async (aid: string, ring: string) => {
    setErr("");
    try {
      await api("/api/agents/" + encodeURIComponent(aid) + "/ring", { method: "POST", body: JSON.stringify({ ring }) });
      reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "ring update failed");
    }
  };

  const respondSilence = async (aid: string, disposition: string) => {
    const note = window.prompt(
      `Notes for silence response (${disposition}, min 10 characters):`,
    );
    if (!note || note.trim().length < 10) return;
    let owner: string | undefined;
    let reviewUntil: string | undefined;
    if (disposition === "accept_risk") {
      owner = window.prompt("Owner for accepted risk (required):") || undefined;
      if (!owner?.trim()) return;
      const days = window.prompt("Review in how many days? (default 30):", "30");
      const d = parseInt(days || "30", 10);
      reviewUntil = new Date(Date.now() + d * 86400000).toISOString();
    }
    setErr("");
    try {
      await api(`/api/agents/${encodeURIComponent(aid)}/silence/respond`, {
        method: "POST",
        body: JSON.stringify({
          disposition,
          note: note.trim(),
          owner: owner?.trim(),
          review_until: reviewUntil,
        }),
      });
      reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "silence response failed");
    }
  };

  return (
    <div className={selected ? "incident-split with-drawer" : ""}>
      <div>
        <PageHeader title="Agents" description="Endpoint fleet health, policy bundle versions, and enrollment.">
          <button type="button" className="secondary" onClick={reload}>Refresh</button>
        </PageHeader>
        {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
        {groups.length > 0 && (
          <label className="muted" style={{ display: "inline-flex", gap: 8, marginBottom: 12, alignItems: "center" }}>
            Device group
            <select value={groupFilter} onChange={(e) => setGroupFilter(e.target.value)}>
              <option value="">All groups</option>
              {groups.map((g) => <option key={g} value={g}>{g}</option>)}
            </select>
          </label>
        )}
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
                <th>Group</th>
                <th>Ring</th>
                <th>OS</th>
                <th>Version</th>
                <th>Last seen</th>
                <th>Policy serial</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 ? (
                <tr><td colSpan={8} className="empty-state">Install the MSI or Linux agent to enroll endpoints.</td></tr>
              ) : null}
              {rows.map((a) => (
                <tr key={a.agent_id} className={selected?.agent_id === a.agent_id ? "row-active" : ""} onClick={() => setSelected(a)}>
                  <td><strong>{a.host}</strong></td>
                  <td className="muted">{a.device_group || "—"}</td>
                  <td className="muted">{a.update_ring || "broad"}</td>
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
            <dt>Device group</dt><dd>{selected.device_group || "—"}</dd>
            <dt>Update ring</dt>
            <dd>
              {selected.update_ring || "broad"}
              <span style={{ marginLeft: 8 }}>
                {["pilot", "broad"].map((ring) => (
                  <button key={ring} type="button" className="secondary" style={{ marginRight: 6 }}
                    onClick={() => setRing(selected.agent_id, ring)}>{ring}</button>
                ))}
              </span>
            </dd>
            <dt>OS</dt><dd>{selected.os || "—"}</dd>
            <dt>Version</dt><dd>{selected.version || "—"}</dd>
            <dt>Last check-in</dt><dd>{relativeTime(selected.last_seen)}</dd>
            <dt>Channels</dt><dd>{selected.channels ? Object.keys(selected.channels).join(", ") : "endpoint"}</dd>
            <dt>Tamper events</dt><dd>{selected.tamper_count ?? 0}</dd>
            {selected.stale && (
              <>
                <dt>Silence episode</dt>
                <dd>
                  {selected.silence_episode ? (
                    <span className="muted">
                      {selected.silence_episode.id}
                      {selected.silence_episode.disposition
                        ? ` · ${selected.silence_episode.disposition}`
                        : " · undocumented"}
                    </span>
                  ) : (
                    <span className="muted">No episode yet — run check or respond below.</span>
                  )}
                </dd>
              </>
            )}
          </dl>
          {selected.stale && (
            <div style={{ marginBottom: 16 }}>
              <h4 className="card-title">Silence response</h4>
              <p className="muted" style={{ fontSize: 13 }}>
                Document why this endpoint is still silent (PCI 5.3.5). Requires MFA step-up.
              </p>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {(["acknowledge", "investigate", "resolve", "accept_risk"] as const).map((d) => (
                  <button key={d} type="button" className="secondary" onClick={() => respondSilence(selected.agent_id, d)}>
                    {d.replace("_", " ")}
                  </button>
                ))}
              </div>
            </div>
          )}
          <h4 className="card-title">Recent incidents</h4>
          <ul className="tight">
            {recent.map((i) => <li key={i.id}><code>{i.id}</code> · {i.severity} · {relativeTime(i.created_at)}</li>)}
            {recent.length === 0 ? <li className="muted">No incidents for this host in the current window.</li> : null}
          </ul>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 16 }}>
            <button type="button" disabled={selected.status !== "active"} onClick={() => isolate(selected.agent_id, false)}>Isolate network</button>
            <button type="button" className="secondary" onClick={() => isolate(selected.agent_id, true)}>Release isolation</button>
          </div>
          <p className="muted" style={{ marginTop: 16 }}>Enrollment tokens and release promotion remain on the fleet admin API.</p>
        </aside>
      )}
    </div>
  );
}