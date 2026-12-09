import { FormEvent, ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Incident, api } from "../api";
import { fmtTs, relativeTime } from "../lib/format";
import { uamLabel } from "../lib/uam";
import PageHeader from "../components/PageHeader";
import { redactSnippet } from "../lib/redact";
import { buildLineage } from "../lib/lineage";

type Finding = { detector?: string; part?: string; kind?: string; confidence?: string; count?: number;
  samples_redacted?: string[]; snippet?: string; redacted?: string; data_class?: string };
type SummaryObj = { findings?: Finding[]; text?: string; attributes?: Record<string, unknown>;
  destinations?: string[]; host?: string; enforcement?: string };
type IncidentDetail = Incident & {
  summary?: string | SummaryObj;
  rules?: { id: string; name: string }[];
  assignee?: string;
  resolution?: string;
  comments?: { ts: string; author: string; body: string }[];
  device?: string;
  event_ts?: string;
  effective_action?: string;
  desired_action?: string;
  outcome?: string;
  checklist?: { item: string; done: boolean; at?: string; by?: string }[];
  created_at: string;
  updated_at?: string;
};

const STATUS_TABS = ["", "open", "in_progress", "resolved", "false_positive", "accepted_risk", "expired"] as const;
const SEVERITIES = ["critical", "high", "medium", "low"];
const CHANNELS = ["network", "email", "endpoint", "cloud"];

export default function IncidentsPage() {
  const [params, setParams] = useSearchParams();
  const [items, setItems] = useState<Incident[]>([]);
  const [nextCursor, setNextCursor] = useState<number | null>(null);
  const [err, setErr] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [channel, setChannel] = useState("");
  const [eventType, setEventType] = useState(() => params.get("event_type") || "");
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [drawerBusy, setDrawerBusy] = useState(false);
  const [drawerTab, setDrawerTab] = useState<"summary" | "findings" | "device">("summary");

  const openId = params.get("id");

  const loadList = useCallback(async (cursor?: number | null) => {
    setErr("");
    const qs = new URLSearchParams({ limit: "50" });
    if (severity) qs.set("severity", severity);
    if (status) qs.set("status", status);
    if (channel) qs.set("channel", channel);
    if (eventType) qs.set("event_type", eventType);
    if (q.trim()) qs.set("q", q.trim());
    if (cursor) qs.set("cursor", String(cursor));
    try {
      const r = await api<{ items: Incident[]; next_cursor: number | null }>(`/api/incidents?${qs}`);
      setItems((prev) => (cursor ? [...prev, ...r.items] : r.items));
      setNextCursor(r.next_cursor);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Load failed");
    }
  }, [severity, status, channel, eventType, q]);

  useEffect(() => { loadList(); }, [loadList]);

  useEffect(() => {
    if (!openId) { setSelected(null); return; }
    api<IncidentDetail>(`/api/incidents/${encodeURIComponent(openId)}`)
      .then(setSelected)
      .catch((e) => setErr(e.message));
  }, [openId]);

  function openDrawer(id: string) { setParams({ id }); }
  function closeDrawer() { setParams({}); setSelected(null); }

  async function postAction(path: string, body: Record<string, unknown>) {
    setDrawerBusy(true);
    try {
      const detail = await api<IncidentDetail>(path, { method: "POST", body: JSON.stringify(body) });
      setSelected(detail);
      await loadList();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Action failed");
    } finally {
      setDrawerBusy(false);
    }
  }

  const lineage = useMemo(() => {
    if (!selected) return [];
    const sum = selected.summary;
    return typeof sum === "object" ? buildLineage(sum, selected.channel) : [];
  }, [selected]);

  return (
    <div>
      <PageHeader title="Incidents" description="Investigate with redacted findings, timeline, and assign/status actions." />
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      <div className="tab-row">
        {STATUS_TABS.map((s) => (
          <button key={s || "all"} type="button" className={status === s ? "on" : ""} onClick={() => setStatus(s)}>
            {s ? s.replace("_", " ") : "All"}
          </button>
        ))}
      </div>
      <form className="card" style={{ marginBottom: 16, display: "flex", flexWrap: "wrap", gap: 12, alignItems: "end" }}
        onSubmit={(e: FormEvent) => { e.preventDefault(); loadList(); }}>
        <label>
          <span className="muted">Search</span>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="user, rule, INC-…" style={{ display: "block" }} />
        </label>
        <label>
          <span className="muted">Severity</span>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} style={{ display: "block" }}>
            <option value="">All</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label>
          <span className="muted">Channel</span>
          <select value={channel} onChange={(e) => setChannel(e.target.value)} style={{ display: "block" }}>
            <option value="">All</option>
            {CHANNELS.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </label>
        <label>
          <span className="muted">Activity</span>
          <select value={eventType} onChange={(e) => setEventType(e.target.value)} style={{ display: "block" }}>
            <option value="">All</option>
            <option value="log_sensitive_data">Sensitive data in logs</option>
          </select>
        </label>
        <button type="submit">Apply</button>
      </form>
      <div className="tab-row" style={{ marginBottom: 12 }}>
        <button type="button" className={eventType === "log_sensitive_data" ? "on" : ""}
          onClick={() => setEventType(eventType === "log_sensitive_data" ? "" : "log_sensitive_data")}>
          Sensitive data in logs
        </button>
      </div>
      <div className={`incident-split${selected ? " with-drawer" : ""}`}>
        <div className="card table-wrap" style={{ overflowX: "auto" }}>
          <table className="grid table-clickable table-sticky">
            <thead>
              <tr>
                <th>Finding</th>
                <th>Location</th>
                <th>When</th>
                <th>Channel</th>
                <th>Activity</th>
                <th>Severity</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {items.map((i) => (
                <tr key={i.id} onClick={() => openDrawer(i.id)} className={openId === i.id ? "row-active" : ""}>
                  <td className="incident-finding-cell">
                    <code className="incident-id" title={i.id}>{i.id}</code>
                    <span className="muted"> · {i.outcome}</span>
                  </td>
                  <td className="muted">{i.destination || "—"}</td>
                  <td className="muted">{relativeTime(i.created_at)}</td>
                  <td>{i.channel}</td>
                  <td className="muted" title={i.event_type}>{uamLabel(i.event_type)}</td>
                  <td><span className={`pill ${i.severity}`}>{i.severity}</span></td>
                  <td><span className="pill status-active">{i.status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
          {nextCursor && (
            <button type="button" className="secondary" style={{ marginTop: 12 }} onClick={() => loadList(nextCursor)}>Load more</button>
          )}
        </div>
        {selected && (
          <aside className="drawer" role="dialog" aria-label="Incident detail">
            <DrawerBody selected={selected} tab={drawerTab} setTab={setDrawerTab} lineage={lineage}
              busy={drawerBusy} onClose={closeDrawer}
              onAssign={(a) => postAction(`/api/incidents/${selected.id}/assign`, { assignee: a })}
              onStatus={(st, res) => postAction(`/api/incidents/${selected.id}/status`, { status: st, resolution: res })}
              onComment={(b) => postAction(`/api/incidents/${selected.id}/comments`, { body: b })}
              onFalsePositive={() => postAction(`/api/incidents/${selected.id}/status`, { status: "false_positive", resolution: "Marked false positive from console" })}
              onTicket={(reason) => postAction(`/api/incidents/${encodeURIComponent(selected.id)}/ticket`, { reason })}
            />
          </aside>
        )}
      </div>
    </div>
  );
}

function DrawerBody({ selected, tab, setTab, lineage, busy, onClose, onAssign, onStatus, onComment, onFalsePositive, onTicket }: {
  selected: IncidentDetail;
  tab: "summary" | "findings" | "device";
  setTab: (t: "summary" | "findings" | "device") => void;
  lineage: string[];
  busy: boolean;
  onClose: () => void;
  onAssign: (a: string) => void;
  onStatus: (s: string, r?: string) => void;
  onComment: (b: string) => void;
  onFalsePositive: () => void;
  onTicket: (reason: string) => void;
}) {
  const [assignee, setAssignee] = useState("");
  const [status, setStatus] = useState(selected.status);
  const [resolution, setResolution] = useState("");
  const [comment, setComment] = useState("");
  const findings = findingsFrom(selected);
  const sum = typeof selected.summary === "object" ? selected.summary : undefined;

  const timeline = useMemo(() => {
    const ev: { ts: string; label: string }[] = [{ ts: selected.created_at, label: "Incident created" }];
    if (selected.effective_action) ev.push({ ts: selected.created_at, label: `Action applied: ${selected.effective_action}` });
    if (sum?.enforcement) ev.push({ ts: selected.updated_at || selected.created_at, label: sum.enforcement });
    (selected.checklist || []).filter((c) => c.done).forEach((c) => ev.push({ ts: c.at || selected.created_at, label: `Checklist: ${c.item}` }));
    (selected.comments || []).forEach((c) => ev.push({ ts: c.ts, label: `${c.author}: ${c.body}` }));
    return ev.sort((a, b) => a.ts.localeCompare(b.ts));
  }, [selected, sum]);

  return (
    <>
      <div className="drawer-head">
        <div style={{ minWidth: 0, flex: 1 }}>
          <h2 style={{ margin: 0 }}>{selected.rules?.[0]?.name || "Incident"}</h2>
          <code className="incident-id" title={selected.id}>{selected.id}</code>
        </div>
        <button type="button" className="secondary" onClick={onClose}>Close</button>
      </div>
      <p>
        <span className={`pill ${selected.severity}`}>{selected.severity}</span>{" "}
        <span className="pill status-active">{selected.status}</span>{" "}
        <span className="pill medium">{selected.outcome}</span>
      </p>
      <div className="drawer-tabs">
        {(["summary", "findings", "device"] as const).map((t) => (
          <button key={t} type="button" className={tab === t ? "on" : ""} onClick={() => setTab(t)}>{t}</button>
        ))}
      </div>
      {tab === "summary" && (
        <>
          <dl className="detail-list">
            <dt>Channel</dt><dd>{selected.channel}</dd>
            <dt>User</dt><dd>{selected.user || "—"}</dd>
            <dt>Destination</dt><dd>{selected.destination || "—"}</dd>
            <dt>Policy</dt><dd>{selected.rules?.map((r) => r.name).join(", ") || "—"}</dd>
            <dt>Assignee</dt><dd>{selected.assignee || "—"}</dd>
          </dl>
          <h4 className="card-title">Activity timeline</h4>
          <ul className="timeline">{timeline.map((e, i) => <li key={i}><span className="muted">{relativeTime(e.ts)}</span> — {e.label}</li>)}</ul>
        </>
      )}
      {tab === "findings" && (
        <div>
          {findings.map((f, i) => (
            <MotionCard key={i} className="card" style={{ marginBottom: 12 }}>
              <span className={`pill ${f.confidence === "high" ? "critical" : "medium"}`}>{f.detector || "detector"}</span>
              <p className="redacted" style={{ marginTop: 8 }}>{showFinding(f)}</p>
            </MotionCard>
          ))}
          {lineage.length > 0 && (
            <div>
              <h4 className="card-title">Asset lineage</h4>
              <ul className="tight">{lineage.map((l, i) => <li key={i}>{l}</li>)}</ul>
            </div>
          )}
        </div>
      )}
      {tab === "device" && (
        <dl className="detail-list">
            <dt>Device</dt><dd>{selected.device || sum?.host || "—"}</dd>
            <dt>User</dt><dd>{selected.user || "—"}</dd>
          <dt>Channel</dt><dd>{selected.channel}</dd>
        </dl>
      )}
      <MotionActions busy={busy} assignee={assignee} setAssignee={setAssignee} status={status} setStatus={setStatus}
        resolution={resolution} setResolution={setResolution} comment={comment} setComment={setComment}
        onAssign={onAssign} onStatus={onStatus} onComment={onComment} onFalsePositive={onFalsePositive}
        onTicket={onTicket} incidentId={selected.id} />
    </>
  );
}

function MotionActions(props: {
  busy: boolean;
  assignee: string;
  setAssignee: (s: string) => void;
  status: string;
  setStatus: (s: string) => void;
  resolution: string;
  setResolution: (s: string) => void;
  comment: string;
  setComment: (s: string) => void;
  onAssign: (a: string) => void;
  onStatus: (s: string, r?: string) => void;
  onComment: (b: string) => void;
  onFalsePositive: () => void;
  onTicket: (reason: string) => void;
  incidentId: string;
}) {
  const { busy, assignee, setAssignee, status, setStatus, resolution, setResolution, comment, setComment,
    onAssign, onStatus, onComment, onFalsePositive, onTicket, incidentId } = props;
  return (
    <div className="card" style={{ marginTop: 16 }}>
      <h3 className="card-title">Actions</h3>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
        <input value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="Assignee" />
        <button type="button" disabled={busy || !assignee.trim()} onClick={() => onAssign(assignee.trim())}>Assign</button>
        <button type="button" className="secondary" disabled={busy} onClick={onFalsePositive}>Mark false positive</button>
        <button type="button" className="secondary" disabled={busy} onClick={() => {
          const reason = window.prompt("ITSM ticket reason / reference (min 10 chars):");
          if (reason && reason.trim().length >= 10) onTicket(reason.trim());
        }}>Create ticket</button>
      </div>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
        <select value={status} onChange={(e) => setStatus(e.target.value)}>
          {STATUS_TABS.filter(Boolean).map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <input value={resolution} onChange={(e) => setResolution(e.target.value)} placeholder="Resolution note" style={{ flex: "1 1 10rem" }} />
        <button type="button" disabled={busy} onClick={() => onStatus(status, resolution || undefined)}>Set status</button>
      </div>
      <div style={{ display: "flex", gap: 8 }}>
        <input value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Comment" style={{ flex: 1 }} />
        <button type="button" disabled={busy || !comment.trim()} onClick={() => { onComment(comment.trim()); setComment(""); }}>Post</button>
      </div>
    </div>
  );
}

function showFinding(f: Finding): string {
  if (f.samples_redacted?.length) return f.samples_redacted.join(" · ");
  return redactSnippet(f.redacted || f.snippet || "", f.kind || f.data_class);
}

function findingsFrom(d: IncidentDetail): Finding[] {
  if (d.summary && typeof d.summary === "object" && d.summary.findings?.length) return d.summary.findings;
  return [{ detector: d.rules?.[0]?.name || "policy", snippet: typeof d.summary === "string" ? d.summary : "", confidence: "likely" }];
}

function MotionCard({ className, style, children }: { className: string; style?: React.CSSProperties; children: ReactNode }) {
  return <div className={className} style={style}>{children}</div>;
}