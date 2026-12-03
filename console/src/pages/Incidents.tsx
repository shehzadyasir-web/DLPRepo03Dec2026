import { CSSProperties, FormEvent, ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Incident, api } from "../api";
import { fmtTs } from "../lib/format";
import PageHeader from "../components/PageHeader";
import { redactSnippet } from "../lib/redact";

type Finding = { detector?: string; kind?: string; confidence?: string; snippet?: string; redacted?: string };
type IncidentDetail = Incident & {
  summary?: string | { findings?: Finding[]; text?: string };
  notes?: string[];
  rules?: { id: string; name: string }[];
  assignee?: string;
  resolution?: string;
  comments?: { ts: string; author: string; body: string }[];
  device?: string;
  event_ts?: string;
  lineage?: string[];
};

const STATUSES = ["open", "in_progress", "resolved", "false_positive", "accepted_risk"];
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
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<"newest" | "oldest">("newest");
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
    if (q.trim()) qs.set("q", q.trim());
    if (cursor) qs.set("cursor", String(cursor));
    try {
      const r = await api<{ items: Incident[]; next_cursor: number | null }>(`/api/incidents?${qs}`);
      setItems((prev) => (cursor ? [...prev, ...r.items] : r.items));
      setNextCursor(r.next_cursor);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Load failed");
    }
  }, [severity, status, channel, q]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  useEffect(() => {
    if (!openId) {
      setSelected(null);
      return;
    }
    api<IncidentDetail>(`/api/incidents/${encodeURIComponent(openId)}`)
      .then(setSelected)
      .catch((e) => setErr(e.message));
  }, [openId]);

  const sorted = useMemo(() => {
    const copy = [...items];
    copy.sort((a, b) => (sort === "newest" ? b.id.localeCompare(a.id) : a.id.localeCompare(b.id)));
    return copy;
  }, [items, sort]);

  function openDrawer(id: string) {
    setParams({ id });
  }

  function closeDrawer() {
    setParams({});
    setSelected(null);
  }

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

  return (
    <div>
      <PageHeader title="Incidents" description="Investigate policy matches with redacted findings by default." />
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      <form
        className="card"
        style={{ marginBottom: "1rem", display: "flex", flexWrap: "wrap", gap: "0.75rem", alignItems: "end" }}
        onSubmit={(e: FormEvent) => { e.preventDefault(); loadList(); }}
      >
        <label>
          <span className="muted">Search</span>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="user, dest, rule, INC-…" style={{ display: "block" }} />
        </label>
        <label>
          <span className="muted">Severity</span>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} style={{ display: "block" }}>
            <option value="">All</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label>
          <span className="muted">Status</span>
          <select value={status} onChange={(e) => setStatus(e.target.value)} style={{ display: "block" }}>
            <option value="">All</option>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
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
          <span className="muted">Sort</span>
          <select value={sort} onChange={(e) => setSort(e.target.value as "newest" | "oldest")} style={{ display: "block" }}>
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
          </select>
        </label>
        <button type="submit">Apply filters</button>
      </form>
      <div className="card" style={{ overflowX: "auto" }}>
        <table className="grid table-clickable">
          <thead>
            <tr>
              <th>ID</th>
              <th>Severity</th>
              <th>Channel</th>
              <th>Outcome</th>
              <th>Status</th>
              <th>User</th>
              <th>When</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((i) => (
              <tr key={i.id} onClick={() => openDrawer(i.id)} className={openId === i.id ? "row-active" : ""}>
                <td><code>{i.id}</code></td>
                <td><span className={`pill ${i.severity}`}>{i.severity}</span></td>
                <td>{i.channel}</td>
                <td>{i.outcome}</td>
                <td>{i.status}</td>
                <td className="muted">{i.user || "—"}</td>
                <td className="muted">{fmtTs(i.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {nextCursor && (
          <button type="button" className="secondary" style={{ marginTop: "0.75rem" }} onClick={() => loadList(nextCursor)}>
            Load more
          </button>
        )}
      </div>
      {selected && (
        <aside className="drawer" role="dialog" aria-label="Incident detail">
          <div className="drawer-head">
            <h2 style={{ margin: 0 }}><code>{selected.id}</code></h2>
            <button type="button" className="secondary" onClick={closeDrawer}>Close</button>
          </div>
          <p>
            <span className={`pill ${selected.severity}`}>{selected.severity}</span>{" "}
            <span className="pill status-active">{selected.status}</span>
          </p>
          <div className="drawer-tabs">
            {(["summary", "findings", "device"] as const).map((t) => (
              <button key={t} type="button" className={drawerTab === t ? "on" : ""} onClick={() => setDrawerTab(t)}>{t}</button>
            ))}
          </div>
          {drawerTab === "summary" && (
            <>
              <p className="muted">{typeof selected.summary === "string" ? selected.summary : selected.summary?.text || "—"}</p>
              <dl className="detail-list">
                <dt>Channel</dt><dd>{selected.channel}</dd>
                <dt>User</dt><dd>{selected.user || "—"}</dd>
                <dt>Destination</dt><dd>{selected.destination || "—"}</dd>
                <dt>Event time</dt><dd>{fmtTs(selected.event_ts || selected.created_at)}</dd>
                <dt>Assignee</dt><dd>{selected.assignee || "—"}</dd>
              </dl>
              <TimelineSection selected={selected} />
            </>
          )}
          {drawerTab === "findings" && <FindingsTab selected={selected} />}
          {drawerTab === "device" && (
            <dl className="detail-list">
              <dt>Device</dt><dd>{selected.device || "—"}</dd>
              <dt>User</dt><dd>{selected.user || "—"}</dd>
              <dt>Channel</dt><dd>{selected.channel}</dd>
            </dl>
          )}
          <ActionsSection title="Actions" busy={drawerBusy} onAssign={(assignee) => postAction(`/api/incidents/${selected.id}/assign`, { assignee })}
            onStatus={(st, resolution) => postAction(`/api/incidents/${selected.id}/status`, { status: st, resolution })}
            onComment={(body) => postAction(`/api/incidents/${selected.id}/comments`, { body })} />
        </aside>
      )}
    </div>
  );
}

function ActionsSection({ title, busy, onAssign, onStatus, onComment }: {
  title: string;
  busy: boolean;
  onAssign: (a: string) => void;
  onStatus: (s: string, r?: string) => void;
  onComment: (b: string) => void;
}) {
  const [assignee, setAssignee] = useState("");
  const [status, setStatus] = useState("in_progress");
  const [resolution, setResolution] = useState("");
  const [comment, setComment] = useState("");
  return (
    <div className="card" style={{ marginTop: "1rem" }}>
      <h3 style={{ marginTop: 0 }}>{title}</h3>
      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginBottom: "0.75rem" }}>
        <input value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="Assignee" />
        <button type="button" disabled={busy || !assignee.trim()} onClick={() => onAssign(assignee.trim())}>Assign</button>
      </div>
      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginBottom: "0.75rem" }}>
        <select value={status} onChange={(e) => setStatus(e.target.value)}>
          {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <input value={resolution} onChange={(e) => setResolution(e.target.value)} placeholder="Resolution note (if closing)" style={{ flex: "1 1 12rem" }} />
        <button type="button" disabled={busy} onClick={() => onStatus(status, resolution || undefined)}>Update status</button>
      </div>
      <motionComment busy={busy} comment={comment} setComment={setComment} onComment={onComment} />
    </div>
  );
}

function findingsFrom(d: IncidentDetail): Finding[] {
  if (d.summary && typeof d.summary === "object" && d.summary.findings) return d.summary.findings;
  return [{ detector: d.rules?.[0]?.name || "policy", snippet: typeof d.summary === "string" ? d.summary : "", confidence: "likely" }];
}

function FindingsTab({ selected }: { selected: IncidentDetail }) {
  const items = findingsFrom(selected);
  return (
    <div>
      {items.map((f, i) => (
        <motionCard key={i} className="card" style={{ marginBottom: 12 }}>
          <p><span className={`pill ${f.confidence === "high" ? "critical" : "medium"}`}>{f.detector || "detector"}</span></p>
          <p className="redacted">{redactSnippet(f.redacted || f.snippet || "", f.kind)}</p>
        </motionCard>
      ))}
      {selected.lineage?.length ? (
        <div>
          <h4 className="card-title">Asset lineage</h4>
          <ul className="tight">{selected.lineage.map((l, i) => <li key={i}>{l}</li>)}</ul>
        </div>
      ) : null}
    </div>
  );
}

function TimelineSection({ selected }: { selected: IncidentDetail }) {
  const events = [
    { ts: selected.created_at, label: "Incident created" },
    ...(selected.comments || []).map((c) => ({ ts: c.ts, label: `${c.author}: ${c.body}` })),
  ];
  return (
    <motionDiv>
      <h4 className="card-title">Activity</h4>
      <ul className="tight">{events.map((e, i) => <li key={i} className="muted">{fmtTs(e.ts)} — {e.label}</li>)}</ul>
    </motionDiv>
  );
}

function motionCard({ className, style, children }: { className: string; style?: CSSProperties; children: ReactNode }) {
  return <div className={className} style={style}>{children}</div>;
}

function motionDiv({ children }: { children: ReactNode }) {
  return <div>{children}</div>;
}

function motionComment({ busy, comment, setComment, onComment }: { busy: boolean; comment: string; setComment: (s: string) => void; onComment: (b: string) => void }) {
  return (
    <div style={{ display: "flex", gap: "0.5rem" }}>
      <input value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Add comment" style={{ flex: 1 }} />
      <button type="button" disabled={busy || !comment.trim()} onClick={() => { onComment(comment.trim()); setComment(""); }}>Post</button>
    </div>
  );
}