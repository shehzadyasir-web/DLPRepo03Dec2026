import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Incident, api } from "../api";
import { fmtTs } from "../lib/format";

type IncidentDetail = Incident & {
  summary?: string;
  notes?: string[];
  rules?: { id: string; name: string }[];
  assignee?: string;
  resolution?: string;
  comments?: { ts: string; author: string; body: string }[];
  device?: string;
  event_ts?: string;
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
      <h1>Incidents</h1>
      <p className="muted">Policy matches across channels (redacted summaries).</p>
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
                <td><span className={`badge ${i.severity}`}>{i.severity}</span></td>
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
          <p><span className={`badge ${selected.severity}`}>{selected.severity}</span> · {selected.channel} · {selected.status}</p>
          <p className="muted">{selected.summary}</p>
          {selected.rules?.length ? (
            <div>
              <strong>Rules</strong>
              <ul className="tight">{selected.rules.map((r) => <li key={r.id}><code>{r.id}</code> {r.name}</li>)}</ul>
            </div>
          ) : null}
          <dl className="detail-list">
            <dt>User</dt><dd>{selected.user || "—"}</dd>
            <dt>Destination</dt><dd>{selected.destination || "—"}</dd>
            <dt>Event time</dt><dd>{fmtTs(selected.event_ts || selected.created_at)}</dd>
            <dt>Assignee</dt><dd>{selected.assignee || "—"}</dd>
          </dl>
          {selected.comments?.length ? (
            <div>
              <strong>Comments</strong>
              <ul className="tight">
                {selected.comments.map((c, idx) => (
                  <li key={idx} className="muted">{fmtTs(c.ts)} — {c.author}: {c.body}</li>
                ))}
              </ul>
            </div>
          ) : null}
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

function motionComment({ busy, comment, setComment, onComment }: { busy: boolean; comment: string; setComment: (s: string) => void; onComment: (b: string) => void }) {
  return (
    <div style={{ display: "flex", gap: "0.5rem" }}>
      <input value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Add comment" style={{ flex: 1 }} />
      <button type="button" disabled={busy || !comment.trim()} onClick={() => { onComment(comment.trim()); setComment(""); }}>Post</button>
    </div>
  );
}