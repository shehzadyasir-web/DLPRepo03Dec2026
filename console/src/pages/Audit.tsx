import { useEffect, useMemo, useState } from "react";
import PageHeader from "../components/PageHeader";
import { fmtTs } from "../lib/format";
import { api } from "../api";

type AuditEntry = {
  seq: number;
  ts: string;
  actor: string;
  action: string;
  target?: string;
  detail?: Record<string, unknown>;
};

function auditCat(action: string): string {
  return action.split(".")[0] || action;
}

export default function AuditPage() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [err, setErr] = useState("");
  const [q, setQ] = useState("");
  const [cat, setCat] = useState("");
  const [deniedOnly, setDeniedOnly] = useState(false);

  useEffect(() => {
    api<{ entries: AuditEntry[] }>("/api/audit?limit=300")
      .then((r) => setEntries(r.entries))
      .catch((e) => setErr(e.message));
  }, []);

  const cats = useMemo(() => [...new Set(entries.map((e) => auditCat(e.action)))].sort(), [entries]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return entries.filter((e) => {
      if (cat && auditCat(e.action) !== cat) return false;
      if (deniedOnly && e.action !== "access.denied") return false;
      if (!needle) return true;
      return [e.actor, e.action, e.target, JSON.stringify(e.detail)].join(" ").toLowerCase().includes(needle);
    });
  }, [entries, q, cat, deniedOnly]);

  return (
    <div>
      <PageHeader title="Audit log">
        <p className="muted">Tamper-evident security events. Chain verification stays on Flask (`/api/audit/verify`).</p>
      </PageHeader>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      <div className="card" style={{ marginBottom: "1rem", display: "flex", flexWrap: "wrap", gap: "0.75rem", alignItems: "end" }}>
        <label>
          <span className="muted">Search</span>
          <input value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search audit" style={{ display: "block", minWidth: "12rem" }} />
        </label>
        <label>
          <span className="muted">Category</span>
          <select value={cat} onChange={(e) => setCat(e.target.value)} style={{ display: "block" }}>
            <option value="">All</option>
            {cats.map((c) => (
              <option key={c} value={c}>{c}</option>
            ))}
          </select>
        </label>
        <label className="muted" style={{ display: "flex", gap: "0.35rem", alignItems: "center" }}>
          <input type="checkbox" checked={deniedOnly} onChange={(e) => setDeniedOnly(e.target.checked)} />
          Access denied only
        </label>
        <span className="muted">{rows.length} of {entries.length} entries</span>
      </div>
      <div className="card" style={{ overflowX: "auto" }}>
        <table className="grid">
          <thead>
            <tr>
              <th>Seq</th>
              <th>Time</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Target</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.seq}>
                <td className="muted">{e.seq}</td>
                <td className="nowrap">{fmtTs(e.ts)}</td>
                <td>{e.actor}</td>
                <td><code>{e.action}</code></td>
                <td>{e.target || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}