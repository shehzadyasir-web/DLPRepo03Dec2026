import { useEffect, useMemo, useState } from "react";
import PageHeader from "../components/PageHeader";
import { fmtTs, relativeTime } from "../lib/format";
import { api } from "../api";

type AuditEntry = {
  seq: number;
  ts: string;
  actor: string;
  action: string;
  target?: string;
  detail?: Record<string, unknown>;
  hash?: string;
  prev_hash?: string;
};

function auditCat(action: string): string {
  return action.split(".")[0] || action;
}

export default function AuditPage() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [chain, setChain] = useState<{ ok?: boolean; checked?: number } | null>(null);
  const [err, setErr] = useState("");
  const [q, setQ] = useState("");
  const [cat, setCat] = useState("");

  useEffect(() => {
    Promise.all([
      api<{ entries: AuditEntry[] }>("/api/audit?limit=300"),
      api<{ ok: boolean; checked: number }>("/api/audit/verify"),
    ])
      .then(([a, v]) => { setEntries(a.entries); setChain(v); })
      .catch((e) => setErr(e.message));
  }, []);

  const cats = useMemo(() => [...new Set(entries.map((e) => auditCat(e.action)))].sort(), [entries]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return entries.filter((e) => {
      if (cat && auditCat(e.action) !== cat) return false;
      if (!needle) return true;
      return [e.actor, e.action, e.target, JSON.stringify(e.detail)].join(" ").toLowerCase().includes(needle);
    });
  }, [entries, q, cat]);

  async function exportCsv() {
    const hdr = ["seq", "ts", "actor", "action", "target", "detail", "prev_hash", "hash"];
    const lines = [hdr.join(",")];
    for (const e of rows) {
      lines.push(hdr.map((k) => csv(String((e as Record<string, unknown>)[k] ?? ""))).join(","));
    }
    const blob = new Blob([lines.join("\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "audit-export.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div>
      <PageHeader title="Audit" description={`Immutable hash-chain log${chain?.ok === false ? " — chain verification failed" : ""}.`}>
        <button type="button" className="secondary" onClick={exportCsv}>Export CSV</button>
      </PageHeader>
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      {chain && <p className="muted">Chain OK: {chain.ok ? "yes" : "no"} · {chain.checked} entries checked</p>}
      <div className="card" style={{ marginBottom: 16, display: "flex", flexWrap: "wrap", gap: 12, alignItems: "end" }}>
        <label>
          <span className="muted">Search</span>
          <input value={q} onChange={(e) => setQ(e.target.value)} style={{ display: "block", minWidth: 200 }} />
        </label>
        <label>
          <span className="muted">Action type</span>
          <select value={cat} onChange={(e) => setCat(e.target.value)} style={{ display: "block" }}>
            <option value="">All</option>
            {cats.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </label>
        <span className="muted">{rows.length} entries</span>
      </div>
      <div className="card table-wrap" style={{ overflowX: "auto", maxHeight: "70vh" }}>
        <table className="grid table-sticky">
          <thead>
            <tr>
              <th>When</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Object</th>
              <th>Summary</th>
              <th>Hash</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.seq}>
                <td className="nowrap" title={fmtTs(e.ts)}>{relativeTime(e.ts)}</td>
                <td>{e.actor}</td>
                <td><code>{e.action}</code></td>
                <td>{e.target || "—"}</td>
                <td className="muted" style={{ maxWidth: 220 }}>{trunc(JSON.stringify(e.detail || {}))}</td>
                <td className="muted" style={{ fontSize: 11 }}>{e.hash ? `${e.hash.slice(0, 10)}…` : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function trunc(s: string, n = 80) { return s.length > n ? `${s.slice(0, n)}…` : s; }
function csv(v: string) {
  if (/^[=+\-@\t\r]/.test(v)) return `'${v}`;
  return v.includes(",") ? `"${v.replace(/"/g, '""')}"` : v;
}