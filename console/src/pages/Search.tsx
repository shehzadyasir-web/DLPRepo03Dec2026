import { FormEvent, useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { api } from "../api";

type Hit = {
  incident_id?: string;
  channel?: string;
  excerpt?: string;
  snippet?: string;
  path?: string;
};

export default function SearchPage() {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<Hit[]>([]);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  useEffect(() => {
    api<{ enabled: boolean }>("/api/search/policy")
      .then((r) => setEnabled(r.enabled))
      .catch(() => setEnabled(false));
  }, []);

  async function run(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setMsg("");
    setHits([]);
    try {
      const r = await api<{ query: string; hits: Hit[] }>(`/api/search?q=${encodeURIComponent(q.trim())}`);
      setHits(r.hits || []);
      setMsg(`${(r.hits || []).length} result(s)`);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Search failed");
    }
  }

  if (enabled === null) {
    return <p className="muted">Loading search policy…</p>;
  }

  return (
    <div>
      <PageHeader
        title="Search"
        description="Investigator search across incidents and policy-gated evidence copies (shadow index)."
      />
      {!enabled ? (
        <div className="card empty-state">
          <h3 className="card-title">Disabled by policy</h3>
          <p className="muted">
            Full-text / forensic search is off. Enable <code>search.enabled</code> in the active policy YAML
            (shadow copy feature, PDPA-gated) to use this page.
          </p>
        </div>
      ) : (
        <>
          <form className="card" onSubmit={run} style={{ display: "flex", flexWrap: "wrap", gap: 12, marginBottom: 16 }}>
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Query (min 2 characters)"
              style={{ flex: "1 1 16rem" }}
              required
              minLength={2}
            />
            <button type="submit">Search</button>
          </form>
          {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
          {msg && <p className="muted">{msg}</p>}
          <div className="card table-wrap">
            <table className="grid">
              <thead>
                <tr>
                  <th>Incident</th>
                  <th>Channel</th>
                  <th>Excerpt</th>
                </tr>
              </thead>
              <tbody>
                {hits.map((h, i) => (
                  <tr key={`${h.incident_id}-${i}`}>
                    <td><code>{h.incident_id || "—"}</code></td>
                    <td className="muted">{h.channel || "—"}</td>
                    <td className="muted" style={{ maxWidth: 480 }}>{h.snippet || h.excerpt || h.path || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!hits.length && q ? <p className="muted empty-state">No matches.</p> : null}
          </div>
        </>
      )}
    </div>
  );
}