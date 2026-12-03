import { useEffect, useState } from "react";
import { Incident, api } from "../api";

export default function IncidentsPage() {
  const [items, setItems] = useState<Incident[]>([]);
  const [err, setErr] = useState("");

  useEffect(() => {
    api<{ items: Incident[] }>("/api/incidents?limit=50")
      .then((r) => setItems(r.items))
      .catch((e) => setErr(e.message));
  }, []);

  return (
    <div>
      <h1>Incidents</h1>
      <p className="muted">Latest policy matches across channels (redacted summaries).</p>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      <IncidentsTable items={items} />
    </div>
  );
}

function IncidentsTable({ items }: { items: Incident[] }) {
  return (
    <div className="card" style={{ marginTop: "1rem", overflowX: "auto" }}>
      <table className="grid">
        <thead>
          <tr>
            <th>ID</th>
            <th>Severity</th>
            <th>Channel</th>
            <th>Outcome</th>
            <th>Status</th>
            <th>User</th>
          </tr>
        </thead>
        <tbody>
          {items.map((i) => (
            <tr key={i.id}>
              <td><code>{i.id}</code></td>
              <td><span className={`badge ${i.severity}`}>{i.severity}</span></td>
              <td>{i.channel}</td>
              <td>{i.outcome}</td>
              <td>{i.status}</td>
              <td className="muted">{i.user || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}