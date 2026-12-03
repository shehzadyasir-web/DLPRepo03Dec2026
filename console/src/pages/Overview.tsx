import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Overview, api } from "../api";

export default function OverviewPage() {
  const [data, setData] = useState<Overview | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api<Overview>("/api/overview")
      .then(setData)
      .catch((e) => setErr(e.message));
  }, []);

  return (
    <div>
      <h1>Overview</h1>
      <p className="muted">Fleet and incident posture at a glance.</p>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(180px,1fr))", gap: "1rem", marginTop: "1rem" }}>
        <Metric label="Open backlog" value={data?.open_total} />
        <Metric label="Incidents (24h)" value={data?.new_24h} />
        <Metric label="Healthy agents" value={data?.agents?.healthy} suffix={data?.agents?.enrolled ? ` / ${data.agents.enrolled}` : undefined} />
      </div>
      <p style={{ marginTop: "1.5rem" }}>
        <Link to="/incidents">Review incidents →</Link> · <Link to="/compliance">Compliance evidence →</Link>
      </p>
    </div>
  );
}

function Metric({ label, value, suffix }: { label: string; value?: number; suffix?: string }) {
  return (
    <div className="card">
      <div className="muted">{label}</div>
      <div style={{ fontSize: "2rem", fontWeight: 600 }}>{value ?? "—"}{suffix ?? ""}</div>
    </div>
  );
}