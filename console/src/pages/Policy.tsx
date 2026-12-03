import { FormEvent, useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { Me, api } from "../api";
import { can } from "../lib/perm";

type ActivePolicy = {
  version: number;
  name: string;
  stale?: boolean;
  channels: Record<string, { mode: string; failure_mode: string }>;
  rules: { id: string; name: string; severity: string; action: string; channels: string[] }[];
  exceptions: { id: string; rule: string; owner: string; ticket?: string; expires: string; starts: string; justification?: string }[];
};

type VersionRow = { version: number; status: string; author: string; created_at: string; comment?: string };

export default function PolicyPage({ me }: { me: Me }) {
  const [active, setActive] = useState<ActivePolicy | null>(null);
  const [versions, setVersions] = useState<VersionRow[]>([]);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  async function reload() {
    setErr("");
    try {
      const a = await api<ActivePolicy>("/api/policy/active");
      setActive(a);
      if (can(me, "policy.read")) {
        const v = await api<{ versions: VersionRow[] }>("/api/policy/versions");
        setVersions(v.versions);
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load policy");
    }
  }

  useEffect(() => {
    reload();
  }, []);

  return (
    <div>
      <PageHeader title="Policy">
        <p className="muted">Active rules, versions, and draft workflow (mutations stay on the management API until fully ported to Go).</p>
      </PageHeader>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      {msg && <p className="muted">{msg}</p>}
      {active && (
        <>
          <div className="card" style={{ marginBottom: "1rem" }}>
            <h2 style={{ marginTop: 0 }}>
              Active v{active.version} · {active.name}
              {active.stale ? <span className="badge high" style={{ marginLeft: "0.5rem" }}>stale</span> : null}
            </h2>
            <table className="grid">
              <thead>
                <tr>
                  <th>Channel</th>
                  <th>Mode</th>
                  <th>If policy unavailable</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(active.channels).map(([ch, s]) => (
                  <tr key={ch}>
                    <td>{ch}</td>
                    <td><span className={`badge ${s.mode === "enforce" ? "high" : "medium"}`}>{s.mode}</span></td>
                    <td>{s.failure_mode}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="card" style={{ marginBottom: "1rem" }}>
            <h3>Rules ({active.rules.length})</h3>
            <ul className="tight">
              {active.rules.map((r) => (
                <li key={r.id}>
                  <code>{r.id}</code> {r.name} — {r.severity}, {r.action} [{r.channels.join(", ")}]
                </li>
              ))}
            </ul>
          </div>
          {can(me, "policy.read") && (
            <div className="card">
              <h3>Versions</h3>
              <table className="grid">
                <thead>
                  <tr>
                    <th>Ver</th>
                    <th>Status</th>
                    <th>Author</th>
                    <th>Created</th>
                    <th>Comment</th>
                  </tr>
                </thead>
                <tbody>
                  {versions.map((v) => (
                    <tr key={v.version}>
                      <td>{v.version}</td>
                      <td>{v.status}</td>
                      <td>{v.author}</td>
                      <td className="muted">{v.created_at}</td>
                      <td>{v.comment || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {can(me, "policy.draft") && <SampleTester onDone={(t) => setMsg(t)} />}
        </>
      )}
    </div>
  );
}

function SampleTester({ onDone }: { onDone: (t: string) => void }) {
  const [text, setText] = useState("");
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");

  async function run(e: FormEvent) {
    e.preventDefault();
    setErr("");
    if (reason.trim().length < 10) {
      setErr("Reason must be at least 10 characters (audited).");
      return;
    }
    if (!text.trim()) {
      setErr("Paste synthetic sample text.");
      return;
    }
    try {
      await api("/api/policy/test-sample", { method: "POST", body: JSON.stringify({ text, reason: reason.trim() }) });
      onDone("Sample tested — see server response in legacy console JSON panel if you need full detail.");
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Test failed");
    }
  }

  return (
    <form className="card" style={{ marginTop: "1rem" }} onSubmit={run}>
      <h3>Test sample</h3>
      <p className="muted">Synthetic data only. Requires step-up MFA when configured.</p>
      <textarea value={text} onChange={(ev) => setText(ev.target.value)} rows={5} style={{ width: "100%" }} placeholder="Paste synthetic text" />
      <input value={reason} onChange={(ev) => setReason(ev.target.value)} placeholder="Reason (audited)" style={{ width: "100%", marginTop: "0.5rem" }} />
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      <button type="submit" style={{ marginTop: "0.5rem" }}>Run test</button>
    </form>
  );
}