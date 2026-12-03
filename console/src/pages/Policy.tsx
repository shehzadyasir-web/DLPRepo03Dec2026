import { FormEvent, useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { Me, api } from "../api";
import { can } from "../lib/perm";

type ActivePolicy = {
  version: number;
  name: string;
  stale?: boolean;
  channels: Record<string, { mode: string; failure_mode: string }>;
  rules: { id: string; name: string; severity: string; action: string; channels: string[]; enabled?: boolean; custom?: boolean }[];
  custom_rule_refs?: string[];
  exceptions: { id: string; rule: string; owner: string; ticket?: string; expires: string; starts: string; justification?: string }[];
};

type VersionRow = { version: number; status: string; author: string; created_at: string; comment?: string };

type CustomRule = {
  id: string;
  name: string;
  enabled: boolean;
  rule_type: string;
  severity: string;
  action: string;
  channels: string[];
  spec: Record<string, unknown>;
  min_matches?: number;
};

const RULE_TYPES = ["regex", "keywords", "file_type", "data_id"];

export default function PolicyPage({ me }: { me: Me }) {
  const [active, setActive] = useState<ActivePolicy | null>(null);
  const [versions, setVersions] = useState<VersionRow[]>([]);
  const [catalog, setCatalog] = useState<CustomRule[]>([]);
  const [attachId, setAttachId] = useState("");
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
        const cr = await api<{ catalog: CustomRule[] }>("/api/policy/active/custom-rules").catch(() => ({ catalog: [] }));
        setCatalog(cr.catalog || []);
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
        <p className="muted">Active rules, custom detections, versions, and approval workflow.</p>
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
          <div className="card" style={{ marginBottom: "1rem", overflowX: "auto" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.5rem" }}>
              <h3 style={{ margin: 0 }}>Rules ({active.rules.length})</h3>
              {can(me, "policy.draft") && (
                <AttachExisting catalog={catalog} refs={active.custom_rule_refs || []} attachId={attachId} setAttachId={setAttachId}
                  onDone={(t) => { setMsg(t); reload(); }} />
              )}
            </div>
            <table className="grid">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Name</th>
                  <th>Severity</th>
                  <th>Action</th>
                  <th>Channels</th>
                  {can(me, "policy.draft") ? <th></th> : null}
                </tr>
              </thead>
              <tbody>
                {active.rules.map((r) => (
                  <tr key={r.id}>
                    <td><code>{r.id}</code>{r.custom || r.id.startsWith("CUST-") ? <span className="badge medium" style={{ marginLeft: 4 }}>custom</span> : null}</td>
                    <td>{r.name}</td>
                    <td><span className={`badge ${r.severity}`}>{r.severity}</span></td>
                    <td>{r.action}</td>
                    <td className="muted">{r.channels.join(", ")}</td>
                    {can(me, "policy.draft") && (r.custom || r.id.startsWith("CUST-")) ? (
                      <td>
                        <button type="button" className="secondary" onClick={async () => {
                          try {
                            const res = await api<{ draft_version: number }>("/api/policy/active/custom-rules/detach", {
                              method: "POST",
                              body: JSON.stringify({ rule_id: r.id, comment: `detach ${r.id}` }),
                            });
                            setMsg(`Detached ${r.id}; draft v${res.draft_version} — test and approve.`);
                            reload();
                          } catch (e) {
                            setErr(e instanceof Error ? e.message : "Detach failed");
                          }
                        }}>Remove from policy</button>
                      </td>
                    ) : can(me, "policy.draft") ? <td /> : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {can(me, "policy.draft") && (
            <CustomRuleEditor onSaved={(t) => { setMsg(t); reload(); }} existing={catalog} />
          )}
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

function AttachExisting({ catalog, refs, attachId, setAttachId, onDone }: {
  catalog: CustomRule[];
  refs: string[];
  attachId: string;
  setAttachId: (s: string) => void;
  onDone: (t: string) => void;
}) {
  const available = catalog.filter((r) => !refs.includes(r.id));
  if (!available.length) return null;
  return (
    <div style={{ display: "flex", gap: "0.35rem", alignItems: "center" }}>
      <select value={attachId} onChange={(e) => setAttachId(e.target.value)}>
        <option value="">Attach existing rule…</option>
        {available.map((r) => <option key={r.id} value={r.id}>{r.id} — {r.name}</option>)}
      </select>
      <button type="button" className="secondary" disabled={!attachId} onClick={async () => {
        const res = await api<{ draft_version: number }>("/api/policy/active/custom-rules/attach", {
          method: "POST",
          body: JSON.stringify({ rule_id: attachId, comment: `attach ${attachId}` }),
        });
        onDone(`Attached ${attachId}; draft v${res.draft_version} — test and approve.`);
      }}>Attach</button>
    </div>
  );
}

function CustomRuleEditor({ onSaved, existing }: { onSaved: (t: string) => void; existing: CustomRule[] }) {
  const [id, setId] = useState("CUST-");
  const [name, setName] = useState("");
  const [ruleType, setRuleType] = useState("keywords");
  const [pattern, setPattern] = useState("");
  const [keywords, setKeywords] = useState("");
  const [extensions, setExtensions] = useState("pdf,docx");
  const [severity, setSeverity] = useState("medium");
  const [action, setAction] = useState("alert");
  const [channels, setChannels] = useState("email,endpoint");
  const [testText, setTestText] = useState("");
  const [testOut, setTestOut] = useState("");
  const [err, setErr] = useState("");

  const spec = () => {
    if (ruleType === "regex" || ruleType === "data_id") return { pattern };
    if (ruleType === "keywords") return { keywords: keywords.split(",").map((x) => x.trim()).filter(Boolean) };
    return { extensions: extensions.split(",").map((x) => x.trim()).filter(Boolean) };
  };

  const ruleBody = () => ({
    id: id.trim().toUpperCase(),
    name: name || id,
    rule_type: ruleType,
    severity,
    action,
    channels: channels.split(",").map((x) => x.trim()).filter(Boolean),
    spec: ruleType === "data_id" ? { ...spec(), validator: "luhn" } : spec(),
    enabled: true,
  });

  async function testLive() {
    setErr("");
    try {
      const r = await api<{ matched: boolean; count: number; hits: string[] }>("/api/policy/custom-rules/test", {
        method: "POST",
        body: JSON.stringify({ rule: ruleBody(), text: testText }),
      });
      setTestOut(r.matched ? `Matched (${r.count}): ${r.hits.join(", ")}` : `No match (${r.count} hits)`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Test failed");
    }
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      const r = await api<{ draft_version: number }>("/api/policy/custom-rules", {
        method: "POST",
        body: JSON.stringify({ ...ruleBody(), attach: true, comment: `custom rule ${id}` }),
      });
      onSaved(`Saved ${id}; policy draft v${r.draft_version} — test and get approver sign-off.`);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Save failed");
    }
  }

  async function cloneRule(r: CustomRule) {
    setId(`${r.id}-COPY`.slice(0, 20));
    setName(`${r.name} (copy)`);
    setRuleType(r.rule_type);
    setSeverity(r.severity);
    setAction(r.action);
    setChannels(r.channels.join(","));
    if (r.spec.pattern) setPattern(String(r.spec.pattern));
    if (r.spec.keywords) setKeywords((r.spec.keywords as string[]).join(", "));
  }

  return (
    <form className="card" style={{ marginBottom: "1rem" }} onSubmit={save}>
      <h3>Add custom rule</h3>
      <p className="muted">Saves to the rule catalog and attaches to the active policy via a new draft (test → approve → signed bundle).</p>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(180px,1fr))", gap: "0.5rem" }}>
        <input required value={id} onChange={(e) => setId(e.target.value)} placeholder="CUST-001" />
        <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Display name" />
        <select value={ruleType} onChange={(e) => setRuleType(e.target.value)}>
          {RULE_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
          {["low", "medium", "high", "critical"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select value={action} onChange={(e) => setAction(e.target.value)}>
          {["alert", "warn", "block", "quarantine"].map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
        <input value={channels} onChange={(e) => setChannels(e.target.value)} placeholder="channels" />
      </div>
      {(ruleType === "regex" || ruleType === "data_id") && (
        <input value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="Regex pattern" style={{ width: "100%", marginTop: "0.5rem" }} />
      )}
      {ruleType === "keywords" && (
        <input value={keywords} onChange={(e) => setKeywords(e.target.value)} placeholder="keyword1, keyword2" style={{ width: "100%", marginTop: "0.5rem" }} />
      )}
      {ruleType === "file_type" && (
        <input value={extensions} onChange={(e) => setExtensions(e.target.value)} placeholder="pdf, docx" style={{ width: "100%", marginTop: "0.5rem" }} />
      )}
      <textarea value={testText} onChange={(e) => setTestText(e.target.value)} rows={3} placeholder="Sample text to test" style={{ width: "100%", marginTop: "0.5rem" }} />
      <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.5rem", flexWrap: "wrap" }}>
        <button type="button" className="secondary" onClick={testLive}>Test sample</button>
        <button type="submit">Save, attach &amp; create draft</button>
        {existing.slice(0, 5).map((r) => (
          <button key={r.id} type="button" className="secondary" onClick={() => cloneRule(r)}>Clone {r.id}</button>
        ))}
      </div>
      {testOut && <p className="muted">{testOut}</p>}
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
    </form>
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
      onDone("Sample tested against the active policy.");
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Test failed");
    }
  }

  return (
    <form className="card" style={{ marginTop: "1rem" }} onSubmit={run}>
      <h3>Test sample (active policy)</h3>
      <p className="muted">Synthetic data only. Requires step-up MFA when configured.</p>
      <textarea value={text} onChange={(ev) => setText(ev.target.value)} rows={5} style={{ width: "100%" }} placeholder="Paste synthetic text" />
      <input value={reason} onChange={(ev) => setReason(ev.target.value)} placeholder="Reason (audited)" style={{ width: "100%", marginTop: "0.5rem" }} />
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      <button type="submit" style={{ marginTop: "0.5rem" }}>Run test</button>
    </form>
  );
}