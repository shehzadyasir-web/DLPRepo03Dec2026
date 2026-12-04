import { FormEvent, ReactNode, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import PageHeader from "../components/PageHeader";
import SlideOver from "../components/SlideOver";
import { Me, api } from "../api";
import { can } from "../lib/perm";
import { highlightMatch } from "../lib/redact";

type BuiltinDetector = {
  name: string;
  type: string;
  confidence: string;
  enabled: boolean;
};

type CustomRule = {
  id: string;
  name: string;
  enabled: boolean;
  rule_type: string;
  severity: string;
  action: string;
  channels: string[];
  spec: Record<string, unknown>;
};

const RULE_TYPES = ["regex", "keywords", "file_type", "data_id"];
export default function DetectionPage({ me }: { me: Me }) {
  const [catalog, setCatalog] = useState<CustomRule[]>([]);
  const [tab, setTab] = useState<"rules" | "detectors" | "edm">("rules");
  const [edmItems, setEdmItems] = useState<{ id: string; name: string; kind: string; hash_count?: number; chunk_count?: number }[]>([]);
  const [builtin, setBuiltin] = useState<BuiltinDetector[]>([]);
  const [builderOpen, setBuilderOpen] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  async function reload() {
    setErr("");
    try {
      const cr = await api<{ items: CustomRule[] }>("/api/policy/custom-rules");
      setCatalog(cr.items || []);
      const ed = await api<{ items: typeof edmItems }>("/api/edm/indexes");
      setEdmItems(ed.items || []);
      const det = await api<{ items: BuiltinDetector[] }>("/api/detectors/builtin");
      setBuiltin(det.items || []);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load rules");
    }
  }

  useEffect(() => {
    reload();
  }, []);

  async function deleteRule(id: string) {
    if (!confirm(`Delete ${id}? Uses ?detach_policies=1 when referenced.`)) return;
    try {
      await api(`/api/policy/custom-rules/${encodeURIComponent(id)}?detach_policies=1`, { method: "DELETE" });
      setMsg(`Deleted ${id}`);
      reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Delete failed");
    }
  }

  return (
    <div>
      <PageHeader title="Detection rules" description="Built-in packs and custom detections for policy attachment.">
        {can(me, "policy.draft") ? (
          <button type="button" onClick={() => setBuilderOpen(true)}>+ New custom rule</button>
        ) : null}
      </PageHeader>
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      {msg && <p className="muted">{msg}</p>}
      <div className="segmented" style={{ marginBottom: 16 }}>
        <button type="button" className={tab === "rules" ? "on" : ""} onClick={() => setTab("rules")}>Rules</button>
        <button type="button" className={tab === "detectors" ? "on" : ""} onClick={() => setTab("detectors")}>Detectors</button>
        <button type="button" className={tab === "edm" ? "on" : ""} onClick={() => setTab("edm")}>EDM / fingerprints</button>
      </div>
      {tab === "edm" ? (
        <EdmPanel me={me} items={edmItems} onDone={() => { setMsg("EDM index updated"); reload(); }} />
      ) : tab === "detectors" ? (
        <BuiltinDetectors items={builtin} />
      ) : (
        <div className="card table-wrap">
          <table className="grid">
            <thead>
              <tr>
                <th>ID</th>
                <th>Name</th>
                <th>Type</th>
                <th>Severity</th>
                <th>Action</th>
                <th>Channels</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {catalog.map((r) => (
                <tr key={r.id}>
                  <td><code>{r.id}</code></td>
                  <td>{r.name}</td>
                  <td className="muted">{r.rule_type}</td>
                  <td><span className={`pill ${r.severity}`}>{r.severity}</span></td>
                  <td>{r.action}</td>
                  <td className="muted">{r.channels?.join(", ")}</td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    {can(me, "policy.draft") ? (
                      <>
                        <button type="button" className="secondary" onClick={() => setBuilderOpen(true)}>Edit</button>{" "}
                        <Link to="/policy">Attach</Link>{" "}
                        <button type="button" className="secondary" onClick={() => deleteRule(r.id)}>Delete</button>
                      </>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!catalog.length ? (
            <motionEmpty onNew={() => setBuilderOpen(true)} canDraft={can(me, "policy.draft")} />
          ) : null}
        </div>
      )}
      {builderOpen ? (
        <RuleBuilder
          onClose={() => setBuilderOpen(false)}
          onSaved={(t) => {
            setMsg(t);
            setBuilderOpen(false);
            reload();
          }}
        />
      ) : null}
    </div>
  );
}

function BuiltinDetectors({ items }: { items: BuiltinDetector[] }) {
  if (!items.length) {
    return (
      <div className="card empty-state">
        <p>No built-in detectors loaded.</p>
      </div>
    );
  }
  return (
    <div className="card table-wrap">
      <table className="grid">
        <thead>
          <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Confidence</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {items.map((d) => (
            <tr key={d.name}>
              <td><code>{d.name}</code></td>
              <td className="muted">{d.type}</td>
              <td><span className={`pill ${d.confidence === "high" ? "low" : "medium"}`}>{d.confidence}</span></td>
              <td><span className={`pill ${d.enabled ? "status-active" : "high"}`}>{d.enabled ? "enabled" : "off"}</span></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function motionEmpty({ onNew, canDraft }: { onNew: () => void; canDraft: boolean }) {
  return (
    <motionDiv className="empty-state">
      <p>No custom rules in the catalog yet.</p>
      {canDraft ? <button type="button" onClick={onNew}>+ New custom rule</button> : null}
    </motionDiv>
  );
}

function motionDiv({ className, children }: { className: string; children: ReactNode }) {
  return <div className={className}>{children}</div>;
}

function RuleBuilder({ onClose, onSaved }: { onClose: () => void; onSaved: (t: string) => void }) {
  const [id, setId] = useState("CUST-");
  const [name, setName] = useState("");
  const [ruleType, setRuleType] = useState("keywords");
  const [pattern, setPattern] = useState("");
  const [keywords, setKeywords] = useState("");
  const [extensions, setExtensions] = useState("pdf,docx");
  const [severity, setSeverity] = useState("medium");
  const [action, setAction] = useState("alert");
  const [channels, setChannels] = useState("email,endpoint");
  const [testText, setTestText] = useState("Sample: tok-test-4111 1111 1111 1111");
  const [highlight, setHighlight] = useState("");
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
    const { text, matches } = highlightMatch(testText, ruleType === "keywords" ? keywords : pattern, ruleType === "regex" || ruleType === "data_id");
    setHighlight(text);
    if (!matches) {
      try {
        const r = await api<{ matched: boolean; hits: string[] }>("/api/policy/custom-rules/test", {
          method: "POST",
          body: JSON.stringify({ rule: ruleBody(), text: testText }),
        });
        setHighlight(r.matched ? `Server: ${r.hits.join(", ")}` : "No server match");
      } catch (e) {
        setErr(e instanceof Error ? e.message : "Test failed");
      }
    }
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    try {
      const r = await api<{ draft_version: number }>("/api/policy/custom-rules", {
        method: "POST",
        body: JSON.stringify({ ...ruleBody(), attach: false, comment: `custom rule ${id}` }),
      });
      onSaved(`Saved ${id}; attach from Policies (draft v${r.draft_version} if attached).`);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Save failed");
    }
  }

  return (
    <SlideOver
      title="Custom rule builder"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="secondary" onClick={onClose}>Cancel</button>
          <button type="button" onClick={save}>Save rule</button>
        </>
      }
    >
      <p className="muted">Synthetic test data only. Active-policy attachment creates an approval draft.</p>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20 }}>
        <div>
          <h4 className="section-label" style={{ color: "var(--text-muted)" }}>Rule definition</h4>
          <div style={{ display: "grid", gap: 8 }}>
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
            <input value={channels} onChange={(e) => setChannels(e.target.value)} placeholder="email, web, usb, clipboard, cloud" />
            {(ruleType === "regex" || ruleType === "data_id") && (
              <input value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="Pattern" />
            )}
            {ruleType === "keywords" && (
              <input value={keywords} onChange={(e) => setKeywords(e.target.value)} placeholder="keyword1, keyword2" />
            )}
            {ruleType === "file_type" && (
              <input value={extensions} onChange={(e) => setExtensions(e.target.value)} placeholder="pdf, docx" />
            )}
          </div>
        </div>
        <div>
          <h4 className="section-label" style={{ color: "var(--text-muted)" }}>Test on sample</h4>
          <textarea value={testText} onChange={(e) => setTestText(e.target.value)} rows={8} style={{ width: "100%" }} />
          <button type="button" className="secondary" style={{ marginTop: 8 }} onClick={testLive}>Run test</button>
          {highlight && (
            <pre className="card" style={{ marginTop: 12, whiteSpace: "pre-wrap", fontSize: 13 }}>{highlight}</pre>
          )}
        </div>
      </div>
      {err && <p style={{ color: "var(--trend-down-fg)", marginTop: 12 }}>{err}</p>}
    </SlideOver>
  );
}

function EdmPanel({ me, items, onDone }: { me: Me; items: { id: string; name: string; kind: string; hash_count?: number; chunk_count?: number }[]; onDone: () => void }) {
  const [name, setName] = useState("");
  const [err, setErr] = useState("");
  if (!can(me, "policy.draft")) {
    return <p className="muted">Policy author role required to upload EDM indexes.</p>;
  }
  async function upload(kind: "exact" | "document", file: File | null) {
    setErr("");
    if (!name.trim() || !file) { setErr("Name and file required"); return; }
    const fd = new FormData();
    fd.set("name", name.trim());
    fd.set("file", file);
    const path = kind === "exact" ? "/api/edm/indexes/exact" : "/api/edm/indexes/document";
    const token = sessionStorage.getItem("dlp_session");
    const res = await fetch(path, { method: "POST", headers: token ? { Authorization: `Bearer ${token}` } : {}, body: fd });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error((body as { error?: string }).error || res.statusText);
    onDone();
  }
  return (
    <div>
      <p className="muted">Upload customer values (one per line) or a document. Only salted hashes are stored; attach identifiers via Policy YAML using returned <code>policy_identifier</code>.</p>
      <motionEdmForm name={name} setName={setName} onUpload={upload} err={err} setErr={setErr} />
      <div className="card table-wrap" style={{ marginTop: 16 }}>
        <table className="grid">
          <thead><tr><th>ID</th><th>Name</th><th>Kind</th><th>Size</th></tr></thead>
          <tbody>
            {items.map((i) => (
              <tr key={i.id}>
                <td><code>{i.id}</code></td>
                <td>{i.name}</td>
                <td>{i.kind}</td>
                <td className="muted">{i.hash_count ?? i.chunk_count ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function motionEdmForm({ name, setName, onUpload, err, setErr }: {
  name: string; setName: (s: string) => void;
  onUpload: (kind: "exact" | "document", f: File | null) => Promise<void>;
  err: string; setErr: (s: string) => void;
}) {
  return (
    <div className="card" style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "end" }}>
      <label>Name <input value={name} onChange={(e) => setName(e.target.value)} placeholder="customer-accounts" /></label>
      <label>Exact values file (txt)
        <input type="file" accept=".txt,.csv" onChange={(e) => {
          const f = e.target.files?.[0] ?? null;
          onUpload("exact", f).catch((x) => setErr(x instanceof Error ? x.message : "upload failed"));
        }} />
      </label>
      <label>Document fingerprint
        <input type="file" onChange={(e) => {
          const f = e.target.files?.[0] ?? null;
          onUpload("document", f).catch((x) => setErr(x instanceof Error ? x.message : "upload failed"));
        }} />
      </label>
      {err ? <p style={{ color: "var(--trend-down-fg)" }}>{err}</p> : null}
    </div>
  );
}