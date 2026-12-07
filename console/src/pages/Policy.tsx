import { FormEvent, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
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
const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;

function customRuleSummary(cr: CustomRule | undefined): string {
  if (!cr) return "";
  const spec = cr.spec || {};
  if (cr.rule_type === "regex" && typeof spec.pattern === "string") {
    return `regex · ${spec.pattern.length > 48 ? `${spec.pattern.slice(0, 48)}…` : spec.pattern}`;
  }
  if (cr.rule_type === "keywords" && Array.isArray(spec.keywords)) {
    return `keywords · ${(spec.keywords as string[]).slice(0, 4).join(", ")}`;
  }
  if (cr.rule_type === "file_type" && Array.isArray(spec.extensions)) {
    return `file types · ${(spec.extensions as string[]).join(", ")}`;
  }
  return cr.rule_type;
}

export default function PolicyPage({ me }: { me: Me }) {
  const [active, setActive] = useState<ActivePolicy | null>(null);
  const [versions, setVersions] = useState<VersionRow[]>([]);
  const [catalog, setCatalog] = useState<CustomRule[]>([]);
  const [attachId, setAttachId] = useState("");
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [expandedCats, setExpandedCats] = useState<Set<string>>(() => new Set());
  const [expandedRules, setExpandedRules] = useState<Set<string>>(() => new Set());
  const [ruleFilter, setRuleFilter] = useState("");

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

  const rulesBySeverity = useMemo(() => {
    if (!active) return new Map<string, ActivePolicy["rules"]>();
    const map = new Map<string, ActivePolicy["rules"]>();
    for (const sev of SEVERITY_ORDER) map.set(sev, []);
    for (const r of active.rules) {
      const bucket = map.get(r.severity) || [];
      bucket.push(r);
      map.set(r.severity, bucket);
    }
    return map;
  }, [active]);

  const catalogById = useMemo(() => Object.fromEntries(catalog.map((c) => [c.id, c])), [catalog]);

  function toggleCat(sev: string) {
    setExpandedCats((prev) => {
      const next = new Set(prev);
      if (next.has(sev)) next.delete(sev);
      else next.add(sev);
      return next;
    });
  }

  function toggleRule(id: string) {
    setExpandedRules((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function expandAll() {
    if (!active) return;
    setExpandedCats(new Set(SEVERITY_ORDER));
  }

  function collapseAll() {
    setExpandedCats(new Set());
    setExpandedRules(new Set());
  }

  return (
    <div>
      <PageHeader title="Policies" description="Active policy bundles, channel scope, and approval workflow.">
        <Link to="/detection">+ Custom rule</Link>
      </PageHeader>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      {msg && <p className="muted">{msg}</p>}
      {active && (
        <>
          <div className="card table-wrap" style={{ marginBottom: "1rem", overflowX: "auto" }}>
            <table className="grid table-sticky">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Channels</th>
                  <th>Rules</th>
                  <th>Default action</th>
                  <th>Status</th>
                  <th>Updated</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                <tr className="row-active">
                  <td><strong>{active.name}</strong></td>
                  <td className="muted">{Object.keys(active.channels).join(", ")}</td>
                  <td>{active.rules.length} ({active.custom_rule_refs?.length || 0} custom)</td>
                  <td>mixed</td>
                  <td><span className={`pill ${active.stale ? "high" : "status-active"}`}>{active.stale ? "stale" : "active"}</span></td>
                  <td className="muted">v{active.version}</td>
                  <td><button type="button" className="secondary" onClick={reload}>Open</button></td>
                </tr>
                {versions.filter((v) => v.status !== "active").slice(0, 5).map((v) => (
                  <tr key={v.version}>
                    <td>{active.name}</td>
                    <td className="muted">—</td>
                    <td>—</td>
                    <td>—</td>
                    <td><span className="pill medium">{v.status}</span></td>
                    <td className="muted">{v.created_at}</td>
                    <td className="muted">{v.author}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="card" style={{ marginBottom: "1rem", overflowX: "auto" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.5rem" }}>
              <h3 style={{ margin: 0 }}>Rules ({active.rules.length})</h3>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <label className="muted" style={{ fontSize: 13 }}>
                  Filter{" "}
                  <input
                    value={ruleFilter}
                    onChange={(e) => setRuleFilter(e.target.value)}
                    placeholder="id or name…"
                    style={{ marginLeft: 4, minWidth: 160 }}
                  />
                </label>
                <button type="button" className="secondary" onClick={expandAll}>Expand groups</button>
                <button type="button" className="secondary" onClick={collapseAll}>Collapse all</button>
                {can(me, "policy.draft") && (
                  <AttachExisting catalog={catalog} refs={active.custom_rule_refs || []} attachId={attachId} setAttachId={setAttachId}
                    onDone={(t) => { setMsg(t); reload(); }} />
                )}
              </div>
            </div>
            <p className="muted" style={{ fontSize: 13, marginTop: 8 }}>Grouped by severity — expand a category or an individual rule. Custom rules show a spec summary when collapsed.</p>
            {SEVERITY_ORDER.map((sev) => {
              const q = ruleFilter.trim().toLowerCase();
              const rules = (rulesBySeverity.get(sev) || []).filter(
                (r) => !q || r.id.toLowerCase().includes(q) || r.name.toLowerCase().includes(q),
              );
              if (!rules.length) return null;
              const catOpen = expandedCats.has(sev) || Boolean(q);
              return (
                <div key={sev} style={{ marginTop: 12, borderTop: "1px solid var(--border)", paddingTop: 12 }}>
                  <button
                    type="button"
                    className="ghost"
                    style={{ width: "100%", display: "flex", justifyContent: "space-between", fontWeight: 600, padding: "4px 0" }}
                    onClick={() => toggleCat(sev)}
                  >
                    <span>
                      <span className={`badge ${sev}`} style={{ marginRight: 8 }}>{sev}</span>
                      {rules.length} rule{rules.length === 1 ? "" : "s"}
                    </span>
                    <span className="muted">{catOpen ? "▾" : "▸"}</span>
                  </button>
                  {catOpen && (
                    <div style={{ marginTop: 8, maxHeight: 420, overflowY: "auto", paddingRight: 4 }}>
                      {rules.map((r) => {
                        const isCustom = r.custom || r.id.startsWith("CUST-");
                        const open = expandedRules.has(r.id);
                        const summary = isCustom ? customRuleSummary(catalogById[r.id]) : null;
                        return (
                          <div key={r.id} className="card" style={{ marginBottom: 8, padding: 12 }}>
                            <button
                              type="button"
                              className="ghost"
                              style={{ width: "100%", textAlign: "left", padding: 0, display: "flex", justifyContent: "space-between", gap: 8 }}
                              onClick={() => toggleRule(r.id)}
                            >
                              <div style={{ minWidth: 0 }}>
                                <div><code>{r.id}</code> — {r.name}</div>
                                <div style={{ marginTop: 4 }}>
                                  <span className={`badge ${r.severity}`}>{r.severity}</span>{" "}
                                  <span className="muted">{r.action} · {r.channels.join(", ")}</span>
                                  {isCustom ? <span className="badge medium" style={{ marginLeft: 6 }}>custom</span> : null}
                                </div>
                                {!open && summary ? (
                                  <span className="muted" style={{ fontSize: 12, display: "block", marginTop: 4 }}>{summary}</span>
                                ) : null}
                              </div>
                              <span className="muted">{open ? "▾" : "▸"}</span>
                            </button>
                            {open && summary && <p className="muted" style={{ margin: "8px 0 0", fontSize: 13 }}>{summary}</p>}
                            {open && can(me, "policy.draft") && isCustom && (
                              <button type="button" className="secondary" style={{ marginTop: 8 }} onClick={async () => {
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
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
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