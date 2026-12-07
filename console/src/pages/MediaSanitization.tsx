import { FormEvent, useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { Me, api } from "../api";
import { fmtTs } from "../lib/format";
import { can } from "../lib/perm";

type MediaRecord = {
  id: string;
  asset_tag: string;
  method: string;
  sanitized_at: string;
  operator: string;
  verifier?: string;
  certificate_sha256?: string;
  notes?: string;
  demo?: number;
};

const METHODS = ["clear", "purge", "destroy"] as const;

export default function MediaSanitizationPage({ me }: { me: Me }) {
  const [items, setItems] = useState<MediaRecord[]>([]);
  const [err, setErr] = useState("");
  const [form, setForm] = useState({
    asset_tag: "",
    method: "purge" as (typeof METHODS)[number],
    sanitized_at: "",
    operator: me.username,
    verifier: "",
    notes: "",
    certFile: null as File | null,
  });
  const [editId, setEditId] = useState<string | null>(null);

  const load = () => {
    api<{ items: MediaRecord[] }>("/api/media-sanitization")
      .then((r) => setItems(r.items))
      .catch((e) => setErr(e.message));
  };

  useEffect(() => { load(); }, []);

  async function fileToB64(file: File): Promise<{ b64: string; sha: string }> {
    const buf = await file.arrayBuffer();
    const b64 = btoa(String.fromCharCode(...new Uint8Array(buf)));
    const digest = await crypto.subtle.digest("SHA-256", buf);
    const sha = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
    return { b64, sha };
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    const body: Record<string, string | boolean | undefined> & { certificate_b64?: string; certificate_sha256?: string } = {
      asset_tag: form.asset_tag,
      method: form.method,
      sanitized_at: form.sanitized_at || new Date().toISOString(),
      operator: form.operator,
      verifier: form.verifier,
      notes: form.notes,
    };
    if (form.certFile) {
      const { b64, sha } = await fileToB64(form.certFile);
      body.certificate_b64 = b64;
      body.certificate_sha256 = sha;
    }
    const path = editId ? `/api/media-sanitization/${editId}` : "/api/media-sanitization";
    const method = editId ? "PUT" : "POST";
    try {
      await api(path, { method, body: JSON.stringify(body) });
      setForm((f) => ({ ...f, asset_tag: "", notes: "", certFile: null }));
      setEditId(null);
      load();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex));
    }
  }

  if (!can(me, "compliance.read")) {
    return <p className="muted">Compliance read permission required.</p>;
  }

  return (
    <div>
      <PageHeader
        title="Media sanitisation register"
        description="BNM RMiT Appendix 5 B.3 — evidence of cleared, purged or destroyed media."
      />
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      <form className="card" onSubmit={onSubmit} style={{ marginBottom: 16 }}>
        <h3 className="card-title">{editId ? "Update record" : "Add record"}</h3>
        <div style={{ display: "grid", gap: 12, gridTemplateColumns: "repeat(auto-fill, minmax(200px, 1fr))" }}>
          <label>Asset tag
            <input required value={form.asset_tag} onChange={(e) => setForm({ ...form, asset_tag: e.target.value })} />
          </label>
          <label>Method
            <select value={form.method} onChange={(e) => setForm({ ...form, method: e.target.value as typeof form.method })}>
              {METHODS.map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          </label>
          <label>Sanitised at
            <input type="datetime-local" value={form.sanitized_at} onChange={(e) => setForm({ ...form, sanitized_at: e.target.value })} />
          </label>
          <label>Operator
            <input value={form.operator} onChange={(e) => setForm({ ...form, operator: e.target.value })} />
          </label>
          <label>Verifier
            <input value={form.verifier} onChange={(e) => setForm({ ...form, verifier: e.target.value })} />
          </label>
          <label>Certificate (PDF/image)
            <input type="file" accept=".pdf,.png,.jpg,.jpeg" onChange={(e) => setForm({ ...form, certFile: e.target.files?.[0] ?? null })} />
          </label>
        </div>
        <label style={{ display: "block", marginTop: 12 }}>Notes
          <textarea rows={2} value={form.notes} onChange={(e) => setForm({ ...form, notes: e.target.value })} />
        </label>
        <div style={{ marginTop: 12, display: "flex", gap: 8 }}>
          <button type="submit">{editId ? "Save" : "Create"}</button>
          {editId && (
            <button type="button" className="secondary" onClick={() => { setEditId(null); setForm((f) => ({ ...f, asset_tag: "", notes: "" })); }}>
              Cancel
            </button>
          )}
        </div>
      </form>
      <div className="card table-wrap">
        <table className="grid">
          <thead>
            <tr>
              <th>ID</th>
              <th>Asset</th>
              <th>Method</th>
              <th>Sanitised</th>
              <th>Operator</th>
              <th>Certificate SHA-256</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {items.map((r) => (
              <tr key={r.id}>
                <td><code>{r.id}</code></td>
                <td>{r.asset_tag}</td>
                <td>{r.method}</td>
                <td>{fmtTs(r.sanitized_at)}</td>
                <td>{r.operator}</td>
                <td className="muted">{r.certificate_sha256 ? `${r.certificate_sha256.slice(0, 12)}…` : "—"}</td>
                <td>
                  <button type="button" className="secondary" onClick={() => {
                    setEditId(r.id);
                    setForm({
                      asset_tag: r.asset_tag,
                      method: r.method as typeof form.method,
                      sanitized_at: "",
                      operator: r.operator,
                      verifier: r.verifier || "",
                      notes: r.notes || "",
                      certFile: null,
                    });
                  }}>Edit</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}