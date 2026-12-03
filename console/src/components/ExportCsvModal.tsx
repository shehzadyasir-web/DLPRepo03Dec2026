import { useState } from "react";

export default function ExportCsvModal({
  open,
  title,
  onClose,
  onExport,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  onExport: (mode: "redacted" | "findings") => void | Promise<void>;
}) {
  const [mode, setMode] = useState<"redacted" | "findings">("redacted");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  if (!open) return null;
  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label={title}>
      <div className="modal card">
        <h2 className="page-title" style={{ fontSize: 18, marginTop: 0 }}>{title}</h2>
        <p className="muted">Choose how incident data is written to CSV. Unredacted row-level finding exports still use masked samples from the datastore; they never include full PAN, NRIC, or secrets.</p>
        <label className="export-option">
          <input type="radio" name="export-mode" checked={mode === "redacted"} onChange={() => setMode("redacted")} />
          <div>
            <strong>Redacted (recommended)</strong>
            <div className="muted">One row per incident. User names, destinations, and samples are already redacted in the database.</div>
          </div>
        </label>
        <label className="export-option">
          <input type="radio" name="export-mode" checked={mode === "findings"} onChange={() => setMode("findings")} />
          <div>
            <strong>Findings detail</strong>
            <div className="muted">One row per finding. Findings older than policy retention are skipped. Does not reveal encrypted evidence.</div>
          </div>
        </label>
        {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
        <div className="modal-actions">
          <button type="button" className="secondary" onClick={onClose} disabled={busy}>Cancel</button>
          <button
            type="button"
            disabled={busy}
            onClick={async () => {
              setErr("");
              setBusy(true);
              try {
                await onExport(mode);
                onClose();
              } catch (e) {
                setErr(e instanceof Error ? e.message : "Export failed");
              } finally {
                setBusy(false);
              }
            }}
          >
            Download CSV
          </button>
        </div>
      </div>
    </div>
  );
}