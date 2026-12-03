import { ReactNode, useEffect, useState } from "react";
import { api } from "../api";

type Control = { reference: string; topic: string; application_evidence: string; status?: string };
type Pack = { framework?: string; controls?: Control[]; summary?: Record<string, number> };

export default function CompliancePage() {
  const [pdpa, setPdpa] = useState<Pack | null>(null);
  const [rmit, setRmit] = useState<Pack | null>(null);
  const [pci, setPci] = useState<Pack | null>(null);

  useEffect(() => {
    api<Pack>("/api/compliance/pdpa").then(setPdpa).catch(() => undefined);
    api<Pack>("/api/compliance/rmit").then(setRmit).catch(() => undefined);
    api<Pack>("/api/compliance/pci").then(setPci).catch(() => undefined);
  }, []);

  return (
    <div>
      <h1>Compliance</h1>
      <p className="muted">Malaysia PDPA, BNM RMiT, and PCI DSS application evidence (not legal attestation).</p>
      {pci?.summary && (
        <div className="card" style={{ marginTop: "1rem" }}>
          <h2 style={{ marginTop: 0 }}>PCI DSS v4.0.1</h2>
          <p>
            Pass {pci.summary.PASS ?? 0} · Action {pci.summary.ACTION ?? 0} · Fail {pci.summary.FAIL ?? 0} · Info {pci.summary.INFO ?? 0}
          </p>
        </div>
      )}
      <PackTable title="PCI DSS v4.0.1 controls" pack={pci} showStatus />
      <PackTable title="Malaysia PDPA" pack={pdpa} />
      <PackTable title="BNM RMiT" pack={rmit} />
    </div>
  );
}

function PackTable({ title, pack, showStatus }: { title: string; pack: Pack | null; showStatus?: boolean }) {
  if (!pack?.controls?.length) return null;
  return (
    <SectionCard title={title} framework={pack.framework}>
      <table className="grid">
        <thead>
          <tr>
            <th>Reference</th>
            <th>Topic</th>
            {showStatus ? <th>Status</th> : null}
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          {pack.controls.map((c) => (
            <tr key={c.reference}>
              <td>{c.reference}</td>
              <td>{c.topic}</td>
              {showStatus ? <td>{c.status ? <span className={`badge ${statusClass(c.status)}`}>{c.status}</span> : "—"}</td> : null}
              <td className="muted">{c.application_evidence}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </SectionCard>
  );
}

function statusClass(status: string) {
  const s = status.toUpperCase();
  if (s === "FAIL") return "critical";
  if (s === "ACTION") return "high";
  if (s === "PASS") return "low";
  return "medium";
}

function SectionCard({ title, framework, children }: { title: string; framework?: string; children: ReactNode }) {
  return (
    <div className="card" style={{ marginTop: "1rem" }}>
      <h2 style={{ marginTop: 0 }}>{title}</h2>
      {framework && <p className="muted">{framework}</p>}
      {children}
    </div>
  );
}