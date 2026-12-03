import { ReactNode } from "react";

export default function SlideOver({
  title,
  onClose,
  children,
  footer,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}) {
  return (
    <div className="slide-over" role="dialog" aria-label={title}>
      <button type="button" className="slide-over-backdrop" aria-label="Close" onClick={onClose} />
      <div className="slide-over-panel">
        <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--border)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h2 className="card-title" style={{ margin: 0, fontSize: 20 }}>
            {title}
          </h2>
          <button type="button" className="secondary" onClick={onClose}>
            Close
          </button>
        </div>
        <div style={{ flex: 1, overflow: "auto", padding: "20px 24px" }}>{children}</div>
        {footer ? (
          <div style={{ padding: "16px 24px", borderTop: "1px solid var(--border)", display: "flex", gap: 8, justifyContent: "flex-end" }}>
            {footer}
          </div>
        ) : null}
      </div>
    </div>
  );
}