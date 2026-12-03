export default function KpiTile({ label, value, hint, trend }: {
  label: string;
  value: string | number;
  hint?: string;
  trend?: string;
}) {
  return (
    <div className="kpi-tile card">
      <div className="kpi-label muted">{label}</div>
      <div className="kpi-value">{value}</div>
      {trend ? <span className="trend-pill up">{trend}</span> : null}
      {hint ? <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>{hint}</div> : null}
    </div>
  );
}