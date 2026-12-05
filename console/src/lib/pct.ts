/** One-decimal pass rate — matches `pack_framework` / Overview compliance widgets. */
export function fmtPassRatePct(v: number | null | undefined): string {
  if (v == null || Number.isNaN(v)) return "—";
  return (Math.round(v * 10) / 10).toFixed(1);
}