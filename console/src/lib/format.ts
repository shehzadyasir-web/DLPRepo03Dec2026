export function fmtTs(ts?: string): string {
  if (!ts) return "—";
  return String(ts).replace("T", " ").replace(/\+00:00$|Z$/, " UTC").slice(0, 23);
}