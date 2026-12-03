export function fmtTs(ts?: string): string {
  if (!ts) return "—";
  return String(ts).replace("T", " ").replace(/\+00:00$|Z$/, " UTC").slice(0, 23);
}

export function relativeTime(ts?: string): string {
  if (!ts) return "—";
  const t = Date.parse(ts);
  if (Number.isNaN(t)) return fmtTs(ts);
  const sec = Math.round((Date.now() - t) / 1000);
  if (sec < 60) return `${Math.max(1, sec)} seconds ago`;
  if (sec < 3600) return `${Math.round(sec / 60)} minutes ago`;
  if (sec < 86400) return `${Math.round(sec / 3600)} hours ago`;
  return `${Math.round(sec / 86400)} days ago`;
}