function plural(n: number, unit: string): string {
  const v = Math.max(1, Math.round(n));
  const suffix = v === 1 ? unit : `${unit}s`;
  return `${v} ${suffix} ago`;
}

export function fmtTs(ts?: string): string {
  if (!ts) return "—";
  return String(ts).replace("T", " ").replace(/\+00:00$|Z$/, " UTC").slice(0, 23);
}

/** Human-readable relative time with correct singular/plural units. */
export function relativeTime(ts?: string): string {
  if (!ts) return "—";
  const t = Date.parse(ts);
  if (Number.isNaN(t)) return fmtTs(ts);
  const sec = Math.round((Date.now() - t) / 1000);
  if (sec < 60) return plural(Math.max(1, sec), "second");
  if (sec < 3600) return plural(sec / 60, "minute");
  if (sec < 86400) return plural(sec / 3600, "hour");
  return plural(sec / 86400, "day");
}