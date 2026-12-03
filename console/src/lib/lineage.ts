type Attrs = Record<string, unknown>;
type Summary = { attributes?: Attrs; destinations?: string[]; host?: string; device?: Record<string, string> };

export function buildLineage(summary: Summary | string | undefined, channel?: string): string[] {
  if (!summary || typeof summary === "string") return [];
  const out: string[] = [];
  const attrs = summary.attributes || {};
  if (attrs.src_path) out.push(`Copied from ${attrs.src_path}`);
  if (attrs.url) out.push(`Web destination: ${attrs.url}`);
  if (attrs.app) out.push(`Application: ${attrs.app}`);
  if (channel === "endpoint" && summary.host) out.push(`Endpoint host: ${summary.host}`);
  if (summary.destinations?.length) {
    out.push(`Destinations: ${summary.destinations.slice(0, 3).join(" → ")}`);
  }
  if (attrs.justification) out.push(`User justification: ${attrs.justification}`);
  return out;
}