const TOKEN_KEY = "dlp_session";

export function getToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(t: string | null) {
  if (t) sessionStorage.setItem(TOKEN_KEY, t);
  else sessionStorage.removeItem(TOKEN_KEY);
}

export async function api<T>(path: string, init: RequestInit = {}, retried = false): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(path, { ...init, headers });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401 && (body as { error?: string }).error === "step_up_required" && !retried) {
    const { stepUp } = await import("./lib/stepUp");
    await stepUp(((body as { method?: string }).method === "sso" ? "sso" : "totp") as "totp" | "sso");
    return api<T>(path, init, true);
  }
  if (!res.ok) throw new Error((body as { error?: string }).error || res.statusText);
  return body as T;
}

export type Me = {
  username: string;
  roles: string[];
  channels?: string[];
  mfa: boolean;
  permissions?: string[];
};

export type Incident = {
  id: string;
  severity: string;
  channel: string;
  event_type?: string;
  status: string;
  outcome: string;
  user?: string;
  destination?: string;
  created_at: string;
};

export type Overview = {
  open_total?: number;
  new_24h?: number;
  open_by_severity?: Record<string, number>;
  queue?: { unassigned?: number; by_assignee?: { assignee?: string; open: number }[] };
  top_rules?: { id: string; name: string; open: number }[];
  latest?: (Incident & { summary?: string })[];
  pci?: { summary?: Record<string, number>; controls?: number };
  agents?: { total?: number; active?: number; stale?: number; healthy?: number; enrolled?: number };
};

export type RiskEntity = {
  key: string;
  score: number;
  band: string;
  adaptive_level: "elevated" | "moderate" | "minor" | string;
  incidents: number;
  sparkline: { day: string; score: number }[];
};

export type OverviewRisk = {
  score: number;
  band: string;
  components?: Record<string, number>;
  delta_7d?: number | null;
  delta_30d?: number | null;
  trend: { day: string; score: number }[];
  top_risky_users: RiskEntity[];
  top_risky_endpoints: RiskEntity[];
};

export type OverviewKpis = {
  mttr_hours?: number | null;
  mttc_hours?: number | null;
  mttir_hours?: number | null;
  users_involved?: number;
  range_days?: number;
  actions: { block: number; warn: number; audit: number };
  by_channel: Record<string, number>;
  by_data_type: Record<string, number>;
  false_positive_rate?: number | null;
  top_triggered_policies: { id?: string; name?: string; incidents?: number; false_positives?: number }[];
  policy_coverage_pct?: number | null;
  mfa_coverage_pct?: number | null;
};

export type FrameworkRing = { pct: number; pass: number; action: number; fail: number; info?: number };

export type OverviewComplianceRate = {
  overall_pct: number;
  frameworks: Record<string, FrameworkRing>;
  trend: { day: string; overall_pct?: number }[];
};