const TOKEN_KEY = "dlp_session";

export function getToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(t: string | null) {
  if (t) sessionStorage.setItem(TOKEN_KEY, t);
  else sessionStorage.removeItem(TOKEN_KEY);
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(path, { ...init, headers });
  const body = await res.json().catch(() => ({}));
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