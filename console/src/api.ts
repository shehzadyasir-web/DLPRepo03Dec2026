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
  agents?: { enrolled?: number; healthy?: number };
};