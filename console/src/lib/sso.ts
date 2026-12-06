export type OidcBrowserConfig = {
  authorization_endpoint: string;
  token_endpoint: string;
  client_id: string;
  scope: string;
  acr_values?: string;
  end_session_endpoint?: string;
};

const PKCE_VERIFIER = "dlp_pkce_verifier";
const PKCE_STATE = "dlp_pkce_state";
const SSO_FLAG = "dlp_sso";

const b64url = (buf: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

function randomString(n = 32): string {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return b64url(a.buffer);
}

export async function ssoStart(cfg: OidcBrowserConfig, opts?: { maxAge?: number }): Promise<void> {
  const verifier = randomString(48);
  const st = randomString(16);
  const nonce = randomString(16);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  sessionStorage.setItem(PKCE_VERIFIER, verifier);
  sessionStorage.setItem(PKCE_STATE, st);
  const u = new URL(cfg.authorization_endpoint);
  const params: Record<string, string> = {
    response_type: "code",
    client_id: cfg.client_id,
    redirect_uri: `${location.origin}/`,
    scope: cfg.scope,
    state: st,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
  };
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  if (cfg.acr_values) u.searchParams.set("acr_values", cfg.acr_values);
  if (opts?.maxAge === 0) {
    u.searchParams.set("max_age", "0");
    u.searchParams.set("prompt", "login");
  }
  location.assign(u.toString());
}

export async function ssoCompleteFromSearch(
  cfg: OidcBrowserConfig,
  params: URLSearchParams,
): Promise<string> {
  history.replaceState(null, "", "/");
  if (params.get("error")) {
    throw new Error(params.get("error_description") || params.get("error") || "SSO failed");
  }
  if (!params.get("state") || params.get("state") !== sessionStorage.getItem(PKCE_STATE)) {
    throw new Error("SSO state mismatch — please retry");
  }
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: params.get("code") || "",
    redirect_uri: `${location.origin}/`,
    client_id: cfg.client_id,
    code_verifier: sessionStorage.getItem(PKCE_VERIFIER) || "",
  });
  sessionStorage.removeItem(PKCE_STATE);
  sessionStorage.removeItem(PKCE_VERIFIER);
  const r = await fetch(cfg.token_endpoint, {
    method: "POST",
    body,
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
  });
  const t = (await r.json().catch(() => ({}))) as { access_token?: string; error?: string; error_description?: string };
  if (!r.ok || !t.access_token) {
    throw new Error(t.error_description || t.error || `token endpoint ${r.status}`);
  }
  sessionStorage.setItem(SSO_FLAG, "1");
  return t.access_token;
}

export function clearSsoFlag(): void {
  sessionStorage.removeItem(SSO_FLAG);
}