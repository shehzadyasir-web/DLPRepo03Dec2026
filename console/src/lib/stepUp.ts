import { getToken } from "../api";

export async function stepUp(method: "totp" | "sso" = "totp"): Promise<void> {
  if (method === "sso") {
    window.location.assign("/api/auth/sso/start?step_up=1");
    throw new Error("redirecting for SSO step-up");
  }
  const code = window.prompt(
    "This action needs fresh two-factor verification. Enter the code from your authenticator app:",
  );
  if (!code?.trim()) throw new Error("step-up cancelled");
  const token = getToken();
  const res = await fetch("/api/auth/step-up", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({ code: code.trim() }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((body as { error?: string }).error || res.statusText);
}