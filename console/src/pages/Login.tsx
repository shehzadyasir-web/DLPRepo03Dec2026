import { FormEvent, useState } from "react";
import { Me, api, setToken } from "../api";

export default function LoginPage({ onLogin }: { onLogin: (m: Me) => void }) {
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [mfa, setMfa] = useState("");
  const [step, setStep] = useState<"pw" | "mfa">("pw");
  const [mfaTok, setMfaTok] = useState("");
  const [err, setErr] = useState("");

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      if (step === "pw") {
        const r = await api<{ status: string; mfa_token?: string; session_token?: string }>("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ username: user, password: pass }),
        });
        if (r.session_token) {
          setToken(r.session_token);
          onLogin(await api<Me>("/api/me"));
          return;
        }
        if (r.mfa_token) {
          setMfaTok(r.mfa_token);
          setStep("mfa");
          return;
        }
      } else {
        const r = await api<{ session_token: string }>("/api/auth/mfa/verify", {
          method: "POST",
          headers: { Authorization: `Bearer ${mfaTok}` },
          body: JSON.stringify({ code: mfa }),
        });
        setToken(r.session_token);
        onLogin(await api<Me>("/api/me"));
      }
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Sign-in failed");
    }
  }

  return (
    <div style={{ minHeight: "100%", display: "grid", placeItems: "center", padding: "2rem" }}>
      <form className="card" style={{ width: "min(420px, 100%)" }} onSubmit={onSubmit}>
        <h1 style={{ marginTop: 0 }}>DLP Console</h1>
        <p className="muted">Sign in with your organization account and authenticator code.</p>
        {step === "pw" && (
          <>
            <label className="muted">Username</label>
            <input value={user} onChange={(e) => setUser(e.target.value)} required style={{ width: "100%", marginBottom: "0.75rem" }} />
            <label className="muted">Password</label>
            <input type="password" value={pass} onChange={(e) => setPass(e.target.value)} required style={{ width: "100%", marginBottom: "0.75rem" }} />
          </>
        )}
        {step === "mfa" && (
          <>
            <label className="muted">Authenticator code</label>
            <input inputMode="numeric" value={mfa} onChange={(e) => setMfa(e.target.value)} required style={{ width: "100%", marginBottom: "0.75rem" }} />
          </>
        )}
        {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
        <button type="submit">{step === "pw" ? "Continue" : "Verify"}</button>
      </form>
    </div>
  );
}