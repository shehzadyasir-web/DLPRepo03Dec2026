import { FormEvent, useState } from "react";
import { Me, api, setToken } from "../api";

type LoginResp = {
  status: string;
  mfa_token?: string;
  enroll_token?: string;
  session_token?: string;
};

type EnrollStart = { secret: string; otpauth_uri: string; qr_svg?: string | null };

export default function LoginPage({ onLogin }: { onLogin: (m: Me) => void }) {
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [newPass, setNewPass] = useState("");
  const [mfa, setMfa] = useState("");
  const [step, setStep] = useState<"pw" | "newpw" | "mfa" | "enroll">("pw");
  const [mfaTok, setMfaTok] = useState("");
  const [enroll, setEnroll] = useState<EnrollStart | null>(null);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [err, setErr] = useState("");

  async function finishSession(token: string) {
    setToken(token);
    onLogin(await api<Me>("/api/me"));
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      if (step === "pw" || step === "newpw") {
        const r = await api<LoginResp>("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({
            username: user,
            password: pass,
            ...(step === "newpw" ? { new_password: newPass } : {}),
          }),
        });
        if (r.session_token) {
          await finishSession(r.session_token);
          return;
        }
        if (r.status === "password_change_required") {
          setStep("newpw");
          return;
        }
        if (r.status === "enroll_required" && r.enroll_token) {
          setMfaTok(r.enroll_token);
          const start = await api<EnrollStart>("/api/auth/mfa/enroll/start", {
            method: "POST",
            headers: { Authorization: `Bearer ${r.enroll_token}` },
          });
          setEnroll(start);
          setStep("enroll");
          return;
        }
        if (r.mfa_token) {
          setMfaTok(r.mfa_token);
          setStep("mfa");
        }
      } else if (step === "mfa") {
        const r = await api<{ session_token: string }>("/api/auth/mfa/verify", {
          method: "POST",
          headers: { Authorization: `Bearer ${mfaTok}` },
          body: JSON.stringify({ code: mfa }),
        });
        await finishSession(r.session_token);
      } else if (step === "enroll" && enroll) {
        const r = await api<{ session_token: string; recovery_codes: string[] }>("/api/auth/mfa/enroll/finish", {
          method: "POST",
          headers: { Authorization: `Bearer ${mfaTok}` },
          body: JSON.stringify({ code: mfa }),
        });
        setRecovery(r.recovery_codes);
        await finishSession(r.session_token);
      }
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Sign-in failed");
    }
  }

  return (
    <div style={{ minHeight: "100%", display: "grid", placeItems: "center", padding: "2rem" }}>
      <form className="card" style={{ width: "min(480px, 100%)" }} onSubmit={onSubmit}>
        <h1 style={{ marginTop: 0 }}>DLP Console</h1>
        <p className="muted">Password plus authenticator app (TOTP) required for every sign-in.</p>
        {step === "pw" && (
          <>
            <label className="muted">Username</label>
            <input value={user} onChange={(e) => setUser(e.target.value)} required style={{ width: "100%", marginBottom: "0.75rem" }} />
            <label className="muted">Password</label>
            <input type="password" value={pass} onChange={(e) => setPass(e.target.value)} required style={{ width: "100%", marginBottom: "0.75rem" }} />
          </>
        )}
        {step === "newpw" && (
          <>
            <p className="muted">Choose a new password (required at first login).</p>
            <input type="password" value={newPass} onChange={(e) => setNewPass(e.target.value)} required style={{ width: "100%", marginBottom: "0.75rem" }} />
          </>
        )}
        {step === "mfa" && (
          <>
            <label className="muted">Authenticator code</label>
            <input inputMode="numeric" value={mfa} onChange={(e) => setMfa(e.target.value)} required style={{ width: "100%", marginBottom: "0.75rem" }} />
          </>
        )}
        {step === "enroll" && enroll && (
          <>
            <p className="muted">Scan the URI below in Google/Microsoft Authenticator, Authy, or similar. Then enter the 6-digit code.</p>
            <code style={{ display: "block", fontSize: "0.8rem", wordBreak: "break-all", marginBottom: "0.5rem" }}>{enroll.otpauth_uri}</code>
            <p className="muted">Manual key: <code>{enroll.secret}</code></p>
            <label className="muted">Verification code</label>
            <input inputMode="numeric" value={mfa} onChange={(e) => setMfa(e.target.value)} required style={{ width: "100%", marginBottom: "0.75rem" }} />
          </>
        )}
        {recovery && (
          <div className="card" style={{ marginBottom: "0.75rem", background: "var(--surface-2)" }}>
            <strong>One-time recovery codes</strong>
            <p className="muted">Store these securely; they are shown only once.</p>
            <ul className="tight">{recovery.map((c) => <li key={c}><code>{c}</code></li>)}</ul>
          </div>
        )}
        {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
        <button type="submit">
          {step === "pw" ? "Continue" : step === "newpw" ? "Set password & continue" : step === "enroll" ? "Finish enrollment" : "Verify"}
        </button>
      </form>
    </div>
  );
}