import { FormEvent, useEffect, useState } from "react";
import { Me, api, setToken } from "../api";
import { OidcBrowserConfig, ssoCompleteFromSearch, ssoStart } from "../lib/sso";
import BrandLogo from "../components/BrandLogo";

type LoginResp = {
  status: string;
  mfa_token?: string;
  enroll_token?: string;
  session_token?: string;
};

type EnrollStart = { secret: string; otpauth_uri: string; qr_svg?: string | null };

type AuthConfig = {
  static_tokens?: boolean;
  local_accounts?: boolean;
  oidc?: OidcBrowserConfig | null;
};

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
  const [ack, setAck] = useState(false);
  const [pendingSession, setPendingSession] = useState<string | null>(null);
  const [authCfg, setAuthCfg] = useState<AuthConfig | null>(null);

  async function finishSession(token: string) {
    setToken(token);
    onLogin(await api<Me>("/api/me"));
  }

  useEffect(() => {
    document.title = "DataWarden";
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const cfg = await api<AuthConfig>("/api/auth/config");
        if (cancelled) return;
        setAuthCfg(cfg);
        const params = new URLSearchParams(location.search);
        if (cfg.oidc && (params.get("code") || params.get("error"))) {
          const tok = await ssoCompleteFromSearch(cfg.oidc, params);
          await finishSession(tok);
        }
      } catch (ex) {
        if (!cancelled) setErr(ex instanceof Error ? ex.message : "Sign-in failed");
      }
    })();
    return () => { cancelled = true; };
  }, []);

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
        setPendingSession(r.session_token);
      }
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Sign-in failed");
    }
  }

  if (recovery && !ack) {
    return (
      <div className="login-shell">
        <div className="login-brand">
          <BrandLogo variant="full" className="brand-logo-login" />
          <p style={{ color: "var(--sidebar-muted)", maxWidth: 360 }}>Store these recovery codes in a secure location. MFA remains mandatory.</p>
        </div>
        <div className="login-form-wrap">
          <div className="card login-card">
            <h2 className="page-title" style={{ fontSize: 20 }}>Recovery codes</h2>
            <pre style={{ background: "var(--page-bg)", padding: 16, borderRadius: 8 }}>{recovery.join("\n")}</pre>
            <label style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 12 }}>
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
              I saved my recovery codes
            </label>
            <button
              type="button"
              style={{ marginTop: 16, width: "100%" }}
              disabled={!ack || !pendingSession}
              onClick={() => pendingSession && finishSession(pendingSession)}
            >
              Continue to console
            </button>
          </div>
        </div>
      </div>
    );
  }

  const showPw = authCfg?.local_accounts !== false && step === "pw";
  const showOidc = Boolean(authCfg?.oidc);

  return (
    <div className="login-shell">
      <MotionBrand />
      <div className="login-form-wrap">
        {step === "pw" && authCfg && authCfg.local_accounts === false && showOidc ? (
          <SsoOnlyCard
            err={err}
            onSso={() => authCfg.oidc && ssoStart(authCfg.oidc).catch((e) => setErr(e.message))}
          />
        ) : (
          <>
            <form
              className="card login-card"
              onSubmit={onSubmit}
              id={step === "pw" ? "pw-form" : step === "newpw" ? "newpw-form" : "mfa-form"}
            >
              <h1 className="page-title" style={{ fontSize: 22, marginBottom: 8 }}>Sign in</h1>
              {authCfg?.local_accounts !== false ? (
                <p className="muted">Password and authenticator app (TOTP) required every time.</p>
              ) : (
                <p className="muted">Sign in with your organisation identity provider.</p>
              )}
              {showPw && (
                <>
                  <label className="muted">Email</label>
                  <input id="lg-user" value={user} onChange={(e) => setUser(e.target.value)} required style={{ width: "100%", marginBottom: 12 }} autoComplete="username" />
                  <label className="muted">Password</label>
                  <input id="lg-pass" type="password" value={pass} onChange={(e) => setPass(e.target.value)} required style={{ width: "100%", marginBottom: 12 }} autoComplete="current-password" />
                </>
              )}
              {step === "newpw" && (
                <>
                  <p className="muted">Choose a new password (required at first login).</p>
                  <input id="np-1" type="password" value={newPass} onChange={(e) => setNewPass(e.target.value)} placeholder="New password" style={{ width: "100%", marginBottom: 12 }} />
                </>
              )}
              {(step === "mfa" || step === "enroll") && (
                <>
                  {step === "enroll" && enroll && (
                    <p className="muted" style={{ fontSize: 12, wordBreak: "break-all" }}>{enroll.otpauth_uri}</p>
                  )}
                  <label className="muted">6-digit authenticator code</label>
                  <input value={mfa} onChange={(e) => setMfa(e.target.value)} inputMode="numeric" maxLength={8} style={{ width: "100%", marginBottom: 12 }} autoComplete="one-time-code" />
                </>
              )}
              {err && <p id="login-error" style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
              {(step !== "pw" || showPw) && (
                <button type="submit" style={{ width: "100%", marginTop: 8 }}>Sign in</button>
              )}
              {step === "mfa" && <p className="muted" style={{ marginTop: 12 }}><a href="#">Use a recovery code</a></p>}
            </form>
            {step === "pw" && showOidc && showPw && <SsoDivider />}
            {step === "pw" && showOidc && showPw && (
              <div id="sso-box" className="card login-card" style={{ marginTop: 0, padding: 16 }}>
                <button
                  id="sso-login"
                  type="button"
                  style={{ width: "100%" }}
                  onClick={() => authCfg?.oidc && ssoStart(authCfg.oidc).catch((e) => setErr(e.message))}
                >
                  Sign in with SSO
                </button>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

function SsoOnlyCard({ err, onSso }: { err: string; onSso: () => void }) {
  return (
    <div id="sso-box" className="card login-card">
      <h1 className="page-title" style={{ fontSize: 22, marginBottom: 8 }}>Sign in</h1>
      <p className="muted">Use your organisation identity provider (OIDC).</p>
      {err && <p id="login-error" style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      <button id="sso-login" type="button" style={{ width: "100%", marginTop: 8 }} onClick={onSso}>
        Sign in with SSO
      </button>
    </div>
  );
}

function SsoDivider() {
  return (
    <p className="muted" style={{ textAlign: "center", margin: "16px 0 8px", fontSize: 13 }}>or</p>
  );
}

function MotionBrand() {
  return (
    <div className="login-brand">
      <BrandLogo variant="full" className="brand-logo-login-hero" />
      <p style={{ color: "var(--sidebar-muted)", fontSize: 16, maxWidth: 400, lineHeight: 1.5, marginTop: 24 }}>
        Monitor data movement across email, web, endpoints, and cloud. Investigation-first workspace with mandatory MFA.
      </p>
    </div>
  );
}