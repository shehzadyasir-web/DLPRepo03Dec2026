import { ReactNode, useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { Me, setToken } from "../api";
import { can } from "../lib/perm";
import "./Shell.css";

const NAV: { to: string; label: string; perm?: string }[] = [
  { to: "/", label: "Overview" },
  { to: "/incidents", label: "Incidents" },
  { to: "/reports", label: "Reports", perm: "report.read" },
  { to: "/policy", label: "Policy", perm: "policy.read" },
  { to: "/agents", label: "Agents", perm: "agent.manage" },
  { to: "/health", label: "Health", perm: "incident.read" },
  { to: "/compliance", label: "Compliance", perm: "compliance.read" },
  { to: "/audit", label: "Audit", perm: "audit.read" },
  { to: "/users", label: "Users", perm: "user.manage" },
];

export default function Shell({ me, children }: { me: Me; children: ReactNode }) {
  const loc = useLocation();
  const [dark, setDark] = useState(() => localStorage.getItem("dlp-theme") === "dark");

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("dlp-theme", dark ? "dark" : "light");
  }, [dark]);

  return (
    <div className="app-shell">
      <p className="banner" role="status">
        <strong>SIMULATED ENFORCEMENT</strong> — prototype on synthetic data only.
      </p>
      <div className="shell-body">
        <aside className="sidebar">
          <div className="brand">
            <span className="brand-mark" aria-hidden />
            <div>
              <strong>DLP Console</strong>
              <div className="muted">Security operations</div>
            </div>
          </div>
          <nav>
            {NAV.filter((n) => !n.perm || can(me, n.perm)).map((n) => (
              <Link key={n.to} to={n.to} className={loc.pathname === n.to || (n.to !== "/" && loc.pathname.startsWith(n.to)) ? "active" : ""}>
                {n.label}
              </Link>
            ))}
          </nav>
          <SidebarFoot me={me} dark={dark} onDark={() => setDark((d) => !d)} />
        </aside>
        <main className="main">{children}</main>
      </div>
    </div>
  );
}

function SidebarFoot({ me, dark, onDark }: { me: Me; dark: boolean; onDark: () => void }) {
  return (
    <p className="sidebar-foot">
      <span className="sidebar-user">{me.username}</span>
      <button type="button" className="secondary" onClick={onDark} aria-pressed={dark}>
        {dark ? "Light" : "Dark"}
      </button>
      <button
        type="button"
        className="secondary"
        onClick={() => {
          setToken(null);
          window.location.reload();
        }}
      >
        Sign out
      </button>
    </p>
  );
}