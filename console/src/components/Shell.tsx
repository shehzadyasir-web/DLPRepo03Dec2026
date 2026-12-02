import { ReactNode, useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { Me, setToken } from "../api";
import "./Shell.css";

const NAV = [
  { to: "/", label: "Overview" },
  { to: "/incidents", label: "Incidents" },
  { to: "/compliance", label: "Compliance" },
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
            {NAV.map((n) => (
              <Link key={n.to} to={n.to} className={loc.pathname === n.to ? "active" : ""}>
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
      <span className="muted">{me.username}</span>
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