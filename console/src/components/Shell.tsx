import { ReactNode, useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { Me, setToken } from "../api";
import { can } from "../lib/perm";
import { OverviewRangeDays, useOverviewRange } from "../lib/overviewRange";
import BrandLogo from "./BrandLogo";
import "./Shell.css";

const HEADER_RANGES: { days: OverviewRangeDays; label: string }[] = [
  { days: 1, label: "Last 24 hours" },
  { days: 7, label: "Last 7 days" },
  { days: 30, label: "Last 30 days" },
];

type NavItem = { to: string; label: string; icon: string; perm?: string };
type NavGroup = { title: string; items: NavItem[] };

const GROUPS: NavGroup[] = [
  {
    title: "Monitor",
    items: [
      { to: "/", label: "Overview", icon: "◉" },
      { to: "/incidents", label: "Incidents", icon: "⚑" },
      { to: "/search", label: "Search", icon: "⌕", perm: "evidence.reveal" },
      { to: "/reports", label: "Reports", icon: "▤", perm: "report.read" },
    ],
  },
  {
    title: "Configure",
    items: [
      { to: "/policy", label: "Policies", icon: "⬡", perm: "policy.read" },
      { to: "/detection", label: "Detection rules", icon: "◎", perm: "policy.read" },
      { to: "/agents", label: "Agents", icon: "◈", perm: "agent.manage" },
      { to: "/connectors", label: "Connectors", icon: "⇄", perm: "policy.read" },
    ],
  },
  {
    title: "Govern",
    items: [
      { to: "/compliance", label: "Compliance", icon: "✓", perm: "compliance.read" },
      { to: "/media-sanitization", label: "Media sanitisation", icon: "▣", perm: "compliance.read" },
      { to: "/audit", label: "Audit", icon: "≡", perm: "audit.read" },
    ],
  },
  {
    title: "Admin",
    items: [
      { to: "/users", label: "Users & MFA", icon: "👤", perm: "user.manage" },
      { to: "/siem", label: "SIEM", icon: "⎈", perm: "integrations.manage" },
      { to: "/health", label: "Health", icon: "♥", perm: "incident.read" },
    ],
  },
];

export default function Shell({ me, children }: { me: Me; children: ReactNode }) {
  const loc = useLocation();
  const [dark, setDark] = useState(() => localStorage.getItem("dlp-theme") === "dark");
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem("dlp-sidebar") === "1");
  const [mobile, setMobile] = useState(() => typeof window !== "undefined" && window.innerWidth < 900);
  const { days: rangeDays, setDays: setRangeDays } = useOverviewRange();

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("dlp-theme", dark ? "dark" : "light");
  }, [dark]);
  useEffect(() => {
    localStorage.setItem("dlp-sidebar", collapsed ? "1" : "0");
  }, [collapsed]);
  useEffect(() => {
    const onResize = () => {
      const m = window.innerWidth < 900;
      setMobile(m);
      if (m) setCollapsed(true);
    };
    onResize();
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  function isActive(to: string) {
    if (to === "/") return loc.pathname === "/";
    return loc.pathname === to || loc.pathname.startsWith(`${to}/`);
  }

  const initial = (me.username[0] || "?").toUpperCase();

  return (
    <div className="app-shell">
      <p className="banner" role="status">
        <strong>SIMULATED ENFORCEMENT</strong> — prototype on synthetic data only.
      </p>
      <div className={`shell-body${mobile ? " mobile" : ""}`}>
        {mobile && !collapsed && (
          <button type="button" className="sidebar-backdrop" aria-label="Close menu" onClick={() => setCollapsed(true)} />
        )}
        <aside className={`sidebar${collapsed ? " collapsed" : ""}${mobile && !collapsed ? " drawer-open" : ""}`}>
          <button
            type="button"
            className="collapse-btn"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={() => setCollapsed((c) => !c)}
          >
            {collapsed ? "»" : "«"}
          </button>
          <div className="brand">
            {collapsed ? (
              <BrandLogo variant="mark" />
            ) : (
              <BrandLogo variant="full" className="brand-logo-sidebar" />
            )}
          </div>
          {GROUPS.map((g) => {
            const items = g.items.filter((n) => !n.perm || can(me, n.perm));
            if (!items.length) return null;
            return (
              <div key={g.title} className="nav-group">
                <div className="nav-group-label">{g.title}</div>
                <nav>
                  {items.map((n) => (
                    <Link key={n.to} to={n.to} className={isActive(n.to) ? "active" : ""}>
                      <span className="nav-icon" aria-hidden>
                        {n.icon}
                      </span>
                      <span className="label">{n.label}</span>
                    </Link>
                  ))}
                </nav>
              </div>
            );
          })}
          <div className="sidebar-foot">
            {!collapsed && <span style={{ color: "var(--sidebar-muted)" }}>{me.username}</span>}
            <a href="https://github.com/shehzadyasir-web/DLPRepo03Dec2026" target="_blank" rel="noreferrer" style={{ color: "var(--sidebar-muted)", fontSize: 13 }}>
              Documentation
            </a>
            <button type="button" onClick={() => setDark((d) => !d)}>
              {dark ? "Light theme" : "Dark theme"}
            </button>
            <button
              type="button"
              onClick={() => {
                setToken(null);
                window.location.reload();
              }}
            >
              Sign out
            </button>
          </div>
        </aside>
        <div className="main-col">
          <header className="top-bar">
            {mobile && (
              <button type="button" className="secondary" aria-label="Open menu" onClick={() => setCollapsed(false)}>
                ☰
              </button>
            )}
            <input className="search" placeholder="Search incidents, policies…" aria-label="Global search" />
            <div className="top-bar-actions">
              <select
                value={String(rangeDays)}
                onChange={(e) => setRangeDays(Number(e.target.value) as OverviewRangeDays)}
                aria-label="Date range"
              >
                {HEADER_RANGES.map((r) => (
                  <option key={r.days} value={r.days}>
                    {r.label}
                  </option>
                ))}
              </select>
              <button type="button" className="secondary" onClick={() => setDark((d) => !d)}>
                Theme
              </button>
              <span className="avatar" title={me.username}>
                {initial}
              </span>
            </div>
          </header>
          <main className="main">{children}</main>
        </div>
      </div>
    </div>
  );
}