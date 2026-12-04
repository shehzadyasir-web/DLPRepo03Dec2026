import { FormEvent, useEffect, useState } from "react";
import { Line, LineChart, ResponsiveContainer, Tooltip, YAxis } from "recharts";
import PageHeader from "../components/PageHeader";
import { relativeTime } from "../lib/format";
import { api } from "../api";

const HUMAN_ROLES = ["viewer", "analyst", "investigator", "policy_author", "policy_approver", "auditor", "admin", "user_admin"];

type UserRow = {
  username: string;
  roles: string[];
  channels: string[];
  disabled: boolean;
  mfa_enrolled: boolean;
  locked: boolean;
  must_change_password?: boolean;
  last_login?: string;
  last_login_at?: string;
};

type IdentityRow = {
  user: string;
  incidents: number;
  anomaly_score: number;
  peer_group?: string;
  groups?: string[];
  cold_start?: boolean;
  observed_days?: number;
  last_event?: string;
};

type UebaProfile = {
  peer_group?: string;
  baseline_source?: string;
  cold_start?: boolean;
  anomaly_score?: number;
  risk_uplift?: number;
  baseline?: { avg_daily_incidents?: number; off_hour_ratio?: number; known_destinations?: number };
  current?: { incidents_24h?: number; off_hour_ratio?: number; new_destinations?: number };
  factors?: { volume?: number; off_hours?: number; new_destinations?: number };
  sparkline?: { day: string; count: number }[];
};

export default function UsersPage() {
  const [tab, setTab] = useState<"console" | "directory">("console");
  const [users, setUsers] = useState<UserRow[]>([]);
  const [idents, setIdents] = useState<IdentityRow[]>([]);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [roles, setRoles] = useState<string[]>(["viewer"]);
  const [username, setUsername] = useState("");
  const [channels, setChannels] = useState("");
  const [uebaUser, setUebaUser] = useState<string | null>(null);
  const [uebaDetail, setUebaDetail] = useState<UebaProfile | null>(null);

  async function loadUeba(u: string) {
    setUebaUser(u);
    setUebaDetail(null);
    try {
      setUebaDetail(await api<UebaProfile>(`/api/ueba/user/${encodeURIComponent(u)}`));
    } catch (e) {
      setErr(e instanceof Error ? e.message : "UEBA load failed");
    }
  }

  async function reloadConsole() {
    setErr("");
    try {
      const r = await api<{ users: UserRow[] }>("/api/admin/users");
      setUsers(r.users);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load users");
    }
  }

  async function reloadDirectory() {
    setErr("");
    try {
      const r = await api<{ items: IdentityRow[] }>("/api/identities");
      setIdents(r.items || []);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load identities");
    }
  }

  useEffect(() => {
    if (tab === "console") reloadConsole();
    else reloadDirectory();
  }, [tab]);

  async function createUser(e: FormEvent) {
    e.preventDefault();
    setMsg("");
    try {
      const res = await api<{ temporary_password?: string; note?: string }>("/api/admin/users", {
        method: "POST",
        body: JSON.stringify({
          username: username.trim(),
          roles,
          channels: channels.split(",").map((x) => x.trim()).filter(Boolean),
        }),
      });
      setMsg(`Created ${username}. ${res.note || ""}`);
      setUsername("");
      reloadConsole();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Create failed");
    }
  }

  async function action(u: string, act: string) {
    setErr("");
    setMsg("");
    try {
      const res = await api<{ temporary_password?: string }>(`/api/admin/users/${encodeURIComponent(u)}/${act}`, { method: "POST" });
      if (res.temporary_password) setMsg(`Temporary password for ${u} (share out-of-band).`);
      else setMsg(`${act.replace("-", " ")} applied to ${u}.`);
      reloadConsole();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Action failed");
    }
  }

  function toggleRole(r: string) {
    setRoles((prev) => (prev.includes(r) ? prev.filter((x) => x !== r) : [...prev, r]));
  }

  function mfaPill(u: UserRow) {
    if (u.mfa_enrolled) return <span className="pill status-active">enrolled</span>;
    if (u.must_change_password) return <span className="pill medium">pending enrolment</span>;
    return <span className="pill high">not enrolled</span>;
  }

  function lastLogin(u: UserRow) {
    const t = u.last_login || u.last_login_at;
    return t ? relativeTime(t) : "—";
  }

  return (
    <div>
      <PageHeader
        title="Users & identities"
        description="Console accounts (MFA mandatory) and monitored end users from incidents and directory files."
      />
      <div className="tab-row" style={{ marginBottom: 16 }}>
        <button type="button" className={tab === "console" ? "on" : ""} onClick={() => setTab("console")}>Console accounts</button>
        <button type="button" className={tab === "directory" ? "on" : ""} onClick={() => setTab("directory")}>Directory / identities</button>
      </div>
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      {msg && <p className="muted">{msg}</p>}
      {tab === "console" ? (
        <>
          <form className="card" style={{ marginBottom: 16 }} onSubmit={createUser}>
            <h3 className="card-title">Invite user</h3>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 12 }}>
              <input required value={username} onChange={(e) => setUsername(e.target.value)} placeholder="user@org.example" />
              <input value={channels} onChange={(e) => setChannels(e.target.value)} placeholder="channels (optional)" style={{ flex: "1 1 12rem" }} />
              <button type="submit">Invite</button>
            </div>
            <div className="muted" style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
              {HUMAN_ROLES.map((r) => (
                <label key={r} style={{ display: "flex", gap: 4 }}>
                  <input type="checkbox" checked={roles.includes(r)} onChange={() => toggleRole(r)} />{r}
                </label>
              ))}
            </div>
          </form>
          <div className="card table-wrap" style={{ overflowX: "auto" }}>
            <table className="grid table-sticky">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Roles</th>
                  <th>Last login</th>
                  <th>MFA</th>
                  <th>Account</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.username}>
                    <td>{u.username}</td>
                    <td className="muted">{u.roles.join(", ")}</td>
                    <td className="muted">{lastLogin(u)}</td>
                    <td>{mfaPill(u)}</td>
                    <td>{u.disabled ? <span className="pill high">disabled</span> : u.locked ? <span className="pill medium">locked</span> : <span className="pill status-active">active</span>}</td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <button type="button" className="secondary" onClick={() => action(u.username, "reset-mfa")}>Reset MFA</button>{" "}
                      <button type="button" className="secondary" onClick={() => action(u.username, u.disabled ? "enable" : "disable")}>{u.disabled ? "Enable" : "Disable"}</button>{" "}
                      <button type="button" className="secondary" onClick={() => action(u.username, "unlock")}>Unlock</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      ) : (
        <div className="card table-wrap" style={{ overflowX: "auto" }}>
          <p className="muted" style={{ marginBottom: 12 }}>
            End users observed in DLP incidents (enriched from fixtures/identity). Open UEBA without creating a console login.
          </p>
          <table className="grid table-sticky">
            <thead>
              <tr>
                <th>User</th>
                <th>Groups</th>
                <th>Incidents</th>
                <th>UEBA score</th>
                <th>Last activity</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {idents.map((row) => (
                <tr key={row.user}>
                  <td>{row.user}</td>
                  <td className="muted">{(row.groups || []).join(", ") || row.peer_group || "—"}</td>
                  <td className="tabular">{row.incidents}</td>
                  <td>
                    <span className="tabular">{row.anomaly_score.toFixed(1)}</span>
                    {row.cold_start ? <span className="pill medium" style={{ marginLeft: 8 }}>cold start</span> : null}
                  </td>
                  <td className="muted">{row.last_event ? relativeTime(row.last_event) : "—"}</td>
                  <td>
                    <button type="button" className="secondary" onClick={() => loadUeba(row.user)}>UEBA</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!idents.length && <p className="muted empty-state">No monitored users yet — load synthetic fixtures in dev mode.</p>}
        </div>
      )}
      {uebaUser && (
        <UebaPanel
          user={uebaUser}
          detail={uebaDetail}
          onClose={() => { setUebaUser(null); setUebaDetail(null); }}
        />
      )}
    </div>
  );
}

function UebaPanel({ user, detail, onClose }: { user: string; detail: UebaProfile | null; onClose: () => void }) {
  const score = detail?.anomaly_score ?? detail?.risk_uplift ?? 0;
  const pct = Math.min(100, Math.max(0, score));
  return (
    <div className="card" style={{ marginTop: 16 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h3 className="card-title" style={{ margin: 0 }}>UEBA — {user}</h3>
        <button type="button" className="secondary" onClick={onClose}>Close</button>
      </div>
      {!detail ? (
        <p className="muted">Loading…</p>
      ) : (
        <div style={{ display: "grid", gridTemplateColumns: "minmax(200px, 280px) 1fr", gap: 20, marginTop: 16 }}>
          <div>
            <p className="muted" style={{ fontSize: 12 }}>Anomaly score</p>
            <div className="kpi-value tabular">{pct.toFixed(1)}</div>
            <svg viewBox="0 0 120 64" width="100%" height={72} aria-hidden>
              <path
                d={`M 10 54 A 50 50 0 ${pct > 50 ? 1 : 0} 1 ${10 + (pct / 100) * 100} ${54 - Math.sin((pct / 100) * Math.PI) * 48}`}
                fill="none"
                stroke="#5e15d4"
                strokeWidth="8"
                strokeLinecap="round"
              />
            </svg>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
              {detail.cold_start ? <span className="pill medium">cold start</span> : <span className="pill status-active">warmed baseline</span>}
              <span className="pill low">peer: {detail.peer_group || "—"}</span>
              <span className="pill low">source: {detail.baseline_source}</span>
            </div>
          </div>
          <div>
            <table className="grid" style={{ marginBottom: 12 }}>
              <thead>
                <tr>
                  <th />
                  <th>Baseline</th>
                  <th>Current (24h)</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>Volume</td>
                  <td className="muted tabular">{detail.baseline?.avg_daily_incidents ?? "—"} / day</td>
                  <td className="tabular">{detail.current?.incidents_24h ?? "—"} incidents</td>
                </tr>
                <tr>
                  <td>Off-hours ratio</td>
                  <td className="muted tabular">{detail.baseline?.off_hour_ratio ?? "—"}</td>
                  <td className="tabular">{detail.current?.off_hour_ratio ?? "—"}</td>
                </tr>
                <tr>
                  <td>New destinations</td>
                  <td className="muted tabular">{detail.baseline?.known_destinations ?? "—"} known</td>
                  <td className="tabular">{detail.current?.new_destinations ?? "—"} new</td>
                </tr>
              </tbody>
            </table>
            <p className="muted" style={{ fontSize: 12 }}>Activity (14 days)</p>
            <ResponsiveContainer width="100%" height={100}>
              <LineChart data={detail.sparkline || []}>
                <YAxis hide allowDecimals={false} />
                <Tooltip />
                <Line type="monotone" dataKey="count" stroke="#5e15d4" dot={false} strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}
    </div>
  );
}