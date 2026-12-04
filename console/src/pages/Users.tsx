import { FormEvent, useEffect, useState } from "react";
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
};

export default function UsersPage() {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [roles, setRoles] = useState<string[]>(["viewer"]);
  const [username, setUsername] = useState("");
  const [channels, setChannels] = useState("");
  const [uebaUser, setUebaUser] = useState<string | null>(null);
  const [uebaDetail, setUebaDetail] = useState<Record<string, unknown> | null>(null);

  async function loadUeba(u: string) {
    setUebaUser(u);
    setUebaDetail(null);
  try {
      setUebaDetail(await api<Record<string, unknown>>(`/api/ueba/user/${encodeURIComponent(u)}`));
    } catch (e) {
      setErr(e instanceof Error ? e.message : "UEBA load failed");
    }
  }

  async function reload() {
    setErr("");
    try {
      const r = await api<{ users: UserRow[] }>("/api/admin/users");
      setUsers(r.users);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load users");
    }
  }

  useEffect(() => { reload(); }, []);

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
      reload();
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
      reload();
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

  return (
    <div>
      <PageHeader title="Users & MFA" description="Mandatory TOTP for every console session. Admins may reset MFA, not disable it globally." />
      {err && <p style={{ color: "var(--trend-down-fg)" }}>{err}</p>}
      {msg && <p className="muted">{msg}</p>}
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
                <td className="muted">{u.last_login ? relativeTime(u.last_login) : "—"}</td>
                <td>{mfaPill(u)}</td>
                <td>{u.disabled ? <span className="pill high">disabled</span> : u.locked ? <span className="pill medium">locked</span> : <span className="pill status-active">active</span>}</td>
                <td style={{ whiteSpace: "nowrap" }}>
                  <button type="button" className="secondary" onClick={() => action(u.username, "reset-mfa")}>Reset MFA</button>{" "}
                  <button type="button" className="secondary" onClick={() => action(u.username, u.disabled ? "enable" : "disable")}>{u.disabled ? "Enable" : "Disable"}</button>{" "}
                  <button type="button" className="secondary" onClick={() => action(u.username, "unlock")}>Unlock</button>{" "}
                  <button type="button" className="secondary" onClick={() => loadUeba(u.username)}>UEBA</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {uebaUser && (
        <div className="card" style={{ marginTop: 16 }}>
          <h3 className="card-title">UEBA — {uebaUser}</h3>
          {!uebaDetail ? (
            <p className="muted">Loading…</p>
          ) : (
            <pre style={{ whiteSpace: "pre-wrap", fontSize: 13 }}>{JSON.stringify(uebaDetail, null, 2)}</pre>
          )}
          <button type="button" className="secondary" onClick={() => { setUebaUser(null); setUebaDetail(null); }}>Close</button>
        </div>
      )}
    </div>
  );
}