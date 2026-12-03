import { FormEvent, useEffect, useState } from "react";
import PageHeader from "../components/PageHeader";
import { api } from "../api";

const HUMAN_ROLES = [
  "viewer", "analyst", "investigator", "policy_author", "policy_approver", "auditor", "admin", "user_admin",
];

type UserRow = {
  username: string;
  roles: string[];
  channels: string[];
  disabled: boolean;
  mfa_enrolled: boolean;
  locked: boolean;
  must_change_password?: boolean;
};

export default function UsersPage() {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [roles, setRoles] = useState<string[]>(["viewer"]);
  const [username, setUsername] = useState("");
  const [channels, setChannels] = useState("");

  async function reload() {
    setErr("");
    try {
      const r = await api<{ users: UserRow[] }>("/api/admin/users");
      setUsers(r.users);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load users");
    }
  }

  useEffect(() => {
    reload();
  }, []);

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
      if (res.temporary_password) setMsg(`Temporary password issued for ${u} (share out-of-band).`);
      else setMsg(`${act.replace("-", " ")} applied to ${u}.`);
      reload();
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : "Action failed");
    }
  }

  function toggleRole(r: string) {
    setRoles((prev) => (prev.includes(r) ? prev.filter((x) => x !== r) : [...prev, r]));
  }

  return (
    <div>
      <PageHeader title="Users &amp; MFA">
        <p className="muted">Console accounts, MFA enrollment, and lockout recovery.</p>
      </PageHeader>
      {err && <p style={{ color: "var(--danger)" }}>{err}</p>}
      {msg && <p className="muted">{msg}</p>}
      <form className="card" style={{ marginBottom: "1rem" }} onSubmit={createUser}>
        <h3 style={{ marginTop: 0 }}>Create user</h3>
        <p className="muted">New users receive a temporary password and must change it and enroll TOTP at first sign-in.</p>
        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.75rem" }}>
          <input required value={username} onChange={(e) => setUsername(e.target.value)} placeholder="username@org.example" />
          <input value={channels} onChange={(e) => setChannels(e.target.value)} placeholder="channels (optional, comma-separated)" style={{ flex: "1 1 12rem" }} />
        </div>
        <div className="muted" style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem", marginTop: "0.5rem" }}>
          {HUMAN_ROLES.map((r) => (
            <label key={r} style={{ display: "flex", gap: "0.25rem", alignItems: "center" }}>
              <input type="checkbox" checked={roles.includes(r)} onChange={() => toggleRole(r)} />
              {r}
            </label>
          ))}
        </div>
        <button type="submit" style={{ marginTop: "0.75rem" }}>Create</button>
      </form>
      <div className="card" style={{ overflowX: "auto" }}>
        <table className="grid">
          <thead>
            <tr>
              <th>User</th>
              <th>Roles</th>
              <th>Channels</th>
              <th>MFA</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.username}>
                <td>{u.username}</td>
                <td>{u.roles.join(", ")}</td>
                <td className="muted">{u.channels.length ? u.channels.join(", ") : "all"}</td>
                <td>{u.mfa_enrolled ? "enrolled" : u.must_change_password ? "pending first login" : "not enrolled"}</td>
                <td>{u.disabled ? "disabled" : u.locked ? "locked" : "ok"}</td>
                <td style={{ display: "flex", flexWrap: "wrap", gap: "0.35rem" }}>
                  <button type="button" className="secondary" onClick={() => action(u.username, "reset-mfa")}>Reset MFA</button>
                  <button type="button" className="secondary" onClick={() => action(u.username, "reset-password")}>Reset password</button>
                  <button type="button" className="secondary" onClick={() => action(u.username, "unlock")}>Unlock</button>
                  <button type="button" className="secondary" onClick={() => action(u.username, u.disabled ? "enable" : "disable")}>
                    {u.disabled ? "Enable" : "Disable"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}