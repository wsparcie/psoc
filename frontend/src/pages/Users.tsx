import { useState, type FormEvent } from "react";
import { api } from "../api";
import {
  Badge,
  Empty,
  Notice,
  Panel,
  Spinner,
  errorMessage,
  fmtDate,
  useFetch,
} from "../components/ui";
import type { AppUser } from "../types";

const ROLES = ["viewer", "operator", "admin"];

export default function Users() {
  const { data, error, loading, reload } = useFetch<AppUser[]>(
    () => api.users(),
    [],
  );
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("viewer");
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const act = async (fn: () => Promise<unknown>, reset?: () => void) => {
    setBusy(true);
    setActionError(null);
    try {
      await fn();
      reset?.();
      reload();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const create = (event: FormEvent) => {
    event.preventDefault();
    act(
      () =>
        api.createUser({
          username,
          password,
          role,
          email: email || undefined,
        }),
      () => {
        setUsername("");
        setPassword("");
        setEmail("");
        setRole("viewer");
      },
    );
  };

  return (
    <div className="stack">
      <Panel
        title="Create a local user"
        subtitle="Roles: viewer (read), operator (scan/triage), admin (users, audit, cracking)."
      >
        <form className="form-grid" onSubmit={create}>
          <label className="field">
            <span className="field-label">Username</span>
            <input
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              required
            />
          </label>
          <label className="field">
            <span className="field-label">Password (min 8)</span>
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
          </label>
          <label className="field">
            <span className="field-label">Role</span>
            <select value={role} onChange={(event) => setRole(event.target.value)}>
              {ROLES.map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span className="field-label">Email (optional)</span>
            <input
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </label>
          <div className="form-submit">
            <span className="muted small">
              The env admin account always remains available.
            </span>
            <button type="submit" className="primary" disabled={busy}>
              {busy ? "Saving…" : "Create user"}
            </button>
          </div>
        </form>
        {actionError && <Notice tone="error">{actionError}</Notice>}
      </Panel>

      <Panel title="Users">
        {loading ? (
          <Spinner />
        ) : error ? (
          <Notice tone="error">{error}</Notice>
        ) : (data ?? []).length === 0 ? (
          <Empty>No local users yet.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Provider</th>
                  <th>Role</th>
                  <th>Active</th>
                  <th>Last login</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data?.map((user) => (
                  <tr key={user.id}>
                    <td>
                      <span className="mono">{user.username}</span>
                      {user.email && (
                        <div className="muted small">{user.email}</div>
                      )}
                    </td>
                    <td>
                      <Badge>{user.provider}</Badge>
                    </td>
                    <td>
                      <select
                        value={user.role}
                        onChange={(event) => {
                          const nextRole = event.target.value;
                          act(() => api.updateUser(user.id, { role: nextRole }));
                        }}
                        disabled={busy}
                      >
                        {ROLES.map((value) => (
                          <option key={value} value={value}>
                            {value}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td>
                      {user.active ? (
                        <Badge tone="success">active</Badge>
                      ) : (
                        <Badge tone="danger">disabled</Badge>
                      )}
                    </td>
                    <td className="muted small">{fmtDate(user.last_login_at)}</td>
                    <td className="actions-cell">
                      <button
                        className="ghost small"
                        onClick={() =>
                          act(() =>
                            api.updateUser(user.id, { active: !user.active }),
                          )
                        }
                        disabled={busy}
                      >
                        {user.active ? "Disable" : "Enable"}
                      </button>
                      <button
                        className="ghost small"
                        onClick={() => act(() => api.deleteUser(user.id))}
                        disabled={busy}
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
