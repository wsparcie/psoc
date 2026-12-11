import { useState, type FormEvent } from "react";
import { api } from "../api";
import {
  Empty,
  Notice,
  Panel,
  Spinner,
  errorMessage,
  fmtDate,
  useFetch,
} from "../components/ui";
import type { ScopeEntry, ScopeKind } from "../types";

export default function Scope() {
  const { data, error, loading, reload } = useFetch<ScopeEntry[]>(
    () => api.scope(),
    [],
  );
  const [kind, setKind] = useState<ScopeKind>("allow");
  const [value, setValue] = useState("");
  const [target, setTarget] = useState("");
  const [check, setCheck] = useState<{ ok: boolean; text: string } | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const entries = data ?? [];
  const allow = entries.filter((entry) => entry.kind === "allow");
  const deny = entries.filter((entry) => entry.kind === "deny");

  const add = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setFormError(null);
    try {
      await api.addScope(kind, value);
      setValue("");
      reload();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (id: number) => {
    setFormError(null);
    try {
      await api.deleteScope(id);
      reload();
    } catch (err) {
      setFormError(errorMessage(err));
    }
  };

  const doCheck = async (event: FormEvent) => {
    event.preventDefault();
    setFormError(null);
    setCheck(null);
    try {
      const result = await api.checkScope(target);
      setCheck({ ok: true, text: `allowed — ${result.host}` });
    } catch (err) {
      setCheck({ ok: false, text: `refused — ${errorMessage(err)}` });
    }
  };

  return (
    <div className="stack">
      <Panel
        title="Scope gate"
        subtitle="Every tool run is checked against these entries. Default deny: an empty scope scans nothing, and a deny entry always wins."
      >
        <div className="stat-grid compact">
          <div className="stat">
            <span className="stat-label">Allow entries</span>
            <strong className="stat-value">{allow.length}</strong>
          </div>
          <div className="stat">
            <span className="stat-label">Deny entries</span>
            <strong className="stat-value">{deny.length}</strong>
          </div>
        </div>

        <form className="inline-form" onSubmit={add}>
          <select
            value={kind}
            onChange={(event) => setKind(event.target.value as ScopeKind)}
          >
            <option value="allow">allow</option>
            <option value="deny">deny</option>
          </select>
          <input
            placeholder="domain, *.wildcard, 192.0.2.0/24 or SSID"
            value={value}
            onChange={(event) => setValue(event.target.value)}
            required
          />
          <button type="submit" className="primary" disabled={busy}>
            Add entry
          </button>
        </form>
        {formError && <Notice tone="error">{formError}</Notice>}

        {loading ? (
          <Spinner />
        ) : error ? (
          <Notice tone="error">{error}</Notice>
        ) : entries.length === 0 ? (
          <Empty>No scope entries. Add one before scanning.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Value</th>
                  <th>Added</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={entry.id}>
                    <td>
                      <span
                        className={
                          entry.kind === "allow"
                            ? "badge badge-success"
                            : "badge badge-danger"
                        }
                      >
                        {entry.kind}
                      </span>
                    </td>
                    <td className="mono">{entry.value}</td>
                    <td className="muted small">{fmtDate(entry.created_at)}</td>
                    <td className="actions-cell">
                      <button className="ghost small" onClick={() => remove(entry.id)}>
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

      <Panel title="Check a target">
        <form className="inline-form" onSubmit={doCheck}>
          <input
            placeholder="https://host/path, host or CIDR"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            required
          />
          <button type="submit">Check</button>
        </form>
        {check && (
          <Notice tone={check.ok ? "success" : "error"}>{check.text}</Notice>
        )}
      </Panel>
    </div>
  );
}
