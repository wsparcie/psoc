import { useEffect, useState, type FormEvent } from "react";
import { api } from "../api";
import type { ScopeEntry, ScopeKind } from "../types";

export default function Scope() {
  const [entries, setEntries] = useState<ScopeEntry[]>([]);
  const [kind, setKind] = useState<ScopeKind>("allow");
  const [value, setValue] = useState("");
  const [target, setTarget] = useState("");
  const [check, setCheck] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    api
      .scope()
      .then(setEntries)
      .catch((err: Error) => setError(err.message));
  };

  useEffect(load, []);

  const add = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    try {
      await api.addScope(kind, value);
      setValue("");
      load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const remove = async (id: number) => {
    setError(null);
    try {
      await api.deleteScope(id);
      load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const doCheck = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setCheck(null);
    try {
      const result = await api.checkScope(target);
      setCheck(`allowed: ${result.host}`);
    } catch (err) {
      setCheck(`refused: ${(err as Error).message}`);
    }
  };

  return (
    <div>
      <h1>Scope</h1>
      <p className="muted">
        Only targets that match an allow entry and no deny entry may be scanned.
        An empty scope allows nothing.
      </p>
      {error && <p className="error">{error}</p>}
      <form onSubmit={add} className="inline">
        <select
          value={kind}
          onChange={(event) => setKind(event.target.value as ScopeKind)}
        >
          <option value="allow">allow</option>
          <option value="deny">deny</option>
        </select>
        <input
          placeholder="example.test, *.lab.test or 192.0.2.0/24"
          value={value}
          onChange={(event) => setValue(event.target.value)}
          required
        />
        <button type="submit">Add</button>
      </form>

      <table>
        <thead>
          <tr>
            <th>Kind</th>
            <th>Value</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {entries.map((entry) => (
            <tr key={entry.id}>
              <td>{entry.kind}</td>
              <td>{entry.value}</td>
              <td>
                <button onClick={() => remove(entry.id)}>Delete</button>
              </td>
            </tr>
          ))}
          {entries.length === 0 && (
            <tr>
              <td colSpan={3} className="muted">
                No scope entries.
              </td>
            </tr>
          )}
        </tbody>
      </table>

      <h2>Check a target</h2>
      <form onSubmit={doCheck} className="inline">
        <input
          placeholder="https://example.test/path"
          value={target}
          onChange={(event) => setTarget(event.target.value)}
          required
        />
        <button type="submit">Check</button>
      </form>
      {check && <p>{check}</p>}
    </div>
  );
}
