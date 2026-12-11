import { useState } from "react";
import { api } from "../api";
import {
  Empty,
  Notice,
  Panel,
  Spinner,
  fmtDate,
  useFetch,
} from "../components/ui";
import type { AuditPage } from "../types";

const LIMIT = 50;

export default function Audit() {
  const [query, setQuery] = useState("");
  const [actor, setActor] = useState("");
  const [action, setAction] = useState("");
  const [offset, setOffset] = useState(0);

  const { data, error, loading } = useFetch<AuditPage>(
    () =>
      api.audit({
        q: query || undefined,
        actor: actor || undefined,
        action: action || undefined,
        limit: LIMIT,
        offset,
      }),
    [query, actor, action, offset],
  );

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + LIMIT, total);

  const reset = (fn: () => void) => {
    fn();
    setOffset(0);
  };

  return (
    <div className="stack">
      <Panel
        title="Audit log"
        subtitle="Append-only record of mutations and key actions."
      >
        <div className="filters">
          <input
            placeholder="Search target or action"
            value={query}
            onChange={(event) => reset(() => setQuery(event.target.value))}
          />
          <input
            placeholder="Actor"
            value={actor}
            onChange={(event) => reset(() => setActor(event.target.value))}
          />
          <input
            placeholder="Action (e.g. scope.create)"
            value={action}
            onChange={(event) => reset(() => setAction(event.target.value))}
          />
        </div>

        {loading ? (
          <Spinner />
        ) : error ? (
          <Notice tone="error">{error}</Notice>
        ) : items.length === 0 ? (
          <Empty>No audit entries match.</Empty>
        ) : (
          <>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>IP</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((entry) => (
                    <tr key={entry.id}>
                      <td className="muted small">{fmtDate(entry.created_at)}</td>
                      <td className="mono">{entry.actor}</td>
                      <td>
                        <span className="badge">{entry.action}</span>
                      </td>
                      <td className="mono truncate">{entry.target ?? "—"}</td>
                      <td className="mono small">{entry.ip ?? "—"}</td>
                      <td className="mono small truncate">
                        {entry.detail ? JSON.stringify(entry.detail) : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="row spread">
              <span className="muted small">
                {from}–{to} of {total}
              </span>
              <div className="row">
                <button
                  className="ghost small"
                  onClick={() => setOffset(Math.max(0, offset - LIMIT))}
                  disabled={offset === 0}
                >
                  Previous
                </button>
                <button
                  className="ghost small"
                  onClick={() => setOffset(offset + LIMIT)}
                  disabled={to >= total}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </Panel>
    </div>
  );
}
