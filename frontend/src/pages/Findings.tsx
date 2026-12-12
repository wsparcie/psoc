import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import {
  Empty,
  JsonImport,
  Notice,
  Panel,
  SeverityBadge,
  Spinner,
  StatusBadge,
  fmtDate,
  useFetch,
} from "../components/ui";
import type { Finding, SavedView, Stats } from "../types";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = [
  "new",
  "confirmed",
  "false_positive",
  "accepted",
  "fixed",
  "reopened",
];

const PAGE_SIZE = 25;

const IMPORT_SAMPLE = `{
  "title": "Weak TLS configuration",
  "severity": "high",
  "location": "https://a.lab.test",
  "cve": "CVE-2020-1234",
  "reproduction": "openssl s_client -connect a.lab.test:443",
  "impact": "Traffic can be downgraded or intercepted.",
  "remediation": "Disable TLS 1.0/1.1 and weak ciphers.",
  "asset": { "kind": "url", "value": "https://a.lab.test" }
}`;

export default function Findings() {
  const { role } = useAuth();
  const canWrite = role === "operator" || role === "admin";
  const viewsState = useFetch<SavedView[]>(() => api.views("findings"), []);
  const [selectedView, setSelectedView] = useState("");
  const [viewName, setViewName] = useState("");
  const [viewError, setViewError] = useState<string | null>(null);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [kev, setKev] = useState("");
  const [query, setQuery] = useState("");
  const [showImport, setShowImport] = useState(false);
  const [page, setPage] = useState(0);

  const { data, error, loading, reload } = useFetch<Finding[]>(
    () =>
      api.findings({
        q: query || undefined,
        severity: severity || undefined,
        status: status || undefined,
        kev: kev || undefined,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      }),
    [severity, status, kev, query, page],
  );
  const stats = useFetch<Stats>(() => api.stats(), []);
  const findings = data ?? [];
  const total = stats.data?.total ?? findings.length;
  const from = total === 0 ? 0 : page * PAGE_SIZE + 1;
  const to = Math.min(page * PAGE_SIZE + PAGE_SIZE, total);
  const update = (fn: () => void) => {
    fn();
    setPage(0);
  };

  const applyView = (id: string) => {
    setSelectedView(id);
    const view = viewsState.data?.find((item) => String(item.id) === id);
    if (!view) return;
    const params = view.params as Record<string, unknown>;
    const text = (value: unknown) => (typeof value === "string" ? value : "");
    update(() => {
      setQuery(text(params.q));
      setSeverity(text(params.severity));
      setStatus(text(params.status));
      setKev(text(params.kev));
    });
  };

  const saveView = async () => {
    setViewError(null);
    try {
      await api.createView(viewName, "findings", {
        q: query,
        severity,
        status,
        kev,
      });
      setViewName("");
      viewsState.reload();
    } catch (err) {
      setViewError(err instanceof Error ? err.message : String(err));
    }
  };

  const removeView = async () => {
    if (!selectedView) return;
    setViewError(null);
    try {
      await api.deleteView(Number(selectedView));
      setSelectedView("");
      viewsState.reload();
    } catch (err) {
      setViewError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="stack">
      <Panel
        title="Findings"
        subtitle={`${total} findings`}
        actions={
          <button className="ghost" onClick={() => setShowImport((value) => !value)}>
            {showImport ? "Close import" : "Import finding"}
          </button>
        }
      >
        <div className="filters">
          <input
            placeholder="Search title or location"
            value={query}
            onChange={(event) => update(() => setQuery(event.target.value))}
          />
          <select
            value={severity}
            onChange={(event) => update(() => setSeverity(event.target.value))}
          >
            <option value="">All severities</option>
            {SEVERITIES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
          <select
            value={status}
            onChange={(event) => update(() => setStatus(event.target.value))}
          >
            <option value="">All statuses</option>
            {STATUSES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
          <select value={kev} onChange={(event) => update(() => setKev(event.target.value))}>
            <option value="">KEV: any</option>
            <option value="true">KEV only</option>
            <option value="false">Not KEV</option>
          </select>
        </div>

        <div className="filters">
          <select
            value={selectedView}
            onChange={(event) => applyView(event.target.value)}
          >
            <option value="">Saved views…</option>
            {(viewsState.data ?? []).map((view) => (
              <option key={view.id} value={view.id}>
                {view.name}
              </option>
            ))}
          </select>
          {canWrite && (
            <>
              <input
                placeholder="Save current filters as…"
                value={viewName}
                onChange={(event) => setViewName(event.target.value)}
              />
              <button
                className="ghost"
                onClick={saveView}
                disabled={!viewName.trim()}
              >
                Save view
              </button>
              <button
                className="ghost"
                onClick={removeView}
                disabled={!selectedView}
              >
                Delete
              </button>
            </>
          )}
          {viewError && <span className="error small">{viewError}</span>}
        </div>

        {showImport && (
          <div className="inset">
            <JsonImport
              label="Import a finding (JSON)"
              hint="Deduplicated by fingerprint; a fixed finding seen again reopens."
              placeholder={IMPORT_SAMPLE}
              buttonLabel="Import"
              onSubmit={async (value) => {
                const finding = await api.importFinding(value as Record<string, unknown>);
                reload();
                return `Saved finding #${finding.id}: ${finding.title}`;
              }}
            />
          </div>
        )}

        {loading ? (
          <Spinner />
        ) : error ? (
          <Notice tone="error">{error}</Notice>
        ) : findings.length === 0 ? (
          <Empty>No findings match these filters.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>KEV</th>
                  <th>CVE</th>
                  <th>Asset</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((finding) => (
                  <tr key={finding.id}>
                    <td>
                      <Link to={`/findings/${finding.id}`} className="link-strong">
                        {finding.title}
                      </Link>
                    </td>
                    <td>
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td>
                      <StatusBadge status={finding.status} />
                    </td>
                    <td>
                      {finding.kev ? (
                        <span className="badge badge-kev">KEV</span>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td className="mono">{finding.cve ?? "—"}</td>
                    <td className="mono truncate">{finding.asset?.value ?? "—"}</td>
                    <td className="muted small">{fmtDate(finding.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="row spread">
          <span className="muted small">
            {from}–{to} of {total}
          </span>
          <div className="row">
            <button
              className="ghost small"
              onClick={() => setPage(Math.max(0, page - 1))}
              disabled={page === 0}
            >
              Previous
            </button>
            <button
              className="ghost small"
              onClick={() => setPage(page + 1)}
              disabled={to >= total}
            >
              Next
            </button>
          </div>
        </div>
      </Panel>
    </div>
  );
}
