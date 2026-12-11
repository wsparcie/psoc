import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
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
import type { Finding } from "../types";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = [
  "new",
  "confirmed",
  "false_positive",
  "accepted",
  "fixed",
  "reopened",
];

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
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [kev, setKev] = useState("");
  const [query, setQuery] = useState("");
  const [showImport, setShowImport] = useState(false);

  const { data, error, loading, reload } = useFetch<Finding[]>(
    () =>
      api.findings({
        q: query || undefined,
        severity: severity || undefined,
        status: status || undefined,
        kev: kev || undefined,
        limit: 500,
      }),
    [severity, status, kev, query],
  );

  const findings = data ?? [];

  return (
    <div className="stack">
      <Panel
        title="Findings"
        subtitle={`${findings.length} shown`}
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
            onChange={(event) => setQuery(event.target.value)}
          />
          <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">All severities</option>
            {SEVERITIES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="">All statuses</option>
            {STATUSES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
          <select value={kev} onChange={(event) => setKev(event.target.value)}>
            <option value="">KEV: any</option>
            <option value="true">KEV only</option>
            <option value="false">Not KEV</option>
          </select>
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
      </Panel>
    </div>
  );
}
