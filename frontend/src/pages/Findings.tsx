import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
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

export default function Findings() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const params: Record<string, string> = {};
    if (severity) params.severity = severity;
    if (status) params.status = status;
    if (query) params.q = query;

    api
      .findings(params)
      .then(setFindings)
      .catch((err: Error) => setError(err.message));
  }, [severity, status, query]);

  return (
    <div>
      <h1>Findings</h1>
      {error && <p className="error">{error}</p>}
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
      </div>
      <table>
        <thead>
          <tr>
            <th>Title</th>
            <th>Severity</th>
            <th>Status</th>
            <th>CVE</th>
            <th>Asset</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((finding) => (
            <tr key={finding.id}>
              <td>
                <Link to={`/findings/${finding.id}`}>{finding.title}</Link>
              </td>
              <td>
                <span className={`badge sev-${finding.severity}`}>
                  {finding.severity}
                </span>
              </td>
              <td>{finding.status}</td>
              <td>{finding.cve ?? "—"}</td>
              <td>{finding.asset?.value ?? "—"}</td>
            </tr>
          ))}
          {findings.length === 0 && (
            <tr>
              <td colSpan={5} className="muted">
                No findings.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
