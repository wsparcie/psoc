import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import type { Finding, Stats } from "../types";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = [
  "new",
  "confirmed",
  "reopened",
  "fixed",
  "false_positive",
  "accepted",
];

export default function Dashboard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [recent, setRecent] = useState<Finding[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.stats(), api.findings({ limit: "5" })])
      .then(([loadedStats, loadedRecent]) => {
        setStats(loadedStats);
        setRecent(loadedRecent);
      })
      .catch((err: Error) => setError(err.message));
  }, []);

  if (error) {
    return <p className="error">{error}</p>;
  }
  if (!stats) {
    return <p className="muted">Loading…</p>;
  }

  return (
    <div>
      <h1>Dashboard</h1>
      <h2>By severity</h2>
      <div className="cards">
        {SEVERITIES.map((severity) => (
          <div key={severity} className={`card sev-${severity}`}>
            <span>{severity}</span>
            <strong>{stats.by_severity[severity] ?? 0}</strong>
          </div>
        ))}
      </div>
      <h2>By status</h2>
      <div className="cards">
        {STATUSES.map((status) => (
          <div key={status} className="card">
            <span>{status.replace("_", " ")}</span>
            <strong>{stats.by_status[status] ?? 0}</strong>
          </div>
        ))}
      </div>
      <h2>Recent findings</h2>
      <ul className="recent">
        {recent.map((finding) => (
          <li key={finding.id}>
            <Link to={`/findings/${finding.id}`}>{finding.title}</Link>{" "}
            <span className={`badge sev-${finding.severity}`}>
              {finding.severity}
            </span>{" "}
            <span className="badge">{finding.status}</span>
          </li>
        ))}
        {recent.length === 0 && <li className="muted">No findings yet.</li>}
      </ul>
      <p className="muted">Total findings: {stats.total}</p>
    </div>
  );
}
