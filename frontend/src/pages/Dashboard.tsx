import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import {
  Empty,
  Notice,
  Panel,
  SeverityBadge,
  Spinner,
  StatCard,
  StatusBadge,
  errorMessage,
  fmtDate,
  useFetch,
} from "../components/ui";
import type { PipelineDiff } from "../types";

const OPEN = new Set(["new", "confirmed", "reopened"]);

export default function Dashboard() {
  const { data, error, loading, reload } = useFetch(async () => {
    const [stats, recent, risk, alerts, jobs] = await Promise.all([
      api.stats(),
      api.findings({ limit: 6 }),
      api.risk(),
      api.alerts({ limit: 6 }),
      api.jobs(),
    ]);
    return { stats, recent, risk, alerts, jobs };
  }, []);

  const [seed, setSeed] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PipelineDiff | null>(null);
  const [runError, setRunError] = useState<string | null>(null);

  const runPipeline = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setRunError(null);
    setResult(null);
    try {
      setResult(await api.runPipeline(seed));
      reload();
    } catch (err) {
      setRunError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (loading) return <Spinner />;
  if (error) return <Notice tone="error">{error}</Notice>;
  if (!data) return null;

  const { stats, recent, risk, alerts, jobs } = data;
  const open =
    stats.by_status.new + stats.by_status.confirmed + stats.by_status.reopened;
  const activeJobs = jobs.filter(
    (job) => job.status === "pending" || job.status === "running",
  ).length;
  const kev = recent.filter((finding) => finding.kev).length;

  return (
    <div className="stack">
      <div className="stat-grid">
        <StatCard label="Total findings" value={stats.total} />
        <StatCard
          label="Critical"
          value={stats.by_severity.critical ?? 0}
          tone="critical"
        />
        <StatCard
          label="High"
          value={stats.by_severity.high ?? 0}
          tone="high"
        />
        <StatCard label="Open" value={open} hint="new + confirmed + reopened" />
        <StatCard
          label="Risk hosts"
          value={risk.length}
          hint="scored from alerts + findings"
        />
        <StatCard
          label="Active jobs"
          value={activeJobs}
          hint={`${jobs.length} total`}
        />
      </div>

      <div className="grid-2">
        <Panel
          title="Risk by host"
          subtitle="Correlated alerts and findings"
          actions={<Link className="link" to="/soc">Open SOC</Link>}
        >
          {risk.length === 0 ? (
            <Empty>No risk data yet.</Empty>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Level</th>
                  <th className="num">Score</th>
                  <th className="num">Alerts</th>
                  <th className="num">Findings</th>
                </tr>
              </thead>
              <tbody>
                {risk.slice(0, 6).map((row) => (
                  <tr key={row.host}>
                    <td className="mono">{row.host}</td>
                    <td>
                      <SeverityBadge
                        severity={row.level === "none" ? null : row.level}
                      />
                    </td>
                    <td className="num">{row.score}</td>
                    <td className="num">{row.alerts}</td>
                    <td className="num">{row.findings}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>

        <Panel title="Recent findings" actions={<Link className="link" to="/findings">All findings</Link>}>
          {recent.length === 0 ? (
            <Empty>No findings yet.</Empty>
          ) : (
            <ul className="feed">
              {recent.map((finding) => (
                <li key={finding.id}>
                  <Link to={`/findings/${finding.id}`} className="feed-title">
                    {finding.title}
                  </Link>
                  <span className="feed-meta">
                    <SeverityBadge severity={finding.severity} />
                    <StatusBadge status={finding.status} />
                    {finding.kev && <span className="badge badge-kev">KEV</span>}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Recent alerts" actions={<Link className="link" to="/soc">Alert queue</Link>}>
          {alerts.length === 0 ? (
            <Empty>No alerts ingested.</Empty>
          ) : (
            <ul className="feed">
              {alerts.map((alert) => (
                <li key={alert.id}>
                  <span className="feed-title">{alert.title ?? alert.external_id}</span>
                  <span className="feed-meta">
                    <span className="badge">{alert.source}</span>
                    <SeverityBadge severity={alert.severity} />
                    {alert.host && <span className="mono muted">{alert.host}</span>}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel
          title="Recent jobs"
          actions={<Link className="link" to="/recon">Recon console</Link>}
        >
          {jobs.length === 0 ? (
            <Empty>No jobs yet.</Empty>
          ) : (
            <ul className="feed">
              {jobs.slice(0, 6).map((job) => (
                <li key={job.id}>
                  <Link to={`/recon/jobs/${job.id}`} className="feed-title">
                    {job.tool} <span className="muted">→</span> {job.target}
                  </Link>
                  <span className="feed-meta">
                    <StatusBadge status={job.status} />
                    <span className="muted small">{fmtDate(job.created_at)}</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Panel
        title="Quick pipeline run"
        subtitle="subfinder → dnsx → httpx → naabu → nmap → nuclei, then diff against the previous run"
      >
        <form className="inline-form" onSubmit={runPipeline}>
          <input
            placeholder="seed domain, e.g. lab.test"
            value={seed}
            onChange={(event) => setSeed(event.target.value)}
            required
          />
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Running…" : "Run pipeline"}
          </button>
        </form>
        {runError && <Notice tone="error">{runError}</Notice>}
        {result && (
          <Notice tone="success">
            Pipeline finished — {result.counts.new} new, {result.counts.reopened}{" "}
            reopened, {result.counts.fixed} fixed.
          </Notice>
        )}
        <p className="muted small">
          KEV findings in the recent list: {kev}. The pipeline needs the scanner
          binaries installed on the worker.
        </p>
      </Panel>

      <div className="stat-grid">
        {["new", "confirmed", "fixed", "false_positive", "accepted", "reopened"].map(
          (status) => (
            <StatCard
              key={status}
              label={status.replace(/_/g, " ")}
              value={stats.by_status[status] ?? 0}
              hint={OPEN.has(status) ? "open" : undefined}
            />
          ),
        )}
      </div>
    </div>
  );
}
