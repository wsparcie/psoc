import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import {
  Empty,
  Notice,
  Panel,
  Spinner,
  StatusBadge,
  Tabs,
  errorMessage,
  fmtDate,
  fmtDuration,
  useFetch,
} from "../components/ui";
import type { Job, PipelineDiff, Schedule } from "../types";

type Tab = "scan" | "jobs" | "pipeline" | "schedules";

const TOOLS: Array<{
  name: string;
  target: string;
  desc: string;
  fields?: Array<"path" | "wordlist">;
  scoped: boolean;
}> = [
  { name: "subfinder", target: "domain", desc: "Passive subdomain enumeration", scoped: true },
  { name: "dnsx", target: "domain", desc: "Resolve discovered names", scoped: true },
  { name: "httpx", target: "url", desc: "HTTP probe + technology detection", scoped: true },
  { name: "naabu", target: "host", desc: "Port scan", scoped: true },
  { name: "nmap", target: "host", desc: "Service and version detection", scoped: true },
  { name: "nuclei", target: "url", desc: "Template vulnerability scan", scoped: true },
  { name: "katana", target: "url", desc: "Crawl endpoints", scoped: true },
  {
    name: "ffuf",
    target: "url",
    desc: "Hidden path discovery",
    fields: ["wordlist"],
    scoped: true,
  },
  { name: "wpscan", target: "url", desc: "WordPress scan (detected WP only)", scoped: true },
  { name: "zap", target: "url", desc: "OWASP ZAP scan", scoped: true },
  {
    name: "gitleaks",
    target: "path",
    desc: "Secret scan of a local path",
    fields: ["path"],
    scoped: false,
  },
  {
    name: "trufflehog",
    target: "path",
    desc: "Secret scan of a filesystem path",
    fields: ["path"],
    scoped: false,
  },
];

export default function Recon() {
  const [tab, setTab] = useState<Tab>("scan");

  return (
    <div className="stack">
      <Tabs<Tab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "scan", label: "New scan" },
          { id: "jobs", label: "Jobs" },
          { id: "pipeline", label: "Pipeline" },
          { id: "schedules", label: "Schedules" },
        ]}
      />
      {tab === "scan" && <ScanPanel />}
      {tab === "jobs" && <JobsPanel />}
      {tab === "pipeline" && <PipelinePanel />}
      {tab === "schedules" && <SchedulesPanel />}
    </div>
  );
}

function ScanPanel() {
  const [tool, setTool] = useState(TOOLS[0].name);
  const [target, setTarget] = useState("");
  const [timeout, setTimeout] = useState(300);
  const [path, setPath] = useState("");
  const [wordlist, setWordlist] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<Job | null>(null);

  const spec = TOOLS.find((item) => item.name === tool) ?? TOOLS[0];

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setCreated(null);
    const params: Record<string, unknown> = {};
    if (spec.fields?.includes("path") && path) params.path = path;
    if (spec.fields?.includes("wordlist") && wordlist) params.wordlist = wordlist;
    try {
      setCreated(
        await api.createJob({
          tool,
          target,
          params,
          timeout_seconds: timeout,
        }),
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel
      title="Launch a scan"
      subtitle="The target is scope-checked before the job is queued and again in the worker."
    >
      <form className="form-grid" onSubmit={submit}>
        <label className="field">
          <span className="field-label">Tool</span>
          <select value={tool} onChange={(event) => setTool(event.target.value)}>
            {TOOLS.map((item) => (
              <option key={item.name} value={item.name}>
                {item.name}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="field-label">Target ({spec.target})</span>
          <input
            placeholder={
              spec.scoped ? "in-scope host, URL or domain" : "local path to scan"
            }
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            required
          />
        </label>
        <label className="field">
          <span className="field-label">Timeout (seconds)</span>
          <input
            type="number"
            min={1}
            max={86400}
            value={timeout}
            onChange={(event) => setTimeout(Number(event.target.value))}
          />
        </label>
        {spec.fields?.includes("path") && (
          <label className="field">
            <span className="field-label">Path override (optional)</span>
            <input
              placeholder="/workspace/repo"
              value={path}
              onChange={(event) => setPath(event.target.value)}
            />
          </label>
        )}
        {spec.fields?.includes("wordlist") && (
          <label className="field">
            <span className="field-label">Wordlist (optional)</span>
            <input
              placeholder="/usr/share/seclists/.../common.txt"
              value={wordlist}
              onChange={(event) => setWordlist(event.target.value)}
            />
          </label>
        )}
        <div className="form-submit">
          <p className="muted small">{spec.desc}</p>
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Queueing…" : "Queue job"}
          </button>
        </div>
      </form>
      {!spec.scoped && (
        <Notice tone="warn">
          This tool scans a local path, not a network target; scope does not apply.
        </Notice>
      )}
      {error && <Notice tone="error">{error}</Notice>}
      {created && (
        <Notice tone="success">
          Queued job #{created.id} ({created.tool} → {created.target}).{" "}
          <Link to={`/recon/jobs/${created.id}`}>Open job</Link>
        </Notice>
      )}
    </Panel>
  );
}

function JobsPanel() {
  const [status, setStatus] = useState("");
  const { data, error, loading, reload } = useFetch<Job[]>(
    () => api.jobs({ status: status || undefined }),
    [status],
  );
  const jobs = data ?? [];

  const cancel = async (id: number) => {
    await api.cancelJob(id);
    reload();
  };

  return (
    <Panel
      title="Job queue"
      subtitle="Run in a separate worker: python -m app.jobs.worker"
      actions={
        <select value={status} onChange={(event) => setStatus(event.target.value)}>
          <option value="">All statuses</option>
          {["pending", "running", "completed", "failed", "cancelled"].map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </select>
      }
    >
      {loading ? (
        <Spinner />
      ) : error ? (
        <Notice tone="error">{error}</Notice>
      ) : jobs.length === 0 ? (
        <Empty>No jobs.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>#</th>
                <th>Tool</th>
                <th>Target</th>
                <th>Status</th>
                <th>Duration</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {jobs.map((job) => {
                const active = job.status === "pending" || job.status === "running";
                return (
                  <tr key={job.id}>
                    <td className="mono">{job.id}</td>
                    <td className="mono">{job.tool}</td>
                    <td className="mono truncate">{job.target}</td>
                    <td>
                      <StatusBadge status={job.status} />
                    </td>
                    <td className="muted small">
                      {fmtDuration(job.started_at, job.finished_at)}
                    </td>
                    <td className="muted small">{fmtDate(job.created_at)}</td>
                    <td className="actions-cell">
                      <Link className="ghost small" to={`/recon/jobs/${job.id}`}>
                        Logs
                      </Link>
                      {active && (
                        <button className="ghost small" onClick={() => cancel(job.id)}>
                          Cancel
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function PipelinePanel() {
  const [seed, setSeed] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PipelineDiff | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.runPipeline(seed));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel
      title="Recon pipeline"
      subtitle="subfinder → dnsx → httpx → naabu → nmap → nuclei, with a diff against the previous run."
    >
      <form className="inline-form" onSubmit={run}>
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
      {error && <Notice tone="error">{error}</Notice>}
      {result && (
        <div className="stack">
          <div className="stat-grid compact">
            <div className="stat">
              <span className="stat-label">New</span>
              <strong className="stat-value">{result.counts.new}</strong>
            </div>
            <div className="stat">
              <span className="stat-label">Reopened</span>
              <strong className="stat-value">{result.counts.reopened}</strong>
            </div>
            <div className="stat">
              <span className="stat-label">Fixed</span>
              <strong className="stat-value">{result.counts.fixed}</strong>
            </div>
          </div>
          {(["new", "reopened", "fixed"] as const).map((key) =>
            result[key].length ? (
              <div key={key}>
                <h3 className="mini-head">{key}</h3>
                <ul className="mono small plain-list">
                  {result[key].map((fingerprint) => (
                    <li key={fingerprint}>{fingerprint}</li>
                  ))}
                </ul>
              </div>
            ) : null,
          )}
        </div>
      )}
    </Panel>
  );
}

function SchedulesPanel() {
  const { data, error, loading, reload } = useFetch<Schedule[]>(
    () => api.schedules(),
    [],
  );
  const [seed, setSeed] = useState("");
  const [interval, setInterval] = useState(86400);
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const create = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setFormError(null);
    try {
      await api.createSchedule(seed, interval);
      setSeed("");
      reload();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (id: number) => {
    await api.deleteSchedule(id);
    reload();
  };

  return (
    <Panel
      title="Scheduled runs"
      subtitle="Executor: python -m app.jobs.scheduler"
    >
      <form className="inline-form" onSubmit={create}>
        <input
          placeholder="seed domain"
          value={seed}
          onChange={(event) => setSeed(event.target.value)}
          required
        />
        <input
          type="number"
          min={60}
          value={interval}
          onChange={(event) => setInterval(Number(event.target.value))}
          title="interval in seconds"
        />
        <button type="submit" className="primary" disabled={busy}>
          Add schedule
        </button>
      </form>
      {formError && <Notice tone="error">{formError}</Notice>}
      {loading ? (
        <Spinner />
      ) : error ? (
        <Notice tone="error">{error}</Notice>
      ) : (data ?? []).length === 0 ? (
        <Empty>No schedules.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Seed</th>
                <th>Interval</th>
                <th>Last run</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data?.map((schedule) => (
                <tr key={schedule.id}>
                  <td className="mono">{schedule.seed}</td>
                  <td>{Math.round(schedule.interval_seconds / 3600)}h</td>
                  <td className="muted small">{fmtDate(schedule.last_run_at)}</td>
                  <td className="actions-cell">
                    <button className="ghost small" onClick={() => remove(schedule.id)}>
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
  );
}
