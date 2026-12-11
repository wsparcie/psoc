import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import {
  Notice,
  Panel,
  Spinner,
  StatusBadge,
  errorMessage,
  fmtDate,
  fmtDuration,
  useFetch,
} from "../components/ui";
import type { Job, JobLog } from "../types";

export default function JobDetail() {
  const { id } = useParams();
  const jobState = useFetch<Job | null>(
    () => (id ? api.job(id) : Promise.resolve(null)),
    [id],
  );
  const [logs, setLogs] = useState<JobLog[]>([]);
  const [stream, setStream] = useState("idle");
  const [actionError, setActionError] = useState<string | null>(null);
  const termRef = useRef<HTMLDivElement | null>(null);

  const reloadJob = jobState.reload;

  useEffect(() => {
    if (!id) return;
    setLogs([]);
    setStream("connecting");
    let active = true;
    const source = new EventSource(`/jobs/${id}/events`);

    source.addEventListener("open", () => {
      if (active) setStream("live");
    });
    source.addEventListener("log", (event) => {
      const message = event as MessageEvent<string>;
      try {
        const data = JSON.parse(message.data) as {
          stream: string;
          message: string;
        };
        const numeric = Number(message.lastEventId);
        setLogs((previous) => [
          ...previous,
          {
            id: Number.isFinite(numeric) ? numeric : -Date.now(),
            stream: data.stream,
            message: data.message,
            created_at: null,
          },
        ]);
      } catch {
        // ignore malformed frames
      }
    });
    source.addEventListener("done", () => {
      source.close();
      if (active) {
        setStream("closed");
        reloadJob();
      }
    });
    source.onerror = () => {
      if (active) setStream("closed");
      source.close();
    };

    return () => {
      active = false;
      source.close();
    };
  }, [id, reloadJob]);

  useEffect(() => {
    const node = termRef.current;
    if (node) node.scrollTop = node.scrollHeight;
  }, [logs]);

  const cancel = async () => {
    if (!id) return;
    setActionError(null);
    try {
      await api.cancelJob(Number(id));
      jobState.reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  };

  if (jobState.loading) return <Spinner />;
  if (jobState.error) return <Notice tone="error">{jobState.error}</Notice>;
  const job = jobState.data;
  if (!job) return <Notice tone="error">Job not found.</Notice>;
  const active = job.status === "pending" || job.status === "running";

  return (
    <div className="stack">
      <div className="row spread">
        <Link to="/recon" className="link small">
          ← Recon & scans
        </Link>
        {active && (
          <button className="ghost" onClick={cancel}>
            Cancel job
          </button>
        )}
      </div>

      <Panel
        title={`Job #${job.id} · ${job.tool}`}
        actions={<StatusBadge status={job.status} />}
      >
        <dl className="meta meta-inline">
          <dt>Target</dt>
          <dd className="mono">{job.target}</dd>
          <dt>Timeout</dt>
          <dd>{job.timeout_seconds}s</dd>
          <dt>Created</dt>
          <dd>{fmtDate(job.created_at)}</dd>
          <dt>Started</dt>
          <dd>{fmtDate(job.started_at)}</dd>
          <dt>Finished</dt>
          <dd>{fmtDate(job.finished_at)}</dd>
          <dt>Duration</dt>
          <dd>{fmtDuration(job.started_at, job.finished_at)}</dd>
          {Object.keys(job.params ?? {}).length > 0 && (
            <>
              <dt>Params</dt>
              <dd className="mono small">{JSON.stringify(job.params)}</dd>
            </>
          )}
        </dl>
        {job.error && <Notice tone="error">{job.error}</Notice>}
        {actionError && <Notice tone="error">{actionError}</Notice>}
      </Panel>

      <Panel
        title="Live output"
        subtitle={
          stream === "live"
            ? "Streaming over Server-Sent Events"
            : stream === "closed"
              ? "Stream closed"
              : "Connecting…"
        }
        actions={<span className={`stream-dot stream-${stream}`} />}
      >
        <div className="terminal" ref={termRef}>
          {logs.length === 0 ? (
            <div className="muted">No output yet.</div>
          ) : (
            logs.map((entry) => (
              <div
                key={entry.id}
                className={
                  entry.stream === "stderr" ? "log-line log-stderr" : "log-line"
                }
              >
                {entry.message}
              </div>
            ))
          )}
        </div>
      </Panel>
    </div>
  );
}
