import { useState, type FormEvent } from "react";
import { api } from "../api";
import {
  Badge,
  Empty,
  Notice,
  Panel,
  Spinner,
  errorMessage,
  fmtDate,
  useFetch,
} from "../components/ui";
import type { ReportRun, ReportSchedule } from "../types";

export default function Reports() {
  const [preview, setPreview] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const act = async (kind: string, action: () => Promise<void | string>) => {
    setBusy(kind);
    setError(null);
    try {
      const result = await action();
      if (typeof result === "string") setPreview(result);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="stack">
      <div className="grid-2">
        <Panel
          title="Markdown report"
          subtitle="Summary counts and every finding, generated on the server."
          actions={
            <div className="row">
              <button
                className="ghost"
                onClick={() => act("preview", async () => api.previewMarkdown())}
                disabled={busy !== null}
              >
                {busy === "preview" ? "Loading…" : "Preview"}
              </button>
              <button
                className="primary"
                onClick={() => act("md", () => api.downloadMarkdown())}
                disabled={busy !== null}
              >
                {busy === "md" ? "Preparing…" : "Download .md"}
              </button>
            </div>
          }
        >
          <p className="muted small">
            Suitable for tickets and archives. Uses the same finding data as the
            dashboard.
          </p>
        </Panel>

        <Panel
          title="PDF report"
          subtitle="ReportLab output with all dynamic text XML-escaped."
          actions={
            <button
              className="primary"
              onClick={() => act("pdf", () => api.downloadPdf())}
              disabled={busy !== null}
            >
              {busy === "pdf" ? "Preparing…" : "Download .pdf"}
            </button>
          }
        >
          <p className="muted small">
            Scanned titles and descriptions cannot inject markup into the PDF.
          </p>
        </Panel>
      </div>

      {error && <Notice tone="error">{error}</Notice>}

      <Panel title="Markdown preview">
        {busy === "preview" ? (
          <Spinner />
        ) : preview ? (
          <pre className="report-preview">{preview}</pre>
        ) : (
          <p className="muted">Select “Preview” to render the Markdown report.</p>
        )}
      </Panel>

      <Schedules />
    </div>
  );
}

function Schedules() {
  const schedules = useFetch<ReportSchedule[]>(() => api.reportSchedules(), []);
  const runs = useFetch<ReportRun[]>(() => api.reportRuns(), []);
  const [name, setName] = useState("");
  const [format, setFormat] = useState("markdown");
  const [recipients, setRecipients] = useState("");
  const [hours, setHours] = useState(24);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setActionError(null);
    try {
      await fn();
      schedules.reload();
      runs.reload();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const create = (event: FormEvent) => {
    event.preventDefault();
    act(() =>
      api.createReportSchedule({
        name: name || "Findings report",
        format,
        recipients: recipients
          .split(/[\n,]+/)
          .map((item) => item.trim())
          .filter(Boolean),
        interval_seconds: hours * 3600,
      }),
    ).then(() => {
      setName("");
      setRecipients("");
    });
  };

  return (
    <div className="stack">
      <Panel
        title="Scheduled reports"
        subtitle="Email markdown/PDF findings reports on an interval. Run with: python -m app.reports.scheduler"
      >
        <form className="inline-form" onSubmit={create}>
          <input
            placeholder="name (optional)"
            value={name}
            onChange={(event) => setName(event.target.value)}
          />
          <select value={format} onChange={(event) => setFormat(event.target.value)}>
            <option value="markdown">markdown</option>
            <option value="pdf">pdf</option>
          </select>
          <input
            placeholder="recipients (comma separated)"
            value={recipients}
            onChange={(event) => setRecipients(event.target.value)}
            required
          />
          <input
            type="number"
            min={1}
            value={hours}
            onChange={(event) => setHours(Number(event.target.value))}
            title="interval in hours"
          />
          <button type="submit" className="primary" disabled={busy || !recipients.trim()}>
            Add schedule
          </button>
        </form>
        <p className="muted small">
          Delivery uses SMTP (Mailpit in dev); a failed send never stops the
          scheduler and is recorded below.
        </p>
        {actionError && <Notice tone="error">{actionError}</Notice>}

        {schedules.loading ? (
          <Spinner />
        ) : schedules.error ? (
          <Notice tone="error">{schedules.error}</Notice>
        ) : (schedules.data ?? []).length === 0 ? (
          <Empty>No schedules yet.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Format</th>
                  <th>Recipients</th>
                  <th>Every</th>
                  <th>Last run</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {schedules.data?.map((schedule) => (
                  <tr key={schedule.id}>
                    <td>{schedule.name}</td>
                    <td>
                      <Badge>{schedule.format}</Badge>
                    </td>
                    <td className="mono small truncate">
                      {schedule.recipients.join(", ")}
                    </td>
                    <td>{Math.round(schedule.interval_seconds / 3600)}h</td>
                    <td className="muted small">{fmtDate(schedule.last_run_at)}</td>
                    <td className="actions-cell">
                      <button
                        className="ghost small"
                        onClick={() => act(() => api.runReportSchedule(schedule.id))}
                        disabled={busy}
                      >
                        Run now
                      </button>
                      <button
                        className="ghost small"
                        onClick={() => act(() => api.deleteReportSchedule(schedule.id))}
                        disabled={busy}
                      >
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

      <Panel title="Delivery log">
        {runs.loading ? (
          <Spinner />
        ) : runs.error ? (
          <Notice tone="error">{runs.error}</Notice>
        ) : (runs.data ?? []).length === 0 ? (
          <Empty>No deliveries yet.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Sent</th>
                  <th>Status</th>
                  <th>Recipients</th>
                  <th>Error</th>
                </tr>
              </thead>
              <tbody>
                {runs.data?.map((run) => (
                  <tr key={run.id}>
                    <td className="muted small">{fmtDate(run.sent_at)}</td>
                    <td>
                      <Badge tone={run.status === "sent" ? "success" : "danger"}>
                        {run.status}
                      </Badge>
                    </td>
                    <td className="mono small truncate">
                      {run.recipients.join(", ")}
                    </td>
                    <td className="small truncate">{run.error ?? "—"}</td>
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
