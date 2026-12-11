import { useState } from "react";
import { api } from "../api";
import { Notice, Panel, Spinner, errorMessage } from "../components/ui";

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
    </div>
  );
}
