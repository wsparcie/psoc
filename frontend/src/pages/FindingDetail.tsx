import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import {
  Empty,
  Badge,
  Notice,
  Panel,
  SeverityBadge,
  Spinner,
  StatusBadge,
  Tabs,
  errorMessage,
  fmtDate,
  useFetch,
} from "../components/ui";
import type {
  Finding,
  FindingDraft,
  FindingStatus,
  PocPlan,
  Remediation,
  VerificationRun,
} from "../types";

const STATUSES: FindingStatus[] = [
  "new",
  "confirmed",
  "false_positive",
  "accepted",
  "fixed",
  "reopened",
];

type Tab = "details" | "triage" | "verify" | "remediation";

function Block({ label, value }: { label: string; value: string | null }) {
  return (
    <div className="block">
      <span className="block-label">{label}</span>
      {value ? <p className="block-text">{value}</p> : <p className="muted">—</p>}
    </div>
  );
}

export default function FindingDetail() {
  const { id } = useParams();
  const findingState = useFetch<Finding | null>(
    () => (id ? api.finding(id) : Promise.resolve(null)),
    [id],
  );
  const draftsState = useFetch<FindingDraft[]>(
    () => (id ? api.drafts(Number(id)) : Promise.resolve([])),
    [id],
  );

  const [tab, setTab] = useState<Tab>("details");
  const [note, setNote] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [run, setRun] = useState<VerificationRun | null>(null);
  const [poc, setPoc] = useState<PocPlan | null>(null);
  const [patch, setPatch] = useState("");
  const [patchTitle, setPatchTitle] = useState("");
  const [remediation, setRemediation] = useState<Remediation | null>(null);

  const finding = findingState.data;

  const refreshFinding = async () => {
    if (id) findingState.setData(await api.finding(id));
  };

  const changeStatus = async (status: FindingStatus) => {
    if (!id) return;
    setBusy(true);
    setActionError(null);
    try {
      const updated = await api.changeStatus(id, status, note || undefined);
      findingState.setData(updated);
      setNote("");
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const generateDraft = async () => {
    if (!id) return;
    setBusy(true);
    setActionError(null);
    try {
      await api.triage(Number(id));
      draftsState.reload();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const acceptDraft = async (draftId: number) => {
    setBusy(true);
    setActionError(null);
    try {
      await api.acceptDraft(draftId);
      draftsState.reload();
      await refreshFinding();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const startVerification = async () => {
    if (!id) return;
    setBusy(true);
    setActionError(null);
    try {
      setRun(await api.startVerification(Number(id)));
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const loadPoc = async () => {
    if (!id) return;
    setBusy(true);
    setActionError(null);
    try {
      setPoc(await api.poc(Number(id)));
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const verifyFromPoc = async () => {
    if (!id) return;
    setBusy(true);
    setActionError(null);
    try {
      setRun(await api.verifyPoc(Number(id)));
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const refreshRun = async () => {
    if (run) setRun(await api.verification(run.id));
  };

  const stepAction = async (stepId: number, action: "approve" | "execute") => {
    setBusy(true);
    setActionError(null);
    try {
      if (action === "approve") await api.approveStep(stepId);
      else await api.executeStep(stepId);
      await refreshRun();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const startRemediation = async () => {
    if (!id) return;
    setBusy(true);
    setActionError(null);
    try {
      setRemediation(
        await api.startRemediation(Number(id), patch, patchTitle || undefined),
      );
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const remediationAction = async (action: "merged" | "retest") => {
    if (!remediation) return;
    setBusy(true);
    setActionError(null);
    try {
      setRemediation(
        action === "merged"
          ? await api.markMerged(remediation.id)
          : await api.retest(remediation.id),
      );
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (findingState.loading) return <Spinner />;
  if (findingState.error)
    return <Notice tone="error">{findingState.error}</Notice>;
  if (!finding) return <Notice tone="error">Finding not found.</Notice>;

  return (
    <div className="stack">
      <div className="detail-head">
        <div>
          <Link to="/findings" className="link small">
            ← Findings
          </Link>
          <h1 className="detail-title">{finding.title}</h1>
          <div className="badges">
            <SeverityBadge severity={finding.severity} />
            <StatusBadge status={finding.status} />
            {finding.kev && <span className="badge badge-kev">KEV</span>}
            {finding.cve && <span className="badge mono">{finding.cve}</span>}
          </div>
        </div>
      </div>

      <Tabs<Tab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "details", label: "Details" },
          { id: "triage", label: "Triage drafts" },
          { id: "verify", label: "Verification" },
          { id: "remediation", label: "Remediation" },
        ]}
      />

      {actionError && <Notice tone="error">{actionError}</Notice>}

      {tab === "details" && (
        <div className="detail-grid">
          <div className="stack">
            <Panel title="Impact">
              <Block label="Risk / impact" value={finding.impact} />
              <Block label="Location" value={finding.location} />
            </Panel>
            <Panel title="Reproduction">
              <Block label="Steps" value={finding.reproduction} />
            </Panel>
            <Panel title="Remediation">
              <Block label="Recommended fix" value={finding.remediation} />
            </Panel>
          </div>

          <div className="stack">
            <Panel title="Change status">
              <div className="stack-tight">
                <input
                  placeholder="optional note"
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                />
                <div className="chips">
                  {STATUSES.map((status) => (
                    <button
                      key={status}
                      className={
                        status === finding.status ? "chip chip-on" : "chip"
                      }
                      onClick={() => changeStatus(status)}
                      disabled={busy || status === finding.status}
                    >
                      {status.replace(/_/g, " ")}
                    </button>
                  ))}
                </div>
              </div>
            </Panel>

            <Panel title="Metadata">
              <dl className="meta">
                <dt>Asset</dt>
                <dd className="mono">
                  {finding.asset
                    ? `${finding.asset.kind}: ${finding.asset.value}`
                    : "—"}
                </dd>
                <dt>Technologies</dt>
                <dd>
                  {finding.asset?.technologies?.length
                    ? finding.asset.technologies.join(", ")
                    : "—"}
                </dd>
                <dt>EPSS</dt>
                <dd>{finding.epss === null ? "—" : finding.epss}</dd>
                <dt>Created</dt>
                <dd>{fmtDate(finding.created_at)}</dd>
                <dt>Updated</dt>
                <dd>{fmtDate(finding.updated_at)}</dd>
                <dt>Fingerprint</dt>
                <dd className="mono small wrap">{finding.fingerprint}</dd>
              </dl>
            </Panel>

            <Panel title="History">
              {(finding.history ?? []).length === 0 ? (
                <Empty>No history.</Empty>
              ) : (
                <ol className="timeline">
                  {finding.history?.map((entry) => (
                    <li key={entry.id}>
                      <span className="timeline-dot" />
                      <div>
                        <span className="small">
                          {entry.old_status ?? "none"} →{" "}
                          <strong>{entry.new_status}</strong>
                        </span>
                        {entry.note && (
                          <span className="muted small"> — {entry.note}</span>
                        )}
                        <div className="muted small">
                          {fmtDate(entry.created_at)}
                        </div>
                      </div>
                    </li>
                  ))}
                </ol>
              )}
            </Panel>
          </div>
        </div>
      )}

      {tab === "triage" && (
        <Panel
          title="AI triage drafts"
          subtitle="Drafts never change the finding until a human accepts them."
          actions={
            <button className="primary" onClick={generateDraft} disabled={busy}>
              {busy ? "Working…" : "Generate draft"}
            </button>
          }
        >
          {draftsState.loading ? (
            <Spinner />
          ) : draftsState.error ? (
            <Notice tone="error">{draftsState.error}</Notice>
          ) : (draftsState.data ?? []).length === 0 ? (
            <Empty>
              No drafts yet. Triage needs a configured LLM gateway (returns 503
              otherwise).
            </Empty>
          ) : (
            <div className="stack">
              {draftsState.data?.map((draft) => (
                <div key={draft.id} className="draft">
                  <div className="draft-head">
                    <span className="muted small">
                      Draft #{draft.id} · {draft.model ?? "model"}
                    </span>
                    {draft.accepted ? (
                      <span className="badge badge-success">accepted</span>
                    ) : (
                      <button
                        className="primary small"
                        onClick={() => acceptDraft(draft.id)}
                        disabled={busy}
                      >
                        Accept
                      </button>
                    )}
                  </div>
                  <Block label="Impact" value={draft.impact} />
                  <Block label="Reproduction" value={draft.reproduction} />
                  <Block label="Remediation" value={draft.remediation} />
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}

      {tab === "verify" && (
        <div className="stack">
          <Panel
            title="Safe PoC plan"
            subtitle="A non-destructive plan only; execution stays behind the verification flow."
            actions={
              <div className="row">
                <button className="ghost" onClick={loadPoc} disabled={busy}>
                  {poc ? "Refresh PoC" : "Generate PoC"}
                </button>
                <button className="primary" onClick={verifyFromPoc} disabled={busy}>
                  Create verification run
                </button>
              </div>
            }
          >
            {!poc ? (
              <Empty>No PoC plan generated yet.</Empty>
            ) : (
              <div className="stack">
                <div className="row">
                  <Badge tone={poc.auto_verifiable ? "success" : undefined}>
                    {poc.auto_verifiable ? "auto-verifiable" : "manual"}
                  </Badge>
                  {poc.cve && <span className="badge mono">{poc.cve}</span>}
                  {poc.recommended_tool && (
                    <Badge>tool: {poc.recommended_tool}</Badge>
                  )}
                </div>
                {poc.steps.map((step) => (
                  <div key={step.id} className="draft">
                    <div className="draft-head">
                      <strong>{step.id}</strong>
                      <Badge>{step.kind}</Badge>
                    </div>
                    <p className="muted small">{step.description}</p>
                    {step.command && (
                      <pre className="report-preview">{step.command}</pre>
                    )}
                  </div>
                ))}
                {poc.references.length > 0 && (
                  <div>
                    <span className="block-label">References</span>
                    <ul className="plain-list small">
                      {poc.references.map((ref) => (
                        <li key={ref}>
                          <a href={ref} target="_blank" rel="noreferrer">
                            {ref}
                          </a>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                <p className="muted small">{poc.note}</p>
              </div>
            )}
          </Panel>
          <Panel
            title="Verification steps"
          subtitle="Non-destructive tools only (httpx, dnsx, nmap, nuclei), scope-checked, approval required per step."
          actions={
            <button className="primary" onClick={startVerification} disabled={busy}>
              {busy ? "Working…" : "Propose steps"}
            </button>
          }
        >
          {!run ? (
            <Empty>No verification run yet.</Empty>
          ) : (
            <div className="stack">
              <div className="row">
                <span className="muted small">Run #{run.id}</span>
                <span className="badge">{run.status}</span>
              </div>
              {run.steps.length === 0 ? (
                <Empty>No steps proposed.</Empty>
              ) : (
                <div className="table-wrap">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Tool</th>
                        <th>Target</th>
                        <th>Approved</th>
                        <th>Executed</th>
                        <th>Result</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {run.steps.map((step) => (
                        <tr key={step.id}>
                          <td className="mono">{step.tool}</td>
                          <td className="mono truncate">{step.target}</td>
                          <td>{step.approved ? "yes" : "no"}</td>
                          <td>{step.executed ? "yes" : "no"}</td>
                          <td className="mono truncate">
                            {step.result ?? "—"}
                          </td>
                          <td className="actions-cell">
                            {!step.approved && (
                              <button
                                className="ghost small"
                                onClick={() => stepAction(step.id, "approve")}
                                disabled={busy}
                              >
                                Approve
                              </button>
                            )}
                            {step.approved && !step.executed && (
                              <button
                                className="primary small"
                                onClick={() => stepAction(step.id, "execute")}
                                disabled={busy}
                              >
                                Execute
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </Panel>
        </div>
      )}

      {tab === "remediation" && (
        <Panel
          title="Remediation agent"
          subtitle="Opens a patch as a pull request. It is never merged automatically."
        >
          <div className="stack">
            <input
              placeholder="PR title (optional)"
              value={patchTitle}
              onChange={(event) => setPatchTitle(event.target.value)}
            />
            <textarea
              rows={6}
              placeholder="unified diff / patch content"
              value={patch}
              onChange={(event) => setPatch(event.target.value)}
              spellCheck={false}
            />
            <div className="row">
              <button
                className="primary"
                onClick={startRemediation}
                disabled={busy || !patch.trim()}
              >
                {busy ? "Working…" : "Open pull request"}
              </button>
              <span className="muted small">
                Requires a configured VCS (returns 503 otherwise).
              </span>
            </div>

            {remediation && (
              <div className="draft">
                <div className="draft-head">
                  <strong>Remediation #{remediation.id}</strong>
                  <span className="badge">{remediation.status}</span>
                </div>
                <dl className="meta">
                  <dt>Branch</dt>
                  <dd className="mono">{remediation.branch}</dd>
                  <dt>Pull request</dt>
                  <dd>
                    {remediation.pr_url ? (
                      <a href={remediation.pr_url} target="_blank" rel="noreferrer">
                        {remediation.pr_url}
                      </a>
                    ) : (
                      "—"
                    )}
                  </dd>
                  <dt>Retest</dt>
                  <dd className="mono">{remediation.retest_result ?? "—"}</dd>
                </dl>
                <div className="row">
                  <button
                    className="ghost small"
                    onClick={() => remediationAction("merged")}
                    disabled={busy}
                  >
                    Mark merged
                  </button>
                  <button
                    className="primary small"
                    onClick={() => remediationAction("retest")}
                    disabled={busy}
                  >
                    Retest
                  </button>
                </div>
              </div>
            )}
          </div>
        </Panel>
      )}
    </div>
  );
}
