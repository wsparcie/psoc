import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api";
import type { Finding, FindingStatus } from "../types";

const STATUSES: FindingStatus[] = [
  "new",
  "confirmed",
  "false_positive",
  "accepted",
  "fixed",
  "reopened",
];

function Field({ label, value }: { label: string; value: string | null }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{value ?? "—"}</dd>
    </>
  );
}

export default function FindingDetail() {
  const { id } = useParams();
  const [finding, setFinding] = useState<Finding | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    if (!id) return;
    api
      .finding(id)
      .then(setFinding)
      .catch((err: Error) => setError(err.message));
  };

  useEffect(load, [id]);

  const change = async (status: FindingStatus) => {
    if (!id) return;
    setError(null);
    try {
      const updated = await api.changeStatus(id, status, note || undefined);
      setFinding(updated);
      setNote("");
    } catch (err) {
      setError((err as Error).message);
    }
  };

  if (error) {
    return <p className="error">{error}</p>;
  }
  if (!finding) {
    return <p className="muted">Loading…</p>;
  }

  return (
    <div>
      <h1>{finding.title}</h1>
      <p>
        <span className={`badge sev-${finding.severity}`}>{finding.severity}</span>{" "}
        <span className="badge">{finding.status}</span>{" "}
        {finding.kev && <span className="badge kev">KEV</span>}
      </p>
      <dl>
        <dt>Asset</dt>
        <dd>
          {finding.asset
            ? `${finding.asset.kind}: ${finding.asset.value}`
            : "—"}
        </dd>
        <Field label="Location" value={finding.location} />
        <Field label="CVE" value={finding.cve} />
        <Field
          label="EPSS"
          value={finding.epss === null ? null : String(finding.epss)}
        />
        <Field label="Reproduction" value={finding.reproduction} />
        <Field label="Impact" value={finding.impact} />
        <Field label="Remediation" value={finding.remediation} />
        <dt>Fingerprint</dt>
        <dd>
          <code>{finding.fingerprint}</code>
        </dd>
      </dl>

      <h2>Change status</h2>
      <div className="filters">
        <input
          placeholder="optional note"
          value={note}
          onChange={(event) => setNote(event.target.value)}
        />
      </div>
      <div className="actions">
        {STATUSES.map((status) => (
          <button
            key={status}
            onClick={() => change(status)}
            disabled={status === finding.status}
          >
            {status.replace("_", " ")}
          </button>
        ))}
      </div>

      <h2>History</h2>
      <ul className="history">
        {(finding.history ?? []).map((entry) => (
          <li key={entry.id}>
            {entry.created_at} — {entry.old_status ?? "none"} → {entry.new_status}
            {entry.note ? ` (${entry.note})` : ""}
          </li>
        ))}
        {(finding.history ?? []).length === 0 && (
          <li className="muted">No history.</li>
        )}
      </ul>
    </div>
  );
}
