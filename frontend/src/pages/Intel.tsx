import { useState, type FormEvent } from "react";
import { api } from "../api";
import {
  Empty,
  Notice,
  Panel,
  SeverityBadge,
  Spinner,
  Tabs,
  errorMessage,
  fmtDate,
  useFetch,
} from "../components/ui";
import type { Cve, CveMatch, IntelResult } from "../types";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

type Tab = "library" | "lookup";

export default function Intel() {
  const [tab, setTab] = useState<Tab>("library");
  return (
    <div className="stack">
      <Tabs<Tab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "library", label: "CVE library" },
          { id: "lookup", label: "External lookup" },
        ]}
      />
      {tab === "library" ? <CveLibrary /> : <Lookup />}
    </div>
  );
}

function CveLibrary() {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [kev, setKev] = useState("");
  const [selected, setSelected] = useState<Cve | null>(null);
  const [match, setMatch] = useState<CveMatch | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const { data, error, loading, reload } = useFetch<Cve[]>(
    () =>
      api.cves({
        q: query || undefined,
        severity: severity || undefined,
        kev: kev || undefined,
        limit: 300,
      }),
    [query, severity, kev],
  );
  const cves = data ?? [];

  const runMatch = async () => {
    setBusy(true);
    setActionError(null);
    try {
      setMatch(await api.matchCves());
      reload();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <Panel
        title="CVE library"
        subtitle="NVD + CISA KEV + EPSS. Sync with: python -m app.cve.fetch"
        actions={
          <button className="primary" onClick={runMatch} disabled={busy}>
            {busy ? "Matching…" : "Match to assets"}
          </button>
        }
      >
        <div className="filters">
          <input
            placeholder="Search CVE id or description"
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
          <select value={kev} onChange={(event) => setKev(event.target.value)}>
            <option value="">KEV: any</option>
            <option value="true">KEV only</option>
            <option value="false">Not KEV</option>
          </select>
        </div>

        {actionError && <Notice tone="error">{actionError}</Notice>}
        {match && (
          <Notice tone="success">
            Matched {match.matched} CVE/technology pairs and merged them into
            findings.
            {Object.keys(match.by_priority).length > 0 && (
              <>
                {" "}
                Priorities:{" "}
                {Object.entries(match.by_priority)
                  .map(([label, count]) => `${label} ×${count}`)
                  .join(", ")}
              </>
            )}
            {match.matches.length > 0 && (
              <table className="table compact-table">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Asset</th>
                    <th>Technology</th>
                    <th>Priority</th>
                  </tr>
                </thead>
                <tbody>
                  {match.matches.slice(0, 20).map((row, index) => (
                    <tr key={index}>
                      <td className="mono">{String(row.cve_id ?? "")}</td>
                      <td className="mono truncate">{String(row.asset ?? "")}</td>
                      <td>{String(row.technology ?? "")}</td>
                      <td>{String(row.priority_label ?? "")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Notice>
        )}

        {loading ? (
          <Spinner />
        ) : error ? (
          <Notice tone="error">{error}</Notice>
        ) : cves.length === 0 ? (
          <Empty>
            No CVEs cached. Run the sync CLI against NVD/KEV/EPSS to populate the
            library.
          </Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>CVE</th>
                  <th>Severity</th>
                  <th className="num">CVSS</th>
                  <th className="num">EPSS</th>
                  <th>KEV</th>
                  <th>Published</th>
                </tr>
              </thead>
              <tbody>
                {cves.map((cve) => (
                  <tr
                    key={cve.cve_id}
                    className={selected?.cve_id === cve.cve_id ? "row-active" : ""}
                    onClick={() => setSelected(cve)}
                  >
                    <td className="mono">{cve.cve_id}</td>
                    <td>
                      <SeverityBadge severity={cve.severity} />
                    </td>
                    <td className="num">{cve.cvss_score ?? "—"}</td>
                    <td className="num">{cve.epss ?? "—"}</td>
                    <td>
                      {cve.kev ? (
                        <span className="badge badge-kev">KEV</span>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td className="muted small">{fmtDate(cve.published)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selected && (
        <Panel
          title={selected.cve_id}
          actions={
            <button className="ghost small" onClick={() => setSelected(null)}>
              Close
            </button>
          }
        >
          <p className="block-text">{selected.description ?? "No description."}</p>
          <dl className="meta meta-inline">
            <dt>CVSS</dt>
            <dd>{selected.cvss_score ?? "—"}</dd>
            <dt>EPSS</dt>
            <dd>
              {selected.epss ?? "—"}{" "}
              {selected.epss_percentile !== null && (
                <span className="muted small">
                  ({(selected.epss_percentile * 100).toFixed(1)} percentile)
                </span>
              )}
            </dd>
            <dt>KEV due</dt>
            <dd>{selected.kev_due_date ?? "—"}</dd>
            <dt>Published</dt>
            <dd>{fmtDate(selected.published)}</dd>
            <dt>Modified</dt>
            <dd>{fmtDate(selected.modified)}</dd>
          </dl>
        </Panel>
      )}
    </div>
  );
}

function Lookup() {
  const [provider, setProvider] = useState("shodan");
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<IntelResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.intel(provider, target));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <Panel
        title="External intelligence"
        subtitle="Shodan, Censys and ZoomEye lookups for in-scope assets only. Keys come from the environment."
      >
        <form className="inline-form" onSubmit={run}>
          <select value={provider} onChange={(event) => setProvider(event.target.value)}>
            <option value="shodan">shodan</option>
            <option value="censys">censys</option>
            <option value="zoomeye">zoomeye</option>
          </select>
          <input
            placeholder="in-scope domain or host"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            required
          />
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Looking up…" : "Look up"}
          </button>
        </form>
        {error && (
          <Notice tone="error">
            {error}
            {error.toLowerCase().includes("missing api key") &&
              " — set the matching key in the environment."}
          </Notice>
        )}
      </Panel>

      {result && (
        <Panel title={`${result.provider} result · ${result.target}`}>
          {result.ports.length === 0 ? (
            <Empty>No open ports returned.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Port</th>
                    <th>Service</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {result.ports.map((entry, index) => (
                    <tr key={index}>
                      <td className="mono">{String(entry.port ?? "—")}</td>
                      <td>{String(entry.service ?? "—")}</td>
                      <td className="mono small truncate">
                        {JSON.stringify(entry)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <details className="raw">
            <summary>Raw response</summary>
            <pre>{JSON.stringify(result, null, 2)}</pre>
          </details>
        </Panel>
      )}
    </div>
  );
}
