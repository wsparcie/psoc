import { useState, type FormEvent } from "react";
import { api } from "../api";
import {
  Badge,
  Empty,
  JsonImport,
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
  ApiDiscoverResult,
  FuzzResult,
  JwtAnalysis,
  OpenapiProbeResult,
  PlanRun,
} from "../types";

type Tab = "planner" | "discover" | "jwt" | "fuzz";

export default function Automation() {
  const [tab, setTab] = useState<Tab>("planner");
  return (
    <div className="stack">
      <Notice tone="info">
        Agentic actions are bounded and scope-checked. Planner steps and exposure
        probes need explicit approval; nothing here exploits a target.
      </Notice>
      <Tabs<Tab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "planner", label: "Planner" },
          { id: "discover", label: "API discovery" },
          { id: "jwt", label: "JWT analysis" },
          { id: "fuzz", label: "Exposure probe" },
        ]}
      />
      {tab === "planner" && <Planner />}
      {tab === "discover" && <Discovery />}
      {tab === "jwt" && <Jwt />}
      {tab === "fuzz" && <Fuzz />}
    </div>
  );
}

function Planner() {
  const list = useFetch<PlanRun[]>(() => api.plans(), []);
  const [target, setTarget] = useState("");
  const [goal, setGoal] = useState("");
  const [maxSteps, setMaxSteps] = useState(6);
  const [run, setRun] = useState<PlanRun | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const act = async (fn: () => Promise<PlanRun>) => {
    setBusy(true);
    setError(null);
    try {
      setRun(await fn());
      list.reload();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const create = (event: FormEvent) => {
    event.preventDefault();
    act(() => api.createPlan(target, goal || undefined, maxSteps));
  };

  const pending = run?.steps.find((step) => !step.executed);

  return (
    <div className="stack">
      <Panel
        title="Create a plan"
        subtitle="The planner proposes one non-destructive step at a time; approve each before it runs."
      >
        <form className="inline-form" onSubmit={create}>
          <input
            placeholder="in-scope target"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            required
          />
          <input
            placeholder="goal (optional)"
            value={goal}
            onChange={(event) => setGoal(event.target.value)}
          />
          <input
            type="number"
            min={1}
            max={10}
            value={maxSteps}
            onChange={(event) => setMaxSteps(Number(event.target.value))}
            title="max steps"
          />
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Planning…" : "Start plan"}
          </button>
        </form>
      </Panel>

      {error && <Notice tone="error">{error}</Notice>}

      {run && (
        <Panel
          title={`Plan #${run.id} · ${run.target}`}
          actions={
            <div className="row">
              <StatusBadge status={run.status} />
              {run.status !== "completed" && run.status !== "stopped" && (
                <button
                  className="ghost small"
                  onClick={() => act(() => api.stopPlan(run.id))}
                  disabled={busy}
                >
                  Stop
                </button>
              )}
            </div>
          }
        >
          {run.steps.length === 0 ? (
            <Empty>No steps proposed.</Empty>
          ) : (
            <div className="stack">
              {run.steps.map((step) => (
                <div key={step.id} className="draft">
                  <div className="draft-head">
                    <span>
                      <strong className="mono">{step.tool}</strong>{" "}
                      <span className="muted mono">{step.target}</span>
                    </span>
                    <span className="row">
                      {step.executed ? (
                        <Badge tone="success">executed</Badge>
                      ) : step.approved ? (
                        <Badge tone="success">approved</Badge>
                      ) : (
                        <Badge>needs approval</Badge>
                      )}
                    </span>
                  </div>
                  {step.rationale && (
                    <p className="muted small">{step.rationale}</p>
                  )}
                  {step.observation && (
                    <pre className="report-preview">{step.observation}</pre>
                  )}
                  {!step.executed && !step.approved && (
                    <button
                      className="ghost small"
                      onClick={() => act(() => api.approvePlanStep(run.id, step.id))}
                      disabled={busy}
                    >
                      Approve step
                    </button>
                  )}
                </div>
              ))}
              {pending && pending.approved && (
                <div className="row">
                  <button
                    className="primary"
                    onClick={() => act(() => api.advancePlan(run.id))}
                    disabled={busy}
                  >
                    {busy ? "Running…" : "Run approved step"}
                  </button>
                </div>
              )}
            </div>
          )}
        </Panel>
      )}

      <Panel title="Recent plans">
        {list.loading ? (
          <Spinner />
        ) : list.error ? (
          <Notice tone="error">{list.error}</Notice>
        ) : (list.data ?? []).length === 0 ? (
          <Empty>No plans yet.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th className="num">Steps</th>
                  <th>Created</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {list.data?.map((item) => (
                  <tr key={item.id}>
                    <td className="mono">{item.id}</td>
                    <td className="mono truncate">{item.target}</td>
                    <td>
                      <StatusBadge status={item.status} />
                    </td>
                    <td className="num">{item.steps.length}</td>
                    <td className="muted small">{fmtDate(item.created_at)}</td>
                    <td className="actions-cell">
                      <button
                        className="ghost small"
                        onClick={() => act(() => api.plan(item.id))}
                      >
                        Open
                      </button>
                    </td>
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

const SPEC_SAMPLE = `{
  "openapi": "3.0.0",
  "info": { "title": "Owned API", "version": "1.0" },
  "paths": {
    "/users": { "get": {}, "post": {} },
    "/login": { "post": {} }
  }
}`;

function Discovery() {
  const [target, setTarget] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ApiDiscoverResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [spec, setSpec] = useState<Record<string, unknown> | null>(null);
  const [probeApproved, setProbeApproved] = useState(false);
  const [probeBusy, setProbeBusy] = useState(false);
  const [probeResult, setProbeResult] = useState<OpenapiProbeResult | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);

  const runProbe = async () => {
    if (!spec) return;
    setProbeBusy(true);
    setProbeError(null);
    setProbeResult(null);
    try {
      setProbeResult(
        await api.probeOpenapi(target, spec, probeApproved, token || undefined),
      );
    } catch (err) {
      setProbeError(errorMessage(err));
    } finally {
      setProbeBusy(false);
    }
  };

  const run = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.discoverApi(target, token || undefined));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <Panel
        title="OpenAPI / GraphQL discovery"
        subtitle="Fetches common spec paths and probes GraphQL introspection for an in-scope target."
      >
        <form className="inline-form" onSubmit={run}>
          <input
            placeholder="in-scope base, e.g. api.lab.test"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            required
          />
          <input
            type="password"
            placeholder="bearer token (optional, not stored)"
            value={token}
            onChange={(event) => setToken(event.target.value)}
            autoComplete="off"
          />
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Discovering…" : "Discover"}
          </button>
        </form>
        {error && <Notice tone="error">{error}</Notice>}
        <div className="inset">
          <JsonImport
            label="Import an OpenAPI/Swagger document (offline)"
            hint="Parsed locally; endpoints are stored as assets. No request is sent."
            placeholder={SPEC_SAMPLE}
            buttonLabel="Import spec"
            onSubmit={async (value) => {
              const document = value as Record<string, unknown>;
              const imported = await api.importOpenapi(target, document);
              setSpec(document);
              setResult(imported);
              return `${imported.endpoints.length} endpoints imported`;
            }}
          />
        </div>
      </Panel>

      <Panel
        title="Probe documented endpoints"
        subtitle="Sends GET/HEAD to documented endpoints without path parameters. Explicit approval required; nothing is exploited."
      >
        <div className="row">
          <label className="check">
            <input
              type="checkbox"
              checked={probeApproved}
              onChange={(event) => setProbeApproved(event.target.checked)}
            />
            I approve this active probe
          </label>
          <button
            className="primary"
            onClick={runProbe}
            disabled={!spec || !probeApproved || probeBusy}
          >
            {probeBusy ? "Probing…" : "Probe GET endpoints"}
          </button>
          {!spec && <span className="muted small">Import a spec first.</span>}
        </div>
        {probeError && <Notice tone="error">{probeError}</Notice>}
        {probeResult && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Method</th>
                  <th>Path</th>
                  <th className="num">Status</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                {probeResult.requests.map((row) => (
                  <tr key={`${row.method} ${row.path}`}>
                    <td className="mono">{row.method}</td>
                    <td className="mono">{row.path}</td>
                    <td className="num">{row.status}</td>
                    <td className="small">
                      {row.finding ?? <span className="muted">—</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {result && (
        <Panel title={`Result · ${result.base_url}`}>
          <div className="row">
            <Badge tone={result.openapi ? "success" : undefined}>
              OpenAPI: {result.openapi ? result.openapi.title ?? "found" : "none"}
            </Badge>
            <Badge tone={result.graphql ? "danger" : undefined}>
              GraphQL introspection: {result.graphql ? "enabled" : "no"}
            </Badge>
            <Badge>new findings: {result.findings_created}</Badge>
          </div>
          {result.endpoints.length === 0 ? (
            <Empty>No endpoints discovered.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>Path</th>
                  </tr>
                </thead>
                <tbody>
                  {result.endpoints.map((endpoint) => (
                    <tr key={`${endpoint.method} ${endpoint.path}`}>
                      <td className="mono">{endpoint.method}</td>
                      <td className="mono">{endpoint.path}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}
    </div>
  );
}

function Jwt() {
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<JwtAnalysis | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.analyzeJwt(token.trim()));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <Panel
        title="JWT analysis"
        subtitle="Decodes only; the token is not stored, verified or cracked."
      >
        <form className="stack" onSubmit={run}>
          <textarea
            rows={4}
            placeholder="paste a JWT"
            value={token}
            onChange={(event) => setToken(event.target.value)}
            spellCheck={false}
            required
          />
          <div className="row">
            <button type="submit" className="primary" disabled={busy}>
              {busy ? "Analyzing…" : "Analyze"}
            </button>
            <span className="muted small">Nothing is sent to the target.</span>
          </div>
        </form>
        {error && <Notice tone="error">{error}</Notice>}
      </Panel>

      {result && (
        <div className="grid-2">
          <Panel title="Header / payload">
            <pre className="report-preview">
              {JSON.stringify(
                { header: result.header, payload: result.payload },
                null,
                2,
              )}
            </pre>
          </Panel>
          <Panel title="Findings">
            {result.findings.length === 0 ? (
              <Empty>No issues found.</Empty>
            ) : (
              <ul className="feed">
                {result.findings.map((finding) => (
                  <li key={finding.id}>
                    <span className="feed-title">{finding.title}</span>
                    <span className="feed-meta">
                      <SeverityBadge severity={finding.severity} />
                      <span className="muted small">{finding.detail}</span>
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}

function Fuzz() {
  const [target, setTarget] = useState("");
  const [approved, setApproved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<FuzzResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.fuzzApi(target, approved));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <Panel
        title="Exposure probe"
        subtitle="Requests a short fixed list of well-known sensitive paths with GET. A 200 is recorded as a finding."
      >
        <form className="inline-form" onSubmit={run}>
          <input
            placeholder="in-scope base, e.g. app.lab.test"
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            required
          />
          <label className="check">
            <input
              type="checkbox"
              checked={approved}
              onChange={(event) => setApproved(event.target.checked)}
            />
            I approve this active probe
          </label>
          <button
            type="submit"
            className="primary"
            disabled={busy || !approved}
          >
            {busy ? "Probing…" : "Run probe"}
          </button>
        </form>
        {error && <Notice tone="error">{error}</Notice>}
      </Panel>

      {result && (
        <Panel
          title={`Probe · ${result.base_url}`}
          actions={<Badge>new findings: {result.findings_created}</Badge>}
        >
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Path</th>
                  <th className="num">Status</th>
                  <th>Assessment</th>
                </tr>
              </thead>
              <tbody>
                {result.results.map((row) => (
                  <tr key={row.path}>
                    <td className="mono">{row.path}</td>
                    <td className="num">{row.status}</td>
                    <td>
                      {row.exposed ? (
                        <Badge tone="danger">exposed</Badge>
                      ) : row.protected ? (
                        <Badge tone="success">protected</Badge>
                      ) : row.server_error ? (
                        <Badge tone="warn">server error</Badge>
                      ) : (
                        <span className="muted">not found</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}
