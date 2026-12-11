import { useState, type FormEvent } from "react";
import { api } from "../api";
import {
  Empty,
  JsonImport,
  Notice,
  Panel,
  SeverityBadge,
  Spinner,
  Tabs,
  errorMessage,
  fmtDate,
  useFetch,
} from "../components/ui";
import type { Alert, Detection, DetectionRun, Graph, RiskRow } from "../types";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

type Tab = "alerts" | "risk" | "detections" | "ingest" | "graph";

const WAZUH_SAMPLE = `[
  {
    "id": "1700000001",
    "timestamp": "2026-01-01T10:00:00Z",
    "rule": {
      "id": "5710",
      "description": "sshd brute force",
      "level": 10,
      "mitre": { "id": ["T1110"] }
    },
    "agent": { "name": "web01.lab.test", "ip": "10.0.0.5" }
  }
]`;

const SURICATA_SAMPLE = `[
  {
    "timestamp": "2026-01-01T10:00:00Z",
    "event_type": "alert",
    "src_ip": "10.0.0.5",
    "dest_ip": "10.0.0.9",
    "community_id": "1:abc123",
    "alert": {
      "signature": "ET SCAN potential port scan",
      "signature_id": 2000001,
      "severity": 1,
      "category": "Attempted Information Leak",
      "metadata": { "mitre_technique_id": ["T1046"] }
    }
  }
]`;

function asArray(value: unknown): unknown[] {
  if (!Array.isArray(value)) {
    throw new Error("expected a JSON array");
  }
  return value;
}

export default function Soc() {
  const [tab, setTab] = useState<Tab>("alerts");
  return (
    <div className="stack">
      <Tabs<Tab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "alerts", label: "Alerts" },
          { id: "risk", label: "Risk" },
          { id: "detections", label: "Detections" },
          { id: "ingest", label: "Ingest" },
          { id: "graph", label: "Attack graph" },
        ]}
      />
      {tab === "alerts" && <Alerts />}
      {tab === "risk" && <Risk />}
      {tab === "detections" && <Detections />}
      {tab === "ingest" && <Ingest />}
      {tab === "graph" && <GraphPanel />}
    </div>
  );
}

function Alerts() {
  const [source, setSource] = useState("");
  const [severity, setSeverity] = useState("");
  const [host, setHost] = useState("");

  const { data, error, loading } = useFetch<Alert[]>(
    () =>
      api.alerts({
        source: source || undefined,
        severity: severity || undefined,
        host: host || undefined,
        limit: 300,
      }),
    [source, severity, host],
  );
  const alerts = data ?? [];

  return (
    <Panel
      title="Alert queue"
      subtitle="Wazuh and Suricata, deduplicated by (source, external_id)."
    >
      <div className="filters">
        <input
          placeholder="Filter by host"
          value={host}
          onChange={(event) => setHost(event.target.value)}
        />
        <select value={source} onChange={(event) => setSource(event.target.value)}>
          <option value="">All sources</option>
          <option value="wazuh">wazuh</option>
          <option value="suricata">suricata</option>
        </select>
        <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
          <option value="">All severities</option>
          {SEVERITIES.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </select>
      </div>

      {loading ? (
        <Spinner />
      ) : error ? (
        <Notice tone="error">{error}</Notice>
      ) : alerts.length === 0 ? (
        <Empty>No alerts. Ingest some from the Ingest tab.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Source</th>
                <th>Severity</th>
                <th>Title</th>
                <th>Host</th>
                <th>MITRE</th>
                <th>Event time</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    <span className="badge">{alert.source}</span>
                  </td>
                  <td>
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td>{alert.title ?? "—"}</td>
                  <td className="mono">{alert.host ?? "—"}</td>
                  <td className="mono small">{alert.mitre.join(", ") || "—"}</td>
                  <td className="muted small">{fmtDate(alert.event_time)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function Risk() {
  const { data, error, loading } = useFetch<RiskRow[]>(() => api.risk(), []);
  const rows = data ?? [];

  return (
    <Panel
      title="Risk by host"
      subtitle="Weighted alerts and findings; KEV findings score higher."
    >
      {loading ? (
        <Spinner />
      ) : error ? (
        <Notice tone="error">{error}</Notice>
      ) : rows.length === 0 ? (
        <Empty>No risk data yet.</Empty>
      ) : (
        <div className="table-wrap">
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
              {rows.map((row) => (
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
        </div>
      )}
    </Panel>
  );
}

function Detections() {
  const { data, error, loading, reload } = useFetch<Detection[]>(
    () => api.detections(),
    [],
  );
  const [name, setName] = useState("");
  const [technique, setTechnique] = useState("");
  const [description, setDescription] = useState("");
  const [safe, setSafe] = useState(true);
  const [approved, setApproved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [runResult, setRunResult] = useState<DetectionRun | null>(null);

  const create = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setFormError(null);
    try {
      await api.createDetection({
        name,
        technique_id: technique,
        description: description || undefined,
        safe,
      });
      setName("");
      setTechnique("");
      setDescription("");
      reload();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const run = async (id: number) => {
    setBusy(true);
    setFormError(null);
    setRunResult(null);
    try {
      setRunResult(await api.runDetection(id, approved));
      reload();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <Panel
        title="Detection tests"
        subtitle="Safe test cases mapped to MITRE ATT&CK. Running checks ingested alerts only; it never attacks a target."
      >
        <form className="inline-form" onSubmit={create}>
          <input
            placeholder="name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            required
          />
          <input
            placeholder="technique id, e.g. T1110"
            value={technique}
            onChange={(event) => setTechnique(event.target.value)}
            required
          />
          <input
            placeholder="description (optional)"
            value={description}
            onChange={(event) => setDescription(event.target.value)}
          />
          <label className="check">
            <input
              type="checkbox"
              checked={safe}
              onChange={(event) => setSafe(event.target.checked)}
            />
            safe
          </label>
          <button type="submit" className="primary" disabled={busy}>
            Add test
          </button>
        </form>

        <label className="check approval">
          <input
            type="checkbox"
            checked={approved}
            onChange={(event) => setApproved(event.target.checked)}
          />
          I approve running the selected safe detection test
        </label>

        {formError && <Notice tone="error">{formError}</Notice>}
        {runResult && (
          <Notice tone={runResult.detected ? "success" : "warn"}>
            {runResult.detected
              ? `Detected — matching alert recorded for ${runResult.technique_id}.`
              : `Not detected — no matching alert for ${runResult.technique_id}.`}
          </Notice>
        )}

        {loading ? (
          <Spinner />
        ) : error ? (
          <Notice tone="error">{error}</Notice>
        ) : (data ?? []).length === 0 ? (
          <Empty>No detection tests yet.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Technique</th>
                  <th>Safe</th>
                  <th>Last run</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data?.map((test) => (
                  <tr key={test.id}>
                    <td>{test.name}</td>
                    <td className="mono">{test.technique_id}</td>
                    <td>{test.safe ? "yes" : "no"}</td>
                    <td className="small">
                      {test.last_run
                        ? `${test.last_run.detected ? "detected" : "not detected"} · ${fmtDate(test.last_run.ran_at)}`
                        : "—"}
                    </td>
                    <td className="actions-cell">
                      <button
                        className="primary small"
                        onClick={() => run(test.id)}
                        disabled={busy || !approved || !test.safe}
                      >
                        Run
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

function Ingest() {
  return (
    <div className="grid-2">
      <Panel title="Ingest Wazuh alerts">
        <JsonImport
          label="Wazuh alert JSON array"
          hint="Read-only; parsed into the shared alert table."
          placeholder={WAZUH_SAMPLE}
          buttonLabel="Ingest"
          onSubmit={async (value) => {
            const result = await api.ingestWazuh(asArray(value));
            return `${result.ingested} alerts ingested`;
          }}
        />
      </Panel>
      <Panel title="Ingest Suricata EVE">
        <JsonImport
          label="Suricata EVE JSON array"
          hint="Only event_type=alert records are stored."
          placeholder={SURICATA_SAMPLE}
          buttonLabel="Ingest"
          onSubmit={async (value) => {
            const result = await api.ingestSuricata(asArray(value));
            return `${result.ingested} alerts ingested`;
          }}
        />
      </Panel>
    </div>
  );
}

function GraphPanel() {
  const { data, error, loading, reload } = useFetch<Graph>(() => api.graph(), []);
  if (loading) return <Spinner />;
  if (error) return <Notice tone="error">{error}</Notice>;
  if (!data) return null;

  const types = Array.from(new Set(data.nodes.map((node) => node.type))).sort();
  const byType: Record<string, Array<{ id: string; label: string }>> = {};
  for (const node of data.nodes) {
    (byType[node.type] ??= []).push(node);
  }
  const width = 900;
  const tallest = types.reduce(
    (max, type) => Math.max(max, byType[type].length),
    0,
  );
  const height = Math.max(320, tallest * 26 + 40);
  const colWidth = width / Math.max(types.length, 1);
  const positions: Record<string, { x: number; y: number }> = {};
  types.forEach((type, column) => {
    const items = byType[type];
    const gap = Math.min(26, (height - 50) / Math.max(items.length, 1));
    items.forEach((node, index) => {
      positions[node.id] = {
        x: colWidth * column + colWidth / 2,
        y: 28 + index * gap,
      };
    });
  });

  return (
    <div className="stack">
      <Panel
        title="Attack-surface graph"
        subtitle="Links assets, findings, alerts and CVEs."
        actions={
          <div className="row">
            <span className="badge">{data.counts.nodes} nodes</span>
            <span className="badge">{data.counts.edges} edges</span>
            <button className="ghost small" onClick={reload}>
              Refresh
            </button>
          </div>
        }
      >
        <div className="row">
          {Object.entries(data.counts.by_type).map(([type, count]) => (
            <span key={type} className="badge">
              {type}: {count}
            </span>
          ))}
        </div>
      </Panel>

      <Panel
        title="Visualisation"
        subtitle="Nodes are grouped by type; lines are relationships."
      >
        <div className="graph-wrap">
          <svg
            className="graph-svg"
            viewBox={`0 0 ${width} ${height}`}
            role="img"
            aria-label="Attack-surface graph"
          >
            {data.edges.map((edge, index) => {
              const from = positions[edge.source];
              const to = positions[edge.target];
              if (!from || !to) return null;
              return (
                <line
                  key={`edge-${index}`}
                  x1={from.x}
                  y1={from.y}
                  x2={to.x}
                  y2={to.y}
                  className="graph-edge"
                />
              );
            })}
            {data.nodes.map((node) => {
              const point = positions[node.id];
              if (!point) return null;
              const label =
                node.label.length > 18
                  ? `${node.label.slice(0, 17)}…`
                  : node.label;
              return (
                <g key={node.id}>
                  <circle
                    cx={point.x}
                    cy={point.y}
                    r={7}
                    className={`graph-node graph-${node.type}`}
                  />
                  <text x={point.x + 10} y={point.y + 4} className="graph-label">
                    {label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
        <div className="row">
          {types.map((type) => (
            <span key={type} className="badge">
              {type}
            </span>
          ))}
        </div>
      </Panel>

      <div className="grid-2">
        <Panel title="Nodes">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Label</th>
                </tr>
              </thead>
              <tbody>
                {data.nodes.map((node) => (
                  <tr key={node.id}>
                    <td>
                      <span className="badge">{node.type}</span>
                    </td>
                    <td className="mono truncate">{node.label}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="Edges">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Source</th>
                  <th>Target</th>
                </tr>
              </thead>
              <tbody>
                {data.edges.map((edge, index) => (
                  <tr key={`${edge.source}-${edge.target}-${index}`}>
                    <td>
                      <span className="badge">{edge.type}</span>
                    </td>
                    <td className="mono small truncate">{edge.source}</td>
                    <td className="mono small truncate">{edge.target}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>
    </div>
  );
}
