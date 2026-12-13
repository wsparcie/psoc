import { useState } from "react";
import { api } from "../api";
import { KillChainDiagram } from "../components/KillChainDiagram";
import { Empty, Notice, Panel, Spinner, Tabs, useFetch } from "../components/ui";

type Tab = "killchain" | "lateral" | "hunt" | "canary" | "ioc";

export default function Threat() {
  const [tab, setTab] = useState<Tab>("killchain");

  return (
    <div className="stack">
      <Tabs<Tab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "killchain", label: "Kill Chains" },
          { id: "lateral",   label: "Lateral Movement" },
          { id: "hunt",      label: "Threat Hunt" },
          { id: "canary",    label: "Canary Tokens" },
          { id: "ioc",       label: "IOC Check" },
        ]}
      />
      {tab === "killchain" && <KillChains />}
      {tab === "lateral"   && <Lateral />}
      {tab === "hunt"      && <Hunt />}
      {tab === "canary"    && <Canary />}
      {tab === "ioc"       && <IocCheck />}
    </div>
  );
}

function KillChains() {
  const [windowHours, setWindowHours] = useState(24);
  const { data, error, loading } = useFetch(
    () => api.killchains({ window_hours: windowHours }),
    [windowHours],
  );
  const chains = (data ?? []) as any[];

  const [expanded, setExpanded] = useState<number | null>(null);

  if (loading) return <Spinner />;
  if (error) return <Notice tone="error">{error}</Notice>;

  return (
    <div className="stack">
      <div className="row">
        <label className="field-label">Window</label>
        {[6, 12, 24, 48, 168].map(h => (
          <button
            key={h}
            className={windowHours === h ? "primary small" : "small"}
            onClick={() => setWindowHours(h)}
          >
            {h >= 168 ? "7d" : h >= 48 ? "2d" : `${h}h`}
          </button>
        ))}
        <span className="muted small">{chains.length} chains</span>
      </div>

      {chains.length === 0 ? (
        <Empty>No attack chains in this window. Good.</Empty>
      ) : (
        chains.map((chain, i) => (
          <Panel
            key={chain.source_ip}
            title={
              <span style={{ fontFamily: '"IBM Plex Mono", monospace' }}>
                {chain.source_ip}
              </span>
            }
            subtitle={`${chain.event_count} events · ${chain.targets.length} targets · score ${chain.threat_score}`}
            actions={
              <button className="small" onClick={() => setExpanded(expanded === i ? null : i)}>
                {expanded === i ? "Collapse" : "Expand"}
              </button>
            }
          >
            <KillChainDiagram chain={chain} compact={expanded !== i} />
            {expanded === i && chain.targets.length > 0 && (
              <div style={{ marginTop: ".6rem" }} className="row">
                <span className="muted small">Targets:</span>
                {chain.targets.map((t: string) => (
                  <span key={t} className="badge">{t}</span>
                ))}
              </div>
            )}
          </Panel>
        ))
      )}
    </div>
  );
}

function Lateral() {
  const { data, error, loading } = useFetch(() => api.lateral(), []);
  const findings = data ?? [];

  if (loading) return <Spinner />;
  if (error) return <Notice tone="error">{error}</Notice>;
  if (findings.length === 0) return <Empty>No lateral movement detected in the last 24 h.</Empty>;

  return (
    <Panel title="Lateral movement candidates" subtitle="Single source IP reaching multiple internal hosts">
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th>Source IP</th>
              <th className="num">Hosts reached</th>
              <th>Confidence</th>
              <th>Window start</th>
              <th>Techniques</th>
              <th>Targets (sample)</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f: any) => (
              <tr key={f.source_ip + f.window_start}>
                <td className="mono">{f.source_ip}</td>
                <td className="num">{f.host_count}</td>
                <td>
                  <span className={`badge badge-${f.confidence === "high" ? "danger" : "warn"}`}>
                    {f.confidence}
                  </span>
                </td>
                <td className="mono muted small">{f.window_start?.slice(11, 19) ?? "—"}</td>
                <td>
                  {(f.mitre_techniques ?? []).map((t: string) => (
                    <span key={t} className="badge" style={{ marginRight: ".2rem" }}>{t}</span>
                  ))}
                </td>
                <td className="mono small muted">{(f.dest_hosts ?? []).slice(0, 4).join(", ")}{f.host_count > 4 ? " …" : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function Hunt() {
  const { data: huntData, error, loading, reload } = useFetch(() => api.hunt(), []);
  const data = huntData as any ?? {};

  if (loading) return <Spinner label="Running threat hunt queries…" />;
  if (error) return <Notice tone="error">{error}</Notice>;
  if (!data) return null;

  const beaconing = data.beaconing ?? [];
  const dns = data.dns_tunneling ?? [];
  const portScan = data.port_scan ?? [];
  const total = beaconing.length + dns.length + portScan.length;

  return (
    <div className="stack">
      <div className="row spread">
        <span className="muted small">Run at: {data.run_at ? new Date(data.run_at).toLocaleTimeString() : "—"}</span>
        <button className="small" onClick={reload}>Re-run</button>
      </div>

      {total === 0 && <Empty>No suspicious patterns found in this window.</Empty>}

      {beaconing.length > 0 && (
        <Panel title={`Beaconing — ${beaconing.length} candidates`} subtitle="Near-periodic connections (C2 indicator)">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Src</th><th>Dst</th><th>Port</th><th className="num">Connections</th><th className="num">Mean interval</th><th className="num">Jitter CV</th><th>Confidence</th></tr>
              </thead>
              <tbody>
                {beaconing.map((b: any, i: number) => (
                  <tr key={i}>
                    <td className="mono">{b.src_ip}</td>
                    <td className="mono">{b.dest_ip}</td>
                    <td className="mono">{b.dest_port}</td>
                    <td className="num">{b.connection_count}</td>
                    <td className="num">{b.mean_interval_s}s</td>
                    <td className="num">{b.jitter_cv}</td>
                    <td><span className={`badge badge-${b.confidence === "high" ? "danger" : "warn"}`}>{b.confidence}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {dns.length > 0 && (
        <Panel title={`DNS tunneling — ${dns.length} candidates`} subtitle="High-entropy or long subdomain queries">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Src</th><th>Query</th><th className="num">Entropy</th><th className="num">Longest label</th><th>Confidence</th></tr>
              </thead>
              <tbody>
                {dns.map((d: any, i: number) => (
                  <tr key={i}>
                    <td className="mono">{d.src_ip ?? "—"}</td>
                    <td className="mono small" style={{ maxWidth: 300, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{d.query}</td>
                    <td className="num">{d.entropy}</td>
                    <td className="num">{d.longest_label}</td>
                    <td><span className={`badge badge-${d.confidence === "high" ? "danger" : "warn"}`}>{d.confidence}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {portScan.length > 0 && (
        <Panel title={`Port scan — ${portScan.length} candidates`}>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Src</th><th>Dst</th><th className="num">Ports hit</th><th>Sample ports</th><th>Confidence</th></tr>
              </thead>
              <tbody>
                {portScan.map((p: any, i: number) => (
                  <tr key={i}>
                    <td className="mono">{p.src_ip}</td>
                    <td className="mono">{p.dest_ip}</td>
                    <td className="num">{p.port_count}</td>
                    <td className="mono small muted">{(p.ports_sample ?? []).slice(0, 8).join(", ")}</td>
                    <td><span className={`badge badge-${p.confidence === "high" ? "danger" : "warn"}`}>{p.confidence}</span></td>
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

function Canary() {
  const { data, error, loading, reload } = useFetch(() => api.canaries(), []);
  const [name, setName] = useState("");
  const [kind, setKind] = useState("dns");
  const [desc, setDesc] = useState("");
  const [busy, setBusy] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);

  const tokens = data ?? [];

  const create = async () => {
    if (!name) return;
    setBusy(true); setCreateErr(null);
    try {
      await api.createCanary({ name, kind, description: desc });
      setName(""); setDesc("");
      reload();
    } catch (e: any) {
      setCreateErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  if (loading) return <Spinner />;
  if (error) return <Notice tone="error">{error}</Notice>;

  return (
    <div className="stack">
      <Panel title="Register canary token">
        <div className="inline-form">
          <input placeholder="Token name (e.g. admin-creds.txt)" value={name} onChange={e => setName(e.target.value)} />
          <select value={kind} onChange={e => setKind(e.target.value)} style={{ width: "auto" }}>
            <option value="dns">DNS</option>
            <option value="url">URL</option>
            <option value="file">File</option>
            <option value="port">Port</option>
          </select>
          <input placeholder="Description (optional)" value={desc} onChange={e => setDesc(e.target.value)} />
          <button className="primary" onClick={create} disabled={busy || !name}>
            {busy ? "Creating…" : "Create"}
          </button>
        </div>
        {createErr && <Notice tone="error">{createErr}</Notice>}
      </Panel>

      <Panel title={`${tokens.length} canary tokens`}>
        {tokens.length === 0 ? (
          <Empty>No canary tokens registered.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Name</th><th>Kind</th><th>Triggered</th><th className="num">Hits</th><th>Last triggered</th><th>Token ID</th></tr>
              </thead>
              <tbody>
                {tokens.map((t: any) => (
                  <tr key={t.token_id}>
                    <td>{t.name}</td>
                    <td><span className="badge">{t.kind}</span></td>
                    <td>{t.triggered ? <span className="badge badge-danger">YES</span> : <span className="badge badge-success">CLEAN</span>}</td>
                    <td className="num">{t.trigger_count}</td>
                    <td className="mono muted small">{t.last_triggered ? new Date(t.last_triggered).toLocaleString() : "—"}</td>
                    <td className="mono small muted">{t.hash}</td>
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

function IocCheck() {
  const [input, setInput] = useState("");
  const [result, setResult] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const check = async () => {
    const values = input.split(/[\s,\n]+/).map(v => v.trim()).filter(Boolean);
    if (!values.length) return;
    setBusy(true); setErr(null); setResult(null);
    try {
      const r = await api.checkIocs(values);
      setResult(r);
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };

  const matchCount = result ? Object.keys(result.matches ?? {}).length : 0;

  return (
    <Panel title="Threat intelligence IOC check" subtitle="Feodo Tracker C2 blocklist + local IOC file (env IOC_FILE)">
      <div className="field">
        <label className="field-label">IPs / domains / hashes (one per line or comma-separated)</label>
        <textarea
          rows={5}
          value={input}
          onChange={e => setInput(e.target.value)}
          placeholder={"1.2.3.4\nevil.example.com\nabc123..."}
          spellCheck={false}
        />
      </div>
      <div className="row" style={{ marginTop: ".6rem" }}>
        <button className="primary" onClick={check} disabled={busy || !input.trim()}>
          {busy ? "Checking…" : "Check IOCs"}
        </button>
        {result && (
          <span className={matchCount > 0 ? "error small" : "success small"}>
            {matchCount > 0
              ? `${matchCount} match${matchCount > 1 ? "es" : ""} found`
              : `${result.checked} values checked — clean`}
          </span>
        )}
      </div>
      {err && <Notice tone="error">{err}</Notice>}
      {result && matchCount > 0 && (
        <div className="table-wrap" style={{ marginTop: ".8rem" }}>
          <table className="table">
            <thead>
              <tr><th>Value</th><th>Feed</th><th>Kind</th></tr>
            </thead>
            <tbody>
              {Object.entries(result.matches).flatMap(([value, matches]: [string, any]) =>
                matches.map((m: any, i: number) => (
                  <tr key={`${value}-${i}`}>
                    <td className="mono">{value}</td>
                    <td><span className="badge badge-danger">{m.feed}</span></td>
                    <td>{m.kind}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}
