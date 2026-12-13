/**
 * Asset coverage heatmap — shows scan/alert coverage across assets and
 * detection techniques. Rows = assets/hosts, columns = coverage dimensions
 * (Recon, Web, Network, CVE, Alerts, SOC).
 */

import type { Asset } from "../types";

interface RiskRow {
  host: string;
  score: number;
  level: string;
  alerts: number;
  findings: number;
}

interface Props {
  assets: Asset[];
  risk: RiskRow[];
}

const COLUMNS = [
  { key: "recon",   label: "RECON" },
  { key: "web",     label: "WEB" },
  { key: "network", label: "NET" },
  { key: "cve",     label: "CVE" },
  { key: "alerts",  label: "ALERTS" },
  { key: "soc",     label: "RISK" },
];

function hmClass(value: number): string {
  if (value === 0) return "hm-0";
  if (value <= 1)  return "hm-1";
  if (value <= 3)  return "hm-2";
  if (value <= 7)  return "hm-3";
  return "hm-4";
}

function critClass(level: string): string {
  if (level === "critical") return "hm-crit";
  return "";
}

export function CoverageHeatmap({ assets, risk }: Props) {
  const riskByHost = new Map<string, RiskRow>();
  for (const r of risk) riskByHost.set(r.host, r);

  const techByAsset = new Map<number, Set<string>>();
  for (const asset of assets) {
    const techs = new Set((asset.technologies ?? []).map((t: string) => t.toLowerCase()));
    techByAsset.set(asset.id, techs);
  }

  // Show top 20 assets by risk score, then rest
  const sortedAssets = [...assets].sort((a, b) => {
    const ra = riskByHost.get(a.value);
    const rb = riskByHost.get(b.value);
    return (rb?.score ?? 0) - (ra?.score ?? 0);
  }).slice(0, 24);

  return (
    <div className="heatmap-wrap">
      <table className="heatmap-table">
        <thead>
          <tr>
            <th style={{ textAlign: "left", minWidth: 160 }}>ASSET</th>
            <th>TYPE</th>
            {COLUMNS.map(c => <th key={c.key}>{c.label}</th>)}
            <th>SCORE</th>
          </tr>
        </thead>
        <tbody>
          {sortedAssets.map(asset => {
            const rr = riskByHost.get(asset.value);
            const techs = techByAsset.get(asset.id) ?? new Set<string>();

            const hasWeb = techs.size > 0 || asset.kind === "url";
            const hasNetwork = asset.kind === "host" || asset.kind === "service";
            const hasCve = techs.size > 0;
            const alertCount = rr?.alerts ?? 0;
            const _findingCount = rr?.findings ?? 0;
            const riskScore = rr?.score ?? 0;

            return (
              <tr key={asset.id}>
                <td style={{ padding: ".28rem .5rem", fontFamily: '"IBM Plex Mono", monospace', fontSize: ".7rem", maxWidth: 180, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {asset.value}
                </td>
                <td style={{ padding: ".28rem .4rem", textAlign: "center", fontSize: ".6rem", color: "var(--muted)", fontFamily: '"IBM Plex Mono", monospace', textTransform: "uppercase" }}>
                  {asset.kind}
                </td>
                <td className={hmClass(1)} title="Recon coverage" style={{ textAlign: "center" }}>✓</td>
                <td className={hasWeb ? hmClass(2) : "hm-0"} title="Web coverage">
                  {hasWeb ? techs.size || "✓" : ""}
                </td>
                <td className={hasNetwork ? hmClass(2) : "hm-0"} title="Network coverage">
                  {hasNetwork ? "✓" : ""}
                </td>
                <td className={hasCve ? hmClass(3) : "hm-0"} title="CVE coverage">
                  {hasCve ? techs.size : ""}
                </td>
                <td
                  className={alertCount > 0 ? (alertCount > 5 ? hmClass(4) : hmClass(2)) : "hm-0"}
                  title={`${alertCount} alerts`}
                >
                  {alertCount > 0 ? alertCount : ""}
                </td>
                <td
                  className={rr ? (critClass(rr.level) || hmClass(Math.min(4, Math.ceil(riskScore / 10)))) : "hm-0"}
                  title={`Risk score: ${riskScore}`}
                >
                  {riskScore > 0 ? riskScore : ""}
                </td>
                <td style={{ padding: ".28rem .4rem", textAlign: "center", fontSize: ".68rem", fontFamily: '"IBM Plex Mono", monospace', color: riskScore > 0 ? "var(--accent)" : "var(--dim)" }}>
                  {riskScore > 0 ? riskScore : "—"}
                </td>
              </tr>
            );
          })}
          {sortedAssets.length === 0 && (
            <tr>
              <td colSpan={8} style={{ padding: "1rem", textAlign: "center", color: "var(--dim)", fontFamily: '"IBM Plex Mono", monospace', fontSize: ".76rem" }}>
                no assets
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
