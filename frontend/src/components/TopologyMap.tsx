/**
 * Network topology map — SVG diagram showing VLANs as swim-lanes with
 * assets/hosts plotted as nodes. Alerts on a host light up its node.
 */

import type { Asset } from "../types";

interface AlertNode {
  source_ip?: string | null;
  dest_ip?: string | null;
  device_hostname?: string | null;
  device_ip?: string | null;
  vlan_id?: number | null;
}

interface TopoProps {
  assets: Asset[];
  alerts?: AlertNode[];
  width?: number;
}

// VLAN definitions — reflects homelab topology; adjust via props or config.
const VLANS = [
  { id: 10,  label: "VLAN 10 — Mgmt / WiFi",   y: 40,  color: "#0ea5e9" },
  { id: 20,  label: "VLAN 20 — Servers",        y: 180, color: "#22c55e" },
  { id: 30,  label: "VLAN 30 — IoT",            y: 320, color: "#f59e0b" },
  { id: 40,  label: "VLAN 40 — Guest",          y: 420, color: "#a855f7" },
  { id: 50,  label: "VLAN 50 — CCTV",           y: 520, color: "#ec4899" },
  { id: 60,  label: "VLAN 60 — Monitoring",     y: 620, color: "#14b8a6" },
];

const VLAN_H = 110;
const NODE_R = 7;
const PAD = 24;

function guessVlan(value: string): number | null {
  if (value.startsWith("10.0.10.")) return 10;
  if (value.startsWith("10.0.20.")) return 20;
  if (value.startsWith("10.0.30.")) return 30;
  if (value.startsWith("10.0.40.")) return 40;
  if (value.startsWith("10.0.50.")) return 50;
  if (value.startsWith("10.0.60.")) return 60;
  return null;
}

export function TopologyMap({ assets, alerts = [], width = 900 }: TopoProps) {
  const alertIPs = new Set<string>();
  for (const a of alerts) {
    if (a.source_ip) alertIPs.add(a.source_ip);
    if (a.device_ip) alertIPs.add(a.device_ip);
  }

  // Group assets by VLAN
  const byVlan: Record<number, Asset[]> = { 10: [], 20: [], 30: [], 40: [], 50: [], 60: [] };
  const unrouted: Asset[] = [];
  for (const asset of assets) {
    const vlan = guessVlan(asset.value);
    if (vlan && byVlan[vlan]) byVlan[vlan].push(asset);
    else unrouted.push(asset);
  }

  const totalH = VLANS.length * (VLAN_H + 20) + 60;

  return (
    <div className="topo-wrap">
      <svg
        className="topo-svg"
        viewBox={`0 0 ${width} ${totalH}`}
        style={{ minHeight: totalH }}
        aria-label="Network topology map"
      >
        {/* Router node at top-center */}
        <g transform={`translate(${width / 2}, 22)`}>
          <rect
            x={-28} y={-11} width={56} height={22}
            className="topo-node-router"
          />
          <text className="topo-node-label" textAnchor="middle" dy="4" fontSize="8">
            RB5009 / CRS328
          </text>
        </g>

        {VLANS.map((vlan, vi) => {
          const nodes = byVlan[vlan.id] ?? [];
          const y = 55 + vi * (VLAN_H + 20);
          const cols = Math.max(1, Math.floor((width - PAD * 2) / 90));

          return (
            <g key={vlan.id}>
              {/* VLAN swim-lane */}
              <rect
                x={PAD} y={y}
                width={width - PAD * 2} height={VLAN_H}
                className="topo-vlan-bg"
              />
              <text
                x={PAD + 8} y={y + 14}
                className="topo-vlan-label"
                style={{ fill: vlan.color }}
              >
                {vlan.label}
              </text>

              {/* Spine line from router */}
              <line
                x1={width / 2} y1={33}
                x2={width / 2} y2={y}
                className="topo-edge"
              />
              <line
                x1={PAD + 40} y1={y + 1}
                x2={width - PAD - 40} y2={y + 1}
                stroke={vlan.color} strokeWidth={1} strokeOpacity={.3}
              />

              {/* Asset nodes */}
              {nodes.map((asset, i) => {
                const col = i % cols;
                const row = Math.floor(i / cols);
                const nx = PAD + 50 + col * 90;
                const ny = y + 32 + row * 42;
                const hasAlert = alertIPs.has(asset.value);
                const fill = hasAlert ? "#f59e0b" : vlan.color;

                return (
                  <g key={asset.id} transform={`translate(${nx}, ${ny})`}>
                    <circle r={NODE_R} className="topo-node-host" style={{ fill }} />
                    {hasAlert && (
                      <circle r={NODE_R + 4} fill="none" stroke="#f59e0b" strokeWidth={1} strokeOpacity={.5} />
                    )}
                    <text
                      className="topo-node-label"
                      textAnchor="middle"
                      y={NODE_R + 10}
                      fontSize="7.5"
                    >
                      {asset.value.length > 16 ? asset.value.slice(-14) : asset.value}
                    </text>
                  </g>
                );
              })}

              {nodes.length === 0 && (
                <text
                  x={PAD + 14} y={y + VLAN_H / 2 + 5}
                  fill="#2a3545" fontSize="9"
                  fontFamily='"IBM Plex Mono", monospace'
                >
                  no assets
                </text>
              )}
            </g>
          );
        })}

        {/* Legend */}
        <g transform={`translate(${width - 160}, 10)`}>
          {[
            { color: "#0ea5e9", label: "Host / asset" },
            { color: "#f59e0b", label: "Alert active" },
            { color: "#ef4444", label: "Router / GW" },
          ].map(({ color, label }, i) => (
            <g key={label} transform={`translate(0, ${i * 14})`}>
              <rect width={8} height={8} y={-6} fill={color} />
              <text x={12} fontSize="7.5" fill="#5e6e87" fontFamily='"IBM Plex Mono", monospace'>{label}</text>
            </g>
          ))}
        </g>
      </svg>
    </div>
  );
}
