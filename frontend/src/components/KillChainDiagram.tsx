/**
 * Kill-chain diagram — horizontal timeline showing MITRE ATT&CK tactic
 * progression for a single attack chain. Each stage column lights up when
 * the chain reached that tactic.
 */

const _TACTICS = [
  "recon",
  "init-access",
  "execution",
  "persistence",
  "priv-esc",
  "def-evasion",
  "cred-access",
  "discovery",
  "lateral",
  "collection",
  "c2",
  "exfil",
  "impact",
];

const TACTIC_SHORT: Record<string, string> = {
  "reconnaissance":        "RECON",
  "resource-development":  "RES-DEV",
  "initial-access":        "INIT",
  "execution":             "EXEC",
  "persistence":           "PERSIST",
  "privilege-escalation":  "PRIV-ESC",
  "defense-evasion":       "DEF-EVA",
  "credential-access":     "CREDS",
  "discovery":             "DISC",
  "lateral-movement":      "LATERAL",
  "collection":            "COLL",
  "command-and-control":   "C2",
  "exfiltration":          "EXFIL",
  "impact":                "IMPACT",
};

const TACTIC_FULL_ORDER = Object.keys(TACTIC_SHORT);

interface ChainEvent {
  alert_id: number;
  title: string;
  tactic: string | null;
  technique: string | null;
  dest_ip: string | null;
  event_time: string | null;
  severity: string;
}

interface KillChain {
  source_ip: string;
  event_count: number;
  targets: string[];
  tactics: string[];
  highest_tactic: string | null;
  highest_tactic_index: number;
  threat_score: number;
  events: ChainEvent[];
  first_seen: string | null;
  last_seen: string | null;
}

const SEV_COLOR: Record<string, string> = {
  critical: "#f43f5e",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
  info: "#64748b",
};

function fmtTime(ts: string | null): string {
  if (!ts) return "—";
  try {
    return new Date(ts).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  } catch { return ts; }
}

interface Props {
  chain: KillChain;
  compact?: boolean;
}

export function KillChainDiagram({ chain, compact = false }: Props) {
  const tacticSet = new Set(chain.tactics);
  const highestIdx = chain.highest_tactic_index;

  const CELL_W = compact ? 68 : 86;
  const CELL_H = 44;
  const totalW = TACTIC_FULL_ORDER.length * CELL_W + 2;

  return (
    <div>
      {/* Tactic progression bar */}
      <div style={{ overflowX: "auto" }}>
        <svg viewBox={`0 0 ${totalW} ${CELL_H}`} style={{ display: "block", minWidth: totalW, height: CELL_H }}>
          {TACTIC_FULL_ORDER.map((tactic, i) => {
            const active = tacticSet.has(tactic);
            const isHighest = tactic === chain.highest_tactic;
            const passed = i <= highestIdx;
            const x = i * CELL_W;

            return (
              <g key={tactic}>
                {/* Connector arrow */}
                {i > 0 && (
                  <line
                    x1={x} y1={CELL_H / 2}
                    x2={x + 2} y2={CELL_H / 2}
                    stroke={passed ? "#00b4d8" : "#1a2235"}
                    strokeWidth={passed ? 1.5 : 1}
                  />
                )}
                {/* Stage box */}
                <rect
                  x={x + 1} y={4}
                  width={CELL_W - 2} height={CELL_H - 8}
                  fill={active ? "rgba(0,180,216,.18)" : passed ? "rgba(0,180,216,.05)" : "#0a0d13"}
                  stroke={isHighest ? "#f43f5e" : active ? "#00b4d8" : "#1a2235"}
                  strokeWidth={isHighest ? 1.5 : 1}
                />
                {/* Label */}
                <text
                  x={x + CELL_W / 2} y={CELL_H / 2 + 1}
                  textAnchor="middle"
                  dominantBaseline="middle"
                  fontSize="7"
                  fontFamily='"IBM Plex Mono", monospace'
                  fill={active ? "#00b4d8" : passed ? "#3a4455" : "#1e2b3c"}
                  fontWeight={active ? "600" : "400"}
                >
                  {TACTIC_SHORT[tactic] ?? tactic.toUpperCase().slice(0, 7)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Event timeline */}
      {!compact && (
        <div style={{ marginTop: ".6rem", overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: ".7rem", fontFamily: '"IBM Plex Mono", monospace' }}>
            <thead>
              <tr>
                {["Time", "Tactic", "Technique", "Dest", "Title", "Sev"].map(h => (
                  <th key={h} style={{ padding: ".3rem .5rem", textAlign: "left", color: "var(--muted)", borderBottom: "1px solid var(--border-strong)", letterSpacing: ".08em", textTransform: "uppercase", fontSize: ".62rem" }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {chain.events.map((ev) => (
                <tr key={ev.alert_id} style={{ borderBottom: "1px solid var(--border)" }}>
                  <td style={{ padding: ".28rem .5rem", color: "var(--muted)", whiteSpace: "nowrap" }}>{fmtTime(ev.event_time)}</td>
                  <td style={{ padding: ".28rem .5rem", color: tacticSet.has(ev.tactic ?? "") ? "var(--accent)" : "var(--dim)" }}>
                    {ev.tactic ? (TACTIC_SHORT[ev.tactic] ?? ev.tactic) : "—"}
                  </td>
                  <td style={{ padding: ".28rem .5rem" }}>{ev.technique ?? "—"}</td>
                  <td style={{ padding: ".28rem .5rem", color: "var(--muted)" }}>{ev.dest_ip ?? "—"}</td>
                  <td style={{ padding: ".28rem .5rem", maxWidth: "240px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{ev.title}</td>
                  <td style={{ padding: ".28rem .5rem", color: SEV_COLOR[ev.severity] ?? "var(--muted)" }}>
                    {ev.severity.toUpperCase()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
