import { api } from "../api";
import { CoverageHeatmap } from "../components/CoveragHeatmap";
import { TopologyMap } from "../components/TopologyMap";
import { Empty, Notice, Panel, Spinner, Tabs, useFetch } from "../components/ui";
import { useState } from "react";
import type { Asset } from "../types";

type Tab = "topology" | "coverage";

export default function NetworkMap() {
  const [tab, setTab] = useState<Tab>("topology");

  const { data, error, loading } = useFetch(async () => {
    const [assetList, risk, alerts] = await Promise.all([
      api.assets(),
      api.risk(),
      api.alerts({ limit: 200 }),
    ]);
    return { assets: assetList as Asset[], risk, alerts };
  }, []);

  if (loading) return <Spinner />;
  if (error) return <Notice tone="error">{error}</Notice>;
  if (!data) return null;

  const { assets, risk, alerts } = data;

  return (
    <div className="stack">
      <Tabs<Tab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "topology",  label: "Network topology" },
          { id: "coverage",  label: "Asset coverage" },
        ]}
      />

      {tab === "topology" && (
        <Panel
          title="Network topology"
          subtitle={`${assets.length} assets · ${alerts.length} recent alerts`}
        >
          {assets.length === 0 ? (
            <Empty>No assets discovered yet. Run a recon pipeline first.</Empty>
          ) : (
            <TopologyMap assets={assets} alerts={alerts as any[]} width={1100} />
          )}
          <div className="row" style={{ marginTop: ".75rem" }}>
            <span className="muted small">
              Nodes shown by VLAN based on IP prefix. Assets without a known subnet appear in the unrouted zone.
            </span>
          </div>
        </Panel>
      )}

      {tab === "coverage" && (
        <Panel
          title="Asset coverage heatmap"
          subtitle="Recon, web, network, CVE, alert, and risk coverage per asset"
        >
          <div className="row" style={{ marginBottom: ".6rem" }}>
            {[
              { cls: "hm-0", label: "No coverage" },
              { cls: "hm-1", label: "Minimal" },
              { cls: "hm-2", label: "Partial" },
              { cls: "hm-3", label: "Good" },
              { cls: "hm-4", label: "Full" },
              { cls: "hm-crit", label: "Critical risk" },
            ].map(({ cls, label }) => (
              <span key={cls} style={{ display: "flex", alignItems: "center", gap: ".3rem" }}>
                <span className={cls} style={{ display: "inline-block", width: 16, height: 12, border: "1px solid var(--border)" }} />
                <span className="muted small">{label}</span>
              </span>
            ))}
          </div>
          {assets.length === 0 ? (
            <Empty>No assets yet.</Empty>
          ) : (
            <CoverageHeatmap assets={assets} risk={risk as any[]} />
          )}
        </Panel>
      )}
    </div>
  );
}
