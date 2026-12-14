"""Build an attack-surface graph linking assets, findings, alerts and CVEs."""

from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Asset, Cve, Finding


def build_graph(session: Session) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    edge_keys: set[tuple[str, str, str]] = set()

    def add_node(node_id: str, node_type: str, label: str, data: dict) -> None:
        nodes.setdefault(
            node_id,
            {"id": node_id, "type": node_type, "label": label, "data": data},
        )

    def add_edge(source: str, target: str, kind: str) -> None:
        key = (source, target, kind)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append({"source": source, "target": target, "type": kind})

    asset_nodes: dict[int, str] = {}
    for asset in session.execute(select(Asset)).scalars():
        node_id = f"asset:{asset.id}"
        asset_nodes[asset.id] = node_id
        add_node(
            node_id,
            "asset",
            asset.value or f"asset-{asset.id}",
            {"kind": asset.kind.value if asset.kind else "unknown",
             "technologies": asset.technologies or []},
        )

    for finding in session.execute(select(Finding)).scalars():
        node_id = f"finding:{finding.id}"
        add_node(
            node_id,
            "finding",
            finding.title,
            {
                "severity": finding.severity.value if finding.severity else "info",
                "status": finding.status.value if finding.status else "new",
                "cve": finding.cve,
                "kev": finding.kev,
            },
        )
        if finding.asset_id in asset_nodes:
            add_edge(node_id, asset_nodes[finding.asset_id], "affects")
        if finding.cve:
            cve_id = f"cve:{finding.cve}"
            add_node(cve_id, "cve", finding.cve, {"cve": finding.cve})
            add_edge(node_id, cve_id, "references")

    referenced_cves = {n["label"] for n in nodes.values() if n["type"] == "cve"}
    if referenced_cves:
        cve_rows = session.execute(select(Cve).where(Cve.cve_id.in_(referenced_cves))).scalars()
        cve_ids = {row.cve_id: row for row in cve_rows}
    else:
        cve_ids = {}
    for node in nodes.values():
        if node["type"] == "cve" and node["label"] in cve_ids:
            row = cve_ids[node["label"]]
            node["data"] = {
                "cve": row.cve_id,
                "severity": row.severity.value if row.severity else None,
                "kev": row.kev,
                "epss": row.epss,
            }

    for alert in session.execute(select(Alert)).scalars():
        node_id = f"alert:{alert.id}"
        add_node(
            node_id,
            "alert",
            alert.title or alert.external_id or f"alert-{alert.id}",
            {
                "severity": alert.severity.value if alert.severity else "info",
                "source": alert.source,
                "mitre": alert.mitre or [],
                "classification": getattr(alert, "classification", None),
                "device_hostname": getattr(alert, "device_hostname", None),
            },
        )
        if alert.asset_id in asset_nodes:
            add_edge(node_id, asset_nodes[alert.asset_id], "observed_on")
        elif alert.host:
            host_id = f"host:{alert.host}"
            add_node(host_id, "host", alert.host, {"source": "alert"})
            add_edge(node_id, host_id, "targets")

        # MITRE ATT&CK technique nodes
        for technique in alert.mitre or []:
            tech_id = f"technique:{technique}"
            add_node(tech_id, "technique", str(technique), {"technique": str(technique)})
            add_edge(node_id, tech_id, "uses")

        # Device identity edges (from enrichment)
        device_ip = getattr(alert, "device_ip", None)
        if device_ip:
            dev_id = f"device:{device_ip}"
            hostname = getattr(alert, "device_hostname", None) or device_ip
            add_node(dev_id, "device", hostname, {"ip": device_ip})
            add_edge(node_id, dev_id, "attributed_to")

    node_list = sorted(nodes.values(), key=lambda item: (item["type"], item["label"] or ""))
    counts = Counter(node["type"] for node in node_list)
    return {
        "nodes": node_list,
        "edges": edges,
        "counts": {
            "nodes": len(node_list),
            "edges": len(edges),
            "by_type": dict(counts),
        },
    }
