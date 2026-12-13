"""Alert enrichment pipeline: device identity, subnet classification, VPN detection.

Called after upsert_alert(). Each enricher is optional (skips when its
external dependency is not configured). Results are written back to the Alert
row and committed by the caller.
"""

import ipaddress
import os
from datetime import datetime

from sqlalchemy.orm import Session

from app.models import Alert
from app.soc.loki import LokiClient
from app.soc.oui import lookup_vendor
from app.soc.routeros import RouterOSClient

# Subnets owned by this installation, read from env as comma-separated CIDRs.
# Example: OWNED_SUBNETS=10.0.0.0/8,192.168.1.0/24
_DEFAULT_SUBNETS = ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"]


def _owned_networks() -> list[ipaddress.IPv4Network]:
    raw = os.environ.get("OWNED_SUBNETS", "")
    networks = []
    for cidr in (raw.split(",") if raw else _DEFAULT_SUBNETS):
        cidr = cidr.strip()
        if cidr:
            try:
                networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                pass
    return networks


def _known_subnets() -> list[ipaddress.IPv4Network]:
    """Subnets that have DHCP servers and known hosts (narrower than owned)."""
    raw = os.environ.get("KNOWN_SUBNETS", "")
    if not raw:
        return []
    networks = []
    for cidr in raw.split(","):
        cidr = cidr.strip()
        if cidr:
            try:
                networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                pass
    return networks


def _ip_in_networks(ip: str, networks: list[ipaddress.IPv4Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _vlan_prefix_for_ip(ip: str) -> str:
    """Return the first two octets as a prefix guess for VLAN subnet matching."""
    parts = ip.split(".")
    return ".".join(parts[:2]) + "." if len(parts) >= 2 else ""


def enrich_alert(
    session: Session,
    alert: Alert,
    routeros: RouterOSClient | None = None,
    loki: LokiClient | None = None,
) -> None:
    """Enrich alert in-place. Does not commit — caller owns the transaction."""
    ip = alert.source_ip or alert.dest_ip
    if not ip:
        return

    owned = _owned_networks()
    known = _known_subnets()

    # --- subnet classification ---
    in_owned = _ip_in_networks(ip, owned)
    in_known = _ip_in_networks(ip, known) if known else in_owned
    alert.subnet_known = in_known

    enrichment: dict = {"checked_ip": ip}

    # --- RouterOS device lookup ---
    if routeros:
        try:
            info = routeros.lookup_ip(ip)
            if info.mac_address:
                alert.mac_address = info.mac_address
                alert.mac_vendor = lookup_vendor(info.mac_address)
                enrichment["mac_vendor"] = alert.mac_vendor
            if info.hostname:
                alert.device_hostname = info.hostname
                enrichment["hostname"] = info.hostname
            if info.dhcp_status:
                enrichment["dhcp_status"] = info.dhcp_status
            if info.last_seen:
                enrichment["dhcp_last_seen"] = info.last_seen
        except Exception as exc:
            enrichment["routeros_error"] = str(exc)

    # --- Loki / Zeek flow correlation ---
    if loki and alert.event_time:
        event_time = alert.event_time
        try:
            flows = loki.flows_for_ip(ip, event_time)
            dns_records = loki.dns_for_ip(ip, event_time)
            if flows:
                enrichment["zeek_flows"] = flows[:10]
            if dns_records:
                enrichment["zeek_dns"] = dns_records[:10]

            # VPN/tunnel IP detection: if subnet is unknown but VLAN is a WiFi VLAN,
            # look for a co-located device on the known subnets.
            if not in_known and known and alert.vlan_id is not None:
                prefix = _vlan_prefix_for_ip(known[0].network_address.compressed)
                colocated = loki.find_colocated_device(
                    ip, prefix, event_time
                )
                if colocated:
                    alert.device_ip = colocated["ip"]
                    alert.classification = "vpn_tunnel_ip"
                    enrichment["colocated_device_ip"] = colocated["ip"]
                    enrichment["colocated_flow"] = colocated["flow"]
                    # Try RouterOS lookup on the colocated WiFi IP
                    if routeros and not alert.device_hostname:
                        try:
                            wifi_info = routeros.lookup_ip(colocated["ip"])
                            if wifi_info.hostname:
                                alert.device_hostname = wifi_info.hostname
                                enrichment["hostname"] = wifi_info.hostname
                            if wifi_info.mac_address and not alert.mac_address:
                                alert.mac_address = wifi_info.mac_address
                                alert.mac_vendor = lookup_vendor(wifi_info.mac_address)
                                enrichment["mac_vendor"] = alert.mac_vendor
                        except Exception as exc:
                            enrichment["routeros_wifi_error"] = str(exc)
        except Exception as exc:
            enrichment["loki_error"] = str(exc)

    # --- final classification ---
    if alert.classification is None:
        if not in_known:
            alert.classification = "unknown_subnet"
        elif alert.device_hostname:
            alert.classification = "identified_device"
        else:
            alert.classification = "unidentified_device"

    alert.enrichment = enrichment


def enrich_alert_from_env(session: Session, alert: Alert) -> None:
    """Convenience wrapper that builds clients from environment variables."""
    routeros = RouterOSClient.from_env()
    loki = LokiClient.from_env()
    enrich_alert(session, alert, routeros=routeros, loki=loki)
