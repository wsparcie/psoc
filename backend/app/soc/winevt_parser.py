"""Windows Event Log XML parser → normalized alert dict.

Parses individual <Event>…</Event> XML fragments as produced by the Windows
Event Log API, wevtutil or Wazuh's Windows agent (which ships the raw XML).
Only security-relevant Event IDs produce alerts; others return None.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from app.models import Severity


# Event IDs we care about and their severity + title template
# fmt: off
_EVENT_MAP: dict[int, tuple[Severity, str]] = {
    # Logon/logoff
    4624: (Severity.info,     "Successful logon"),
    4625: (Severity.medium,   "Failed logon attempt"),
    4634: (Severity.info,     "Account logoff"),
    4648: (Severity.medium,   "Logon with explicit credentials"),
    4672: (Severity.medium,   "Special privileges assigned to new logon"),
    # Account management
    4720: (Severity.high,     "User account created"),
    4722: (Severity.medium,   "User account enabled"),
    4723: (Severity.low,      "Password change attempted"),
    4724: (Severity.medium,   "Password reset"),
    4725: (Severity.medium,   "User account disabled"),
    4726: (Severity.high,     "User account deleted"),
    4728: (Severity.high,     "Member added to security-enabled global group"),
    4732: (Severity.high,     "Member added to security-enabled local group"),
    4756: (Severity.high,     "Member added to security-enabled universal group"),
    # Policy / audit
    4719: (Severity.high,     "System audit policy changed"),
    4739: (Severity.high,     "Domain policy changed"),
    # Process execution
    4688: (Severity.info,     "New process created"),
    4689: (Severity.info,     "Process exited"),
    # Scheduled tasks
    4698: (Severity.high,     "Scheduled task created"),
    4702: (Severity.medium,   "Scheduled task updated"),
    # Service
    7045: (Severity.high,     "New service installed"),
    # PowerShell
    4103: (Severity.medium,   "PowerShell module logging"),
    4104: (Severity.high,     "PowerShell script block logging"),
    # Credential access
    4776: (Severity.medium,   "NTLM credential validation"),
    4771: (Severity.medium,   "Kerberos pre-auth failed"),
    4768: (Severity.info,     "Kerberos TGT requested"),
    # Clear logs
    1102: (Severity.critical, "Audit log cleared"),
    104:  (Severity.critical, "System log cleared"),
}
# fmt: on

_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _find(elem, path: str) -> str | None:
    child = elem.find(path, _NS)
    if child is not None:
        return (child.text or "").strip() or None
    return None


def _data(event_data, name: str) -> str | None:
    """Find <Data Name="name"> inside EventData."""
    if event_data is None:
        return None
    for data in event_data.findall("e:Data", _NS):
        if data.get("Name") == name:
            return (data.text or "").strip() or None
    return None


def parse_winlog_xml(xml_text: str) -> dict | None:
    """Parse a single Windows Event Log XML record. Returns None if not actionable."""
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError:
        return None

    # Support both bare <Event> and wrapped
    if root.tag.endswith("Event"):
        event_elem = root
    else:
        event_elem = root.find(".//{*}Event")
        if event_elem is None:
            return None

    system = event_elem.find("e:System", _NS)
    if system is None:
        return None

    event_id_elem = system.find("e:EventID", _NS)
    if event_id_elem is None:
        return None
    try:
        event_id = int(event_id_elem.text or "0")
    except ValueError:
        return None

    if event_id not in _EVENT_MAP:
        return None

    severity, title_tpl = _EVENT_MAP[event_id]

    # Timestamps
    time_created = system.find("e:TimeCreated", _NS)
    raw_ts = time_created.get("SystemTime") if time_created is not None else None
    ts: datetime | None = None
    if raw_ts:
        try:
            ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        except ValueError:
            pass
    if ts is None:
        ts = datetime.now(timezone.utc)

    computer = _find(system, "e:Computer") or "-"
    provider = system.find("e:Provider", _NS)
    source_name = provider.get("Name") if provider is not None else "Windows"
    channel = _find(system, "e:Channel") or "Security"

    event_data = event_elem.find("e:EventData", _NS)
    subject_user = _data(event_data, "SubjectUserName") or _data(event_data, "TargetUserName")
    subject_domain = _data(event_data, "SubjectDomainName") or _data(event_data, "TargetDomainName")
    logon_type = _data(event_data, "LogonType")
    process_name = _data(event_data, "NewProcessName") or _data(event_data, "ProcessName")
    ip_address = _data(event_data, "IpAddress") or _data(event_data, "WorkstationName")
    ip_port = _data(event_data, "IpPort")

    # Clean up sentinel values
    if ip_address in ("-", "::1", "127.0.0.1", "LOCAL"):
        ip_address = None

    description_parts = [title_tpl]
    if subject_user and subject_user != "-":
        domain_part = f"\\{subject_domain}" if subject_domain and subject_domain != "-" else ""
        description_parts.append(f"Account: {subject_user}{domain_part}")
    if logon_type:
        description_parts.append(f"Logon type: {logon_type}")
    if process_name:
        description_parts.append(f"Process: {process_name}")

    return {
        "source_ip": ip_address,
        "dest_ip": computer if ip_address else None,
        "dest_port": int(ip_port) if ip_port and ip_port.isdigit() else None,
        "protocol": None,
        "event_time": ts.isoformat(),
        "severity": severity.value,
        "title": f"WinEvent {event_id}: {title_tpl}",
        "description": " | ".join(description_parts),
        "source": "winlog",
        "external_id": None,
        "mitre_techniques": _mitre_for(event_id),
        "raw": {
            "event_id": event_id,
            "computer": computer,
            "channel": channel,
            "source_name": source_name,
        },
    }


def _mitre_for(event_id: int) -> list[str]:
    mapping = {
        4625: ["T1110"],        # Brute force
        4648: ["T1078"],        # Valid accounts
        4672: ["T1078.002"],    # Domain accounts
        4720: ["T1136"],        # Create account
        4728: ["T1098"],        # Account manipulation
        4732: ["T1098"],
        4756: ["T1098"],
        4698: ["T1053.005"],    # Scheduled task
        4702: ["T1053.005"],
        7045: ["T1543.003"],    # Windows service
        4104: ["T1059.001"],    # PowerShell
        1102: ["T1070.001"],    # Clear log
        104:  ["T1070.001"],
        4776: ["T1557"],        # LLMNR/NBT-NS poisoning / credential access
    }
    return mapping.get(event_id, [])
