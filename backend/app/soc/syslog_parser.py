"""Syslog RFC 5424 and RFC 3164 parser → normalized alert dict.

Parses a single syslog line. Attempts RFC 5424 first (structured header),
falls back to RFC 3164 (BSD syslog). Returns None for lines that cannot
be turned into a meaningful alert (empty message, blank structured data only).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from app.models import Severity
from app.soc.alerts import parse_time


# RFC 5424: <PRIVAL>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
_RFC5424 = re.compile(
    r"^<(\d+)>(\d+)\s+"           # priority + version
    r"(\S+)\s+"                    # timestamp
    r"(\S+)\s+"                    # hostname
    r"(\S+)\s+"                    # app-name
    r"(\S+)\s+"                    # procid
    r"(\S+)\s+"                    # msgid
    r"(\[.*?\]|-)\s*"              # structured-data (lazy, optional)
    r"(.*)$",                      # msg
    re.DOTALL,
)

# RFC 3164: <PRIVAL>Mmm DD HH:MM:SS HOSTNAME TAG: MSG
_RFC3164 = re.compile(
    r"^<(\d+)>"
    r"([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(\S+)\s+"                    # hostname
    r"(\S+?):\s*"                  # tag (may include PID like sshd[1234])
    r"(.*)$",
    re.DOTALL,
)

# Facility → short name
_FACILITY = {
    0: "kern", 1: "user", 2: "mail", 3: "daemon",
    4: "auth", 5: "syslog", 6: "lpr", 7: "news",
    8: "uucp", 9: "cron", 10: "authpriv", 11: "ftp",
    16: "local0", 17: "local1", 18: "local2", 19: "local3",
    20: "local4", 21: "local5", 22: "local6", 23: "local7",
}

_SYSLOG_SEV = {
    0: Severity.critical, 1: Severity.critical, 2: Severity.critical,
    3: Severity.high, 4: Severity.medium, 5: Severity.low,
    6: Severity.info, 7: Severity.info,
}

# Keywords that bump severity
_CRIT_WORDS = re.compile(
    r"\b(attack|exploit|malware|ransomware|unauthorized|compromised|intrusion|"
    r"breach|injection|overflow|root|sudo|privilege|escalat)\b",
    re.IGNORECASE,
)
_HIGH_WORDS = re.compile(
    r"\b(failed|invalid|denied|error|warning|brute.?force|scan|flood)\b",
    re.IGNORECASE,
)


def _keyword_severity(msg: str, base: Severity) -> Severity:
    if _CRIT_WORDS.search(msg):
        return Severity.high if base in (Severity.info, Severity.low) else base
    if _HIGH_WORDS.search(msg):
        return Severity.medium if base == Severity.info else base
    return base


def parse_syslog(line: str) -> dict | None:
    """Parse one syslog line. Returns a normalized alert dict or None."""
    line = line.strip()
    if not line:
        return None

    hostname = "-"
    app_name = "syslog"
    procid = "-"
    msg = ""
    ts: datetime | None = None
    sev = Severity.info

    m5424 = _RFC5424.match(line)
    m3164 = _RFC3164.match(line)

    if m5424:
        priv, _ver, raw_ts, hostname, app_name, procid, _msgid, _sd, msg = m5424.groups()
        priority = int(priv)
        facility, severity_code = divmod(priority, 8)
        sev = _SYSLOG_SEV.get(severity_code, Severity.info)
        ts = parse_time(raw_ts)
    elif m3164:
        priv, raw_ts, hostname, tag, msg = m3164.groups()
        priority = int(priv)
        _, severity_code = divmod(priority, 8)
        sev = _SYSLOG_SEV.get(severity_code, Severity.info)
        # RFC 3164 has no year — use current year UTC
        try:
            naive = datetime.strptime(raw_ts.strip(), "%b %d %H:%M:%S")
            ts = naive.replace(year=datetime.now(timezone.utc).year, tzinfo=timezone.utc)
        except ValueError:
            ts = datetime.now(timezone.utc)
        app_name = tag.split("[")[0]
    else:
        # Bare message — treat as plain text, no timestamp extraction
        msg = line
        ts = datetime.now(timezone.utc)

    msg = msg.strip()
    if not msg:
        return None

    sev = _keyword_severity(msg, sev)

    return {
        "source_ip": hostname if hostname != "-" else None,
        "dest_ip": None,
        "dest_port": None,
        "protocol": None,
        "event_time": ts.isoformat() if ts else None,
        "severity": sev.value,
        "title": f"{app_name}: {msg[:120]}",
        "description": msg,
        "source": "syslog",
        "external_id": None,
        "mitre_techniques": [],
        "raw": {"app": app_name, "procid": procid, "hostname": hostname},
    }
