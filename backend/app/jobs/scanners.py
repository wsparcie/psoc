"""Scanner tool registrations and output parsers.

Parsers never trust tool output: every discovered name is re-checked against the
current scope before it is stored as a scannable asset.
"""

import ipaddress
import json
import xml.etree.ElementTree as ET

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.jobs.proxy import proxy_args
from app.jobs.tools import ToolPreconditionError, ToolSpec
from app.findings_store import make_fingerprint, upsert_finding
from app.models import Asset, AssetKind, Job, Severity, utcnow
from app.scope import OutOfScope
from app.scope_store import policy_from_session
from app.secrets_store import store_secret


def _upsert_asset(session: Session, kind: AssetKind, value: str) -> Asset:
    asset = session.execute(
        select(Asset).where(Asset.kind == kind, Asset.value == value)
    ).scalar_one_or_none()
    if asset is None:
        asset = Asset(kind=kind, value=value)
        session.add(asset)
    else:
        asset.last_seen = utcnow()
    return asset


def store_in_scope(session: Session, pairs) -> list[str]:
    """Store (kind, value) pairs only when the current scope allows them."""
    policy = policy_from_session(session)
    seen: set[tuple[AssetKind, str]] = set()
    stored: list[str] = []
    for kind, value in pairs:
        value = value.strip()
        if not value:
            continue
        try:
            host = policy.check(value)
        except OutOfScope:
            continue
        key = (kind, host)
        if key in seen:
            continue
        seen.add(key)
        _upsert_asset(session, kind, host)
        stored.append(host)
    session.commit()
    return stored


def _check(policy, value: str) -> str | None:
    try:
        return policy.check(value)
    except OutOfScope:
        return None


def _httpx_parse(session: Session, job: Job, output: str) -> None:
    policy = policy_from_session(session)
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = str(data.get("url") or "").strip()
        host = str(data.get("host") or "").strip()
        tech = data.get("tech") or []
        if url and _check(policy, url):
            asset = _upsert_asset(session, AssetKind.url, url)
            if isinstance(tech, list):
                asset.technologies = sorted({str(t) for t in tech})
        if host and _check(policy, host):
            _upsert_asset(session, AssetKind.host, host)
    session.commit()


def _subfinder_parse(session: Session, job: Job, output: str) -> None:
    names = [line.strip() for line in output.splitlines() if line.strip()]
    store_in_scope(session, [(AssetKind.domain, name) for name in names])


def _dnsx_parse(session: Session, job: Job, output: str) -> None:
    pairs = []
    for line in output.splitlines():
        tokens = line.replace("[", " ").replace("]", " ").split()
        if not tokens:
            continue
        pairs.append((AssetKind.host, tokens[0]))
        for token in tokens[1:]:
            try:
                ipaddress.ip_address(token)
            except ValueError:
                continue
            pairs.append((AssetKind.host, token))
    store_in_scope(session, pairs)



def _naabu_parse(session: Session, job: Job, output: str) -> None:
    policy = policy_from_session(session)
    seen: set[str] = set()
    for line in output.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        host, _, port = line.rpartition(":")
        if not host or not port.isdigit():
            continue
        normalized = _check(policy, host)
        if normalized is None or normalized in seen:
            continue
        seen.add(normalized)
        _upsert_asset(session, AssetKind.host, normalized)
        _upsert_asset(session, AssetKind.service, f"{normalized}:{port}")
    session.commit()


def _nmap_parse(session: Session, job: Job, output: str) -> None:
    try:
        root = ET.fromstring(output)
    except ET.ParseError as exc:
        raise ValueError("invalid nmap XML") from exc
    policy = policy_from_session(session)
    for host in root.findall("host"):
        address = next(
            (
                a
                for a in host.findall("address")
                if a.get("addrtype") in (None, "ipv4", "ipv6")
            ),
            None,
        )
        if address is None:
            continue
        normalized = _check(policy, address.get("addr") or "")
        if normalized is None:
            continue
        _upsert_asset(session, AssetKind.host, normalized)
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is not None and state.get("state") != "open":
                continue
            portid = port.get("portid")
            if not portid:
                continue
            service = port.find("service")
            tech = []
            if service is not None:
                for attr in ("name", "product", "version"):
                    value = service.get(attr)
                    if value:
                        tech.append(value)
            asset = _upsert_asset(
                session, AssetKind.service, f"{normalized}:{portid}"
            )
            if tech:
                asset.technologies = sorted(set(tech))
    session.commit()


def _naabu_argv(job: Job) -> list[str]:
    return ["naabu", "-silent", "-host", job.target, "-top-ports", "1000"]


def _nmap_argv(job: Job) -> list[str]:
    return ["nmap", "-sV", "-oX", "-", job.target]



def _nuclei_parse(session: Session, job: Job, output: str) -> None:
    policy = policy_from_session(session)
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = data.get("info") or {}
        template = str(
            data.get("template-id") or data.get("templateID") or data.get("template") or ""
        )
        matched = str(
            data.get("matched-at") or data.get("matched") or data.get("host") or ""
        ).strip()
        host = str(data.get("host") or "").strip()
        target = matched or host
        if not target:
            continue

        normalized = _check(policy, target)
        if normalized is None and host:
            normalized = _check(policy, host)
            target = host
        if normalized is None:
            continue

        if target.startswith("http://") or target.startswith("https://"):
            asset = _upsert_asset(session, AssetKind.url, target)
        else:
            asset = _upsert_asset(session, AssetKind.host, normalized)

        title = str(info.get("name") or template or "nuclei finding")
        severity_name = str(info.get("severity") or "info").lower()
        severity = Severity.__members__.get(severity_name, Severity.info)

        classification = info.get("classification") or {}
        cve = classification.get("cve-id")
        if isinstance(cve, list):
            cve = cve[0] if cve else None
        cve = str(cve) if cve else None
        epss_raw = classification.get("epss-score")
        try:
            epss = float(epss_raw) if epss_raw is not None else None
        except (TypeError, ValueError):
            epss = None
        kev_flag = classification.get("cisa-kev")
        if isinstance(kev_flag, str):
            kev = kev_flag.strip().lower() in ("true", "yes", "1")
        else:
            kev = bool(kev_flag)

        fingerprint = make_fingerprint(
            template, data.get("matcher-name"), target, title
        )
        upsert_finding(
            session,
            fingerprint=fingerprint,
            title=title,
            severity=severity,
            asset=asset,
            cve=cve,
            epss=epss,
            kev=kev,
            location=target,
        )
    session.commit()


def _nuclei_argv(job: Job) -> list[str]:
    # Intrusive and denial-of-service templates are excluded by default.
    return [
        "nuclei",
        "-jsonl",
        "-silent",
        "-target",
        job.target,
        "-etags",
        "intrusive,dos",
    ] + proxy_args("-proxy")



def _base_url(target: str) -> str:
    if target.startswith("http://") or target.startswith("https://"):
        return target.rstrip("/")
    return "https://" + target.rstrip("/")


def _katana_parse(session: Session, job: Job, output: str) -> None:
    policy = policy_from_session(session)
    for line in output.splitlines():
        url = line.strip()
        if not url or _check(policy, url) is None:
            continue
        _upsert_asset(session, AssetKind.url, url)
    session.commit()


def _katana_argv(job: Job) -> list[str]:
    return [
        "katana",
        "-silent",
        "-u",
        _base_url(job.target),
        "-rl",
        "50",
    ] + proxy_args("-proxy")


def _ffuf_parse(session: Session, job: Job, output: str) -> None:
    policy = policy_from_session(session)
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        url = line.split(" [", 1)[0].strip()
        if not url or "FUZZ" in url or _check(policy, url) is None:
            continue
        _upsert_asset(session, AssetKind.url, url)
    session.commit()


def _ffuf_argv(job: Job) -> list[str]:
    wordlist = (
        job.params.get("wordlist")
        or "/usr/share/seclists/Discovery/Web-Content/common.txt"
    )
    return [
        "ffuf",
        "-s",
        "-u",
        _base_url(job.target) + "/FUZZ",
        "-w",
        wordlist,
        "-rate",
        "50",
        "-mc",
        "200,204,301,302,401,403",
    ] + proxy_args("-x")



def _severity_from_score(score: float | None) -> Severity:
    if score is None:
        return Severity.info
    if score >= 9.0:
        return Severity.critical
    if score >= 7.0:
        return Severity.high
    if score >= 4.0:
        return Severity.medium
    if score > 0:
        return Severity.low
    return Severity.info


def _wordpress_detected(session: Session, target: str) -> bool:
    prefixes = [f"https://{target}/", f"http://{target}/"]
    values = [target, f"https://{target}", f"http://{target}"]
    rows = session.execute(
        select(Asset).where(
            or_(
                Asset.value.in_(values),
                Asset.value.like(prefixes[0] + "%"),
                Asset.value.like(prefixes[1] + "%"),
            )
        )
    ).scalars().all()
    for asset in rows:
        for tech in asset.technologies or []:
            if str(tech).lower() in ("wordpress", "wp"):
                return True
    return False


def _require_wordpress(session: Session, job: Job) -> None:
    if not _wordpress_detected(session, job.target):
        raise ToolPreconditionError("target is not detected as WordPress")


def _wpscan_argv(job: Job) -> list[str]:
    return [
        "wpscan",
        "--url",
        _base_url(job.target),
        "--format",
        "json",
        "--no-banner",
        "--disable-tls-checks",
    ]


def _wpscan_parse(session: Session, job: Job, output: str) -> None:
    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ValueError("invalid wpscan JSON") from exc

    policy = policy_from_session(session)
    normalized = _check(policy, job.target)
    if normalized is None:
        return
    asset = _upsert_asset(session, AssetKind.host, normalized)

    vulnerabilities = list((data.get("version") or {}).get("vulnerabilities") or [])
    for section in ("plugins", "themes"):
        for item in (data.get(section) or {}).values():
            vulnerabilities.extend(item.get("vulnerabilities") or [])

    for vuln in vulnerabilities:
        title = str(vuln.get("title") or "WPScan finding")
        references = vuln.get("references") or {}
        cve = references.get("cve")
        if isinstance(cve, list):
            cve = cve[0] if cve else None
        cve = str(cve) if cve else None
        cvss = (vuln.get("cvss") or {}).get("score")
        try:
            score = float(cvss) if cvss is not None else None
        except (TypeError, ValueError):
            score = None
        fingerprint = make_fingerprint("wpscan", title, cve or "", normalized)
        upsert_finding(
            session,
            fingerprint=fingerprint,
            title=title,
            severity=_severity_from_score(score),
            asset=asset,
            cve=cve,
            location=normalized,
        )
    session.commit()



def _gitleaks_parse(session: Session, job: Job, output: str) -> None:
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        data = []
        for line in output.splitlines():
            line = line.strip()
            if line:
                try:
                    data.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    if isinstance(data, dict):
        data = [data]
    for item in data:
        raw = str(item.get("Secret") or "")
        if not raw:
            continue
        service = str(item.get("RuleID") or item.get("Description") or "gitleaks")
        file_name = str(item.get("File") or "")
        line_no = item.get("StartLine") or ""
        location = f"{file_name}:{line_no}".strip(":")
        store_secret(session, raw=raw, service=service, location=location or None)
    session.commit()


def _gitleaks_argv(job: Job) -> list[str]:
    path = job.params.get("path") or job.target
    return [
        "gitleaks",
        "detect",
        "--source",
        path,
        "--report-format",
        "json",
        "--report-path",
        "/dev/stdout",
        "--no-banner",
        "--exit-code",
        "0",
    ]


def _trufflehog_parse(session: Session, job: Job, output: str) -> None:
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        raw = str(item.get("Raw") or "")
        if not raw:
            continue
        service = str(item.get("DetectorName") or "trufflehog")
        metadata = ((item.get("SourceMetadata") or {}).get("Data") or {}).get(
            "Filesystem"
        ) or {}
        location = metadata.get("file")
        store_secret(session, raw=raw, service=service, location=location)
    session.commit()


def _trufflehog_argv(job: Job) -> list[str]:
    path = job.params.get("path") or job.target
    return [
        "trufflehog",
        "filesystem",
        path,
        "--json",
        "--no-verification",
        "--no-update",
    ]



def _severity_from_riskcode(code) -> Severity:
    return {
        "3": Severity.high,
        "2": Severity.medium,
        "1": Severity.low,
        "0": Severity.info,
    }.get(str(code), Severity.info)


def _zap_parse(session: Session, job: Job, output: str) -> None:
    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ValueError("invalid ZAP JSON") from exc

    policy = policy_from_session(session)
    sites = data.get("site") or []
    if isinstance(sites, dict):
        sites = [sites]

    for site in sites:
        for alert in site.get("alerts") or []:
            name = str(alert.get("name") or "ZAP alert")
            severity = _severity_from_riskcode(alert.get("riskcode"))
            description = alert.get("desc")
            solution = alert.get("solution")
            instances = alert.get("instances") or [{}]
            for instance in instances:
                uri = str(instance.get("uri") or site.get("@name") or job.target)
                if _check(policy, uri) is None:
                    continue
                asset = (
                    _upsert_asset(session, AssetKind.url, uri)
                    if uri.startswith(("http://", "https://"))
                    else None
                )
                upsert_finding(
                    session,
                    fingerprint=make_fingerprint("zap", name, uri),
                    title=name,
                    severity=severity,
                    asset=asset,
                    location=uri,
                    reproduction=instance.get("evidence") or description,
                    remediation=solution,
                )
    session.commit()


def _zap_argv(job: Job) -> list[str]:
    return [
        "zap-baseline.py",
        "-t",
        _base_url(job.target),
        "-J",
        "/dev/stdout",
        "-I",
    ]


def default_tools() -> dict[str, ToolSpec]:
    return {
        "subfinder": ToolSpec(
            name="subfinder",
            argv=lambda job: ["subfinder", "-d", job.target, "-silent"],
            parse=_subfinder_parse,
        ),
        "dnsx": ToolSpec(
            name="dnsx",
            argv=lambda job: ["dnsx", "-silent", "-a", "-resp"],
            parse=_dnsx_parse,
            stdin=lambda job: job.target + "\n",
        ),
        "httpx": ToolSpec(
            name="httpx",
            argv=lambda job: [
                "httpx",
                "-silent",
                "-json",
                "-tech-detect",
                "-u",
                job.target,
            ]
            + proxy_args("-proxy"),
            parse=_httpx_parse,
        ),
        "naabu": ToolSpec(
            name="naabu",
            argv=_naabu_argv,
            parse=_naabu_parse,
        ),
        "nmap": ToolSpec(
            name="nmap",
            argv=_nmap_argv,
            parse=_nmap_parse,
        ),
        "nuclei": ToolSpec(
            name="nuclei",
            argv=_nuclei_argv,
            parse=_nuclei_parse,
        ),
        "katana": ToolSpec(
            name="katana",
            argv=_katana_argv,
            parse=_katana_parse,
        ),
        "ffuf": ToolSpec(
            name="ffuf",
            argv=_ffuf_argv,
            parse=_ffuf_parse,
        ),
        "wpscan": ToolSpec(
            name="wpscan",
            argv=_wpscan_argv,
            parse=_wpscan_parse,
            precondition=_require_wordpress,
        ),
        "gitleaks": ToolSpec(
            name="gitleaks",
            argv=_gitleaks_argv,
            parse=_gitleaks_parse,
            requires_scope=False,
            redact_logs=True,
        ),
        "trufflehog": ToolSpec(
            name="trufflehog",
            argv=_trufflehog_argv,
            parse=_trufflehog_parse,
            requires_scope=False,
            redact_logs=True,
        ),
        "zap": ToolSpec(
            name="zap",
            argv=_zap_argv,
            parse=_zap_parse,
        ),
    }
