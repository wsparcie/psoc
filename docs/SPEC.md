# Specification

## Goal
One command centre with live control and agents, combining SOC and pentest work.

## Features
- Secret and key scanner, with the service type of each secret.
- Infrastructure, network and Wi-Fi scanning: IPs, ports, exposed devices, hidden directories, CVEs.
- Vulnerability library, marking what applies to the technologies in use and known exploits.
- Full recon, scan and pentest of domains and subdomains, including WordPress.
- Finding tracking with state and severity: location, reproduction, risk and impact, remediation,
  and agent-assisted fix or instructions.
- HTTP traffic through Caido or Burp (optional proxy for web tools).
- Shodan, OWASP ZAP, Censys, ZoomEye.
- Suricata and Wazuh alerts with interpretation and risk rating.
- Active Directory analysis and password cracking.
- Binary analysis and reverse engineering.

## Stack
Python 3.12 + FastAPI, PostgreSQL, Redis queue, React + TypeScript (Vite), one container per tool,
Docker Compose. Models through an OpenAI-compatible gateway (LiteLLM).

## Data model
- Scope: allowed domains, wildcard domains and CIDRs; exclusions win.
- Asset: kind (domain, host, url, service), value, technologies, first and last seen.
- Scan: tool, target, status, timestamps, raw output path.
- Finding: fingerprint (unique), asset, title, severity, CVE, EPSS, KEV flag, location,
  reproduction, impact, remediation, status (new, confirmed, false_positive, accepted, fixed, reopened),
  history.

## Safety
- Default deny: an empty scope scans nothing.
- Intrusive actions (exploitation, brute force, cracking, response actions) need explicit human approval.
- Agents propose; they do not get a free shell or credentials.
- Findings and logs are never sent to free model tiers.
- Every action is written to an audit log.
