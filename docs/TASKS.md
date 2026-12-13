# Tasks, in order

Each task: its own branch, tests, short README update. Done means the acceptance line is true.

## Stage 1: core
- [x] 1. Database: SQLAlchemy models and Alembic migrations for the data model in SPEC. Accept: migration applies to an empty PostgreSQL; unit tests for models.
- [x] 2. Auth: single admin, password hash from env, session cookie, rate-limited login. Accept: every route except /health and login returns 401 without a session.
- [x] 3. Scope API: CRUD for scope entries backed by `app.scope.Scope`. Accept: targets outside scope are refused with 403; audit log entry written.
- [x] 4. Findings API: list, filter, detail, status changes with history, deduplication by fingerprint. Accept: importing the same finding twice yields one row; a fixed finding seen again becomes reopened.
- [x] 5. Frontend: login, dashboard (counts by severity and status), findings table and detail, scope page. Accept: production build passes; no dangerouslySetInnerHTML; strict CSP without unsafe-inline scripts.

## Stage 2: recon and web scanning
- [x] 6. Job queue and worker base: scope check before enqueue AND inside the worker, timeout, cancel, live log over SSE. Accept: a job with an out-of-scope target never starts a process.
- [x] 7. subfinder + dnsx worker. Accept: every discovered name is re-checked against scope before storing as scannable.
- [x] 8. httpx + technology detection worker, writing assets.
- [x] 9. naabu + nmap service detection worker.
- [x] 10. nuclei worker: JSON output to findings; intrusive and DoS templates excluded by default.
- [x] 11. katana + ffuf (hidden paths), with rate limits.
- [x] 12. WPScan worker, run only on detected WordPress.
- [x] 13. Pipeline and scheduling: domain -> subdomains -> live hosts -> ports -> nuclei; diff against previous run.

## Stage 3: secrets and vulnerability library
- [x] 14. gitleaks + trufflehog on repositories and downloaded JS: service type, masked preview, no raw secret stored; online verification off by default.
- [x] 15. CVE library: NVD, CISA KEV, EPSS sync.
- [x] 16. Match CVEs to asset technologies and versions; priority from KEV, EPSS, severity; link public exploit references (no automatic execution).

## Stage 4: SOC
- [x] 17. Wazuh alert ingestion (read-only API user).
- [x] 18. Suricata EVE ingestion.
- [x] 19. Correlate alerts with assets and findings; risk score per host.
- [x] 20. Detection test: run an approved, safe test case and record whether an alert appeared (MITRE ATT&CK mapping).

## Stage 5: agents
- [x] 21. LLM client (OpenAI-compatible), per-feature model setting, redaction of secrets, token budget.
- [x] 22. Triage and explanation agent: impact, reproduction, remediation. Output is a draft a human accepts.
- [x] 23. Verification agent: only allow-listed non-destructive tools, scope-checked, approval before each active step.
- [x] 24. Remediation agent: patch as a pull request, never merged automatically; retest after merge.
- [x] 25. Reports: Markdown and PDF.

## Stage 6: integrations
- [x] 26. OWASP ZAP scan worker.
- [x] 27. Optional upstream proxy (Caido or Burp) for web tools.
- [x] 28. Shodan, Censys, ZoomEye lookups for owned assets only; keys from env.

## Stage 7: specialised modules (isolated lab only)
- [x] 29. AD analysis: import BloodHound and PingCastle results.
- [x] 30. Password audit: hashcat jobs on hashes from owned systems, approval required, results encrypted, no plaintext in logs.
- [x] 31. Wi-Fi: import results from an external sensor for owned networks.
- [x] 32. Binary analysis: Ghidra headless, capa, YARA in a container without network.

## Stage 8: alert enrichment and automated investigation
- [x] 33. RouterOS REST API client (`app/soc/routeros.py`): query `/ip/arp` and `/ip/dhcp-server/lease`; enrich alerts with `hostname`, `mac_address`, `mac_vendor` (local OUI table), `dhcp_last_seen`; add enrichment columns to `alerts` table (migration `e1f2a3b4c5d6`).
- [x] 34. Loki flow correlation (`app/soc/loki.py`): query Zeek `conn` and `dns` logs for ±120 s around `event_time` for the alert `src_ip`; attach as `zeek_flows`/`zeek_dns` in `enrichment` JSON.
- [x] 35. VPN/tunnel IP detection (`app/soc/enrichment.py`): if `src_ip` is not in any DHCP-served subnet, use Loki colocated-device search to find the device's real WiFi IP; set `device_ip`, `classification=vpn_tunnel_ip`; follow up with RouterOS lookup on the WiFi IP.
- [x] 36. LLM alert investigation agent (`app/agents/investigation.py`): takes normalized alert + enrichment; calls the LLM with a structured prompt; produces investigation report (device, traffic_classification, evidence, recommended_action); `POST /alerts/{id}/investigate` endpoint.
## Stage 9: next-gen threat analysis
- [x] 37. Kill-chain reconstruction (`app/soc/killchain.py`): groups alerts by source IP into MITRE ATT&CK tactic progressions; scores by severity × tactic depth; `GET /killchain` endpoint. Graph enriched with technique and device nodes.
- [x] 38. Lateral movement detector (`app/soc/lateral.py`): detects single source reaching ≥N internal hosts within a time window; maps to T1021/T1210; `GET /lateral` endpoint.
- [x] 39. Threat hunt queries (`app/soc/hunt.py`): beaconing (CV-based jitter), DNS tunneling (entropy + label length), port scan via Loki Zeek streams; `GET /hunt` endpoint.
- [x] 40. Canary / honeypot tokens (`app/soc/canary.py`): register DNS/URL/file/port deception assets; trigger webhook creates HIGH alert with T1083 MITRE tag; `POST /canary`, `GET /canary`, `POST /canary/{id}/trigger`.
- [x] 41. Threat intelligence IOC feed checker (`app/intel/feeds.py`): Feodo Tracker C2 blocklist (cached, TTL-controlled) + local IOC file; checks IPs/domains from alert fields; `POST /ioc/check`. No data sent to external services — only feed pulled.

## Operational notes
- `naabu` defaults to a SYN scan, which needs `CAP_NET_RAW` (or root). Run the job worker container
  with that capability, or every naabu job will fail; do not widen worker privileges beyond
  `CAP_NET_RAW` to work around this. Unverified here: naabu's non-root (`CONNECT`) scan flag — no
  environment used for this review had the binary installed to check its `--help` output, so
  confirm the exact flag name against the installed version before relying on it as a root-free
  alternative, rather than guessing it.
- `wpscan`, OWASP ZAP and `hashcat` are not installed by `scripts/install-tools.sh` (heavy Ruby/
  Java/apt installs); their workers are fixture-tested only until that's done.

## Stage 10: response actuators
- [ ] 42. Human-approved response actions: MikroTik /ip/firewall/address-list block, AD LDAP account-disable. Scope-checked, audit-logged, requires APPROVE role, reversible.

## Stage 11: compliance reporting
- [ ] 43. NIS2/DORA/GDPR Art. 33 incident report forms: structured fields, deadline tracking (NIS2 72 h early / 1 month final, GDPR 72 h), PDF export, status workflow (draft → submitted → closed).

## Stage 12: log sources
- [ ] 44. Extended log ingestion: syslog RFC 5424/3164 parser, Windows Event Log (XML/EVTX), palo-alto/fortigate CEF. Normalize to common schema; reuse existing alert pipeline.

## Stage 13: Sigma rule import
- [ ] 45. Sigma rule import: parse Sigma YAML, convert to native detection-rule format, store in DB, evaluate against incoming alerts. Backend only; UI lists rules with enabled/disabled toggle.

## Stage 14: certificate transparency monitoring
- [ ] 46. Certificate Transparency + lookalike domain monitoring: poll crt.sh for new certs matching owned domains (wildcard + fuzzy), score by edit-distance / homoglyph, raise alerts for suspicious new certs.
