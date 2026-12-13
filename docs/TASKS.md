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

## Operational notes
- `naabu` defaults to a SYN scan, which needs `CAP_NET_RAW` (or root). Run the job worker container
  with that capability, or every naabu job will fail; do not widen worker privileges beyond
  `CAP_NET_RAW` to work around this. Unverified here: naabu's non-root (`CONNECT`) scan flag — no
  environment used for this review had the binary installed to check its `--help` output, so
  confirm the exact flag name against the installed version before relying on it as a root-free
  alternative, rather than guessing it.
- `wpscan`, OWASP ZAP and `hashcat` are not installed by `scripts/install-tools.sh` (heavy Ruby/
  Java/apt installs); their workers are fixture-tested only until that's done.

## Stage 15: UEBA
- [ ] 47. UEBA behavioral baselines: per-account/host profile of login times, source IPs, countries. Alerts UEBA-01 (new host), UEBA-02 (new country), UEBA-03 (unusual time). Profiles built from alert history; evaluated on each new alert ingest.

## Stage 16: alert exceptions
- [ ] 48. Alert exceptions: rule+field+value (CIDR supported) with reason and expiry date. Applied at ingest to suppress (not delete) matching alerts. Suppressed count tracked. Admin UI toggle.

## Stage 17: CISA KEV + EPSS
- [ ] 49. CISA KEV + EPSS enrichment: fetch KEV catalogue (CISA JSON feed) and EPSS scores (FIRST API). Enrich CVE findings with is_kev and epss_score. Alert VULN-02 for assets with KEV CVEs. TTL-cached.

## Stage 18: Have I Been Pwned
- [ ] 50. HIBP breach check: k-anonymity SHA-1 prefix lookup (no plaintext sent). POST /hibp/check accepts email list; scope-checked domains only. Alert LEAK-01 on match.

## Stage 19: TOTP 2FA
- [ ] 51. TOTP 2FA: per-user TOTP secret (pyotp), QR setup endpoint, verify endpoint. Admin can require 2FA for all users. Recovery codes (8 single-use, hashed). Session flag totp_verified.

## Stage 20: YARA
- [ ] 52. YARA rule engine: import YARA rule text, store in DB, scan alert descriptions/raw fields and uploaded file content. Alert YARA-01 on match. yara-python in worker container.

## Stage 21: Prometheus metrics
- [ ] 53. Prometheus metrics: GET /metrics (OpenMetrics). Gauges: alerts_total by severity/source, open_findings, risk_score_max, sigma_rules_enabled, response_actions_pending. No auth required on /metrics.

## Stage 22: ICT supplier register
- [ ] 54. ICT supplier register: CRUD for suppliers (name, criticality, personal_data, subcontractors, contract_expiry, exit_strategy, review_date). NIS2 art.21.2.d + DORA art.28.3 fields. CSV export. Review reminder alerts.

## Stage 23: detection regression tests
- [ ] 55. Detection regression tests: 16 ATT&CK scenario fixtures evaluated against enabled Sigma rules + native detections. Run on demand and after every Sigma import. Alert RT-01 on regression.

## Stage 24: evidence chain
- [ ] 56. Evidence chain: per-incident ZIP bundle (alerts JSON, timeline, notes). Manifest SHA-256 signed with an Ed25519 key generated at first use (private key env/file, public key in manifest). GET /incidents/{id}/evidence.
