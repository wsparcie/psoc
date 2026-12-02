# Tasks, in order

Each task: its own branch, tests, short README update. Done means the acceptance line is true.

## Stage 1: core
- [ ] 1. Database: SQLAlchemy models and Alembic migrations for the data model in SPEC. Accept: migration applies to an empty PostgreSQL; unit tests for models.
- [ ] 2. Auth: single admin, password hash from env, session cookie, rate-limited login. Accept: every route except /health and login returns 401 without a session.
- [ ] 3. Scope API: CRUD for scope entries backed by `app.scope.Scope`. Accept: targets outside scope are refused with 403; audit log entry written.
- [ ] 4. Findings API: list, filter, detail, status changes with history, deduplication by fingerprint. Accept: importing the same finding twice yields one row; a fixed finding seen again becomes reopened.
- [ ] 5. Frontend: login, dashboard (counts by severity and status), findings table and detail, scope page. Accept: production build passes; no dangerouslySetInnerHTML; strict CSP without unsafe-inline scripts.

## Stage 2: recon and web scanning
- [ ] 6. Job queue and worker base: scope check before enqueue AND inside the worker, timeout, cancel, live log over SSE. Accept: a job with an out-of-scope target never starts a process.
- [ ] 7. subfinder + dnsx worker. Accept: every discovered name is re-checked against scope before storing as scannable.
- [ ] 8. httpx + technology detection worker, writing assets.
- [ ] 9. naabu + nmap service detection worker.
- [ ] 10. nuclei worker: JSON output to findings; intrusive and DoS templates excluded by default.
- [ ] 11. katana + ffuf (hidden paths), with rate limits.
- [ ] 12. WPScan worker, run only on detected WordPress.
- [ ] 13. Pipeline and scheduling: domain -> subdomains -> live hosts -> ports -> nuclei; diff against previous run.

## Stage 3: secrets and vulnerability library
- [ ] 14. gitleaks + trufflehog on repositories and downloaded JS: service type, masked preview, no raw secret stored; online verification off by default.
- [ ] 15. CVE library: NVD, CISA KEV, EPSS sync.
- [ ] 16. Match CVEs to asset technologies and versions; priority from KEV, EPSS, severity; link public exploit references (no automatic execution).

## Stage 4: SOC
- [ ] 17. Wazuh alert ingestion (read-only API user).
- [ ] 18. Suricata EVE ingestion.
- [ ] 19. Correlate alerts with assets and findings; risk score per host.
- [ ] 20. Detection test: run an approved, safe test case and record whether an alert appeared (MITRE ATT&CK mapping).

## Stage 5: agents
- [ ] 21. LLM client (OpenAI-compatible), per-feature model setting, redaction of secrets, token budget.
- [ ] 22. Triage and explanation agent: impact, reproduction, remediation. Output is a draft a human accepts.
- [ ] 23. Verification agent: only allow-listed non-destructive tools, scope-checked, approval before each active step.
- [ ] 24. Remediation agent: patch as a pull request, never merged automatically; retest after merge.
- [ ] 25. Reports: Markdown and PDF.

## Stage 6: integrations
- [ ] 26. OWASP ZAP scan worker.
- [ ] 27. Optional upstream proxy (Caido or Burp) for web tools.
- [ ] 28. Shodan, Censys, ZoomEye lookups for owned assets only; keys from env.

## Stage 7: specialised modules (isolated lab only)
- [ ] 29. AD analysis: import BloodHound and PingCastle results.
- [ ] 30. Password audit: hashcat jobs on hashes from owned systems, approval required, results encrypted, no plaintext in logs.
- [ ] 31. Wi-Fi: import results from an external sensor for owned networks.
- [ ] 32. Binary analysis: Ghidra headless, capa, YARA in a container without network.

## Operational notes
- `naabu` defaults to a SYN scan, which needs `CAP_NET_RAW` (or root). Run the job worker container
  with that capability, or every naabu job will fail; do not widen worker privileges beyond
  `CAP_NET_RAW` to work around this. Unverified here: naabu's non-root (`CONNECT`) scan flag — no
  environment used for this review had the binary installed to check its `--help` output, so
  confirm the exact flag name against the installed version before relying on it as a root-free
  alternative, rather than guessing it.
- `wpscan`, OWASP ZAP and `hashcat` are not installed by `scripts/install-tools.sh` (heavy Ruby/
  Java/apt installs); their workers are fixture-tested only until that's done.
