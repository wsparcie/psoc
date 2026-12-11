# soc-center

Self-hosted security operations and pentest centre for assets you own or are authorised to test.

- Specification: `docs/SPEC.md`
- Ordered task list: `docs/TASKS.md`
- Rules for coding agents: `AGENTS.md`

## Run

    cp .env.example .env
    docker compose up --build
    curl http://127.0.0.1:8000/health       # API
    # open http://127.0.0.1:5173            # frontend (proxies the API)

Compose brings up `api`, `frontend`, `worker` (`python -m app.jobs.worker`),
`scheduler` (`python -m app.jobs.scheduler`), `db` and `redis`, with healthchecks.
The backend image runs as an unprivileged user and does not bundle the scanner
binaries; install them with `scripts/install-tools.sh` in the worker image (or a
separate tool image) before expecting pipeline/job runs to succeed.

## Database

SQLAlchemy models live in `backend/app/models.py` (scope, asset, scan, finding and
finding history) and share the declarative base in `backend/app/db.py`. Schema changes
go through Alembic migrations in `backend/alembic/`:

    cd backend
    alembic upgrade head

The connection URL comes from the `DATABASE_URL` environment variable, the same value
the API uses.

## Authentication and roles

The env admin bootstraps access: set `ADMIN_USERNAME`, an Argon2 hash in
`ADMIN_PASSWORD_HASH` and a random `SESSION_SECRET` in `.env`:

    cd backend && python -c "from app.security import hash_password; print(hash_password('change-me'))"

Additional local users are managed by an admin at `/users` (or `POST /users`);
each has a role:

- **viewer** - read-only.
- **operator** - queue scans, triage, remediation, API/planner actions.
- **admin** - users, audit log, and password cracking; everything an operator can do.

OIDC is optional: set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and
`OIDC_REDIRECT_URI`, then log in via `GET /auth/oidc/login`. Only RS256 ID tokens
are accepted; `iss`/`aud`/`exp`/`nonce` and the JWKS signature are verified. Map
groups to roles with `OIDC_ADMIN_GROUP`/`OIDC_OPERATOR_GROUP`; new users default to
`OIDC_DEFAULT_ROLE`.

`POST /auth/login` sets an HttpOnly session cookie; `POST /auth/logout` clears it.
Failed logins are rate limited per client and username. Every route except
`/health` and the login/OIDC endpoints returns `401` without a valid session.
Unsafe methods are refused when an `Origin` header is present and does not match
the request host (CSRF defence-in-depth), and requests are rate limited per IP
(`RATE_LIMIT_PER_MINUTE`). Set `SESSION_COOKIE_SECURE=true` behind HTTPS.

`GET /audit` (admin) is a paginated, filterable view of the append-only audit log.

`GET /views?page=`, `POST /views` and `DELETE /views/{id}` store named filter
presets for the findings/alerts/audit pages.

## API

- `GET/POST /scope`, `PUT/DELETE /scope/{id}` - manage allow/deny scope entries.
- `POST /scope/check` - normalise a target or return `403` when it is out of scope.
- `GET /findings` - list/filter findings (`severity`, `status`, `asset_id`, `cve`, `kev`, `q`).
- `GET /findings/{id}` - detail with status history.
- `POST /findings/import` - deduplicate by fingerprint; a `fixed` finding seen again becomes `reopened`.
- `POST /findings/{id}/status` - change status, recording history and an audit entry.

Scope checks are compiled from the stored entries into `app.scope.Scope`, so
exclusions always win. Denied checks and every mutation write an audit log entry.

## Jobs

`POST /jobs` queues a tool run, but only for an in-scope target (`403` otherwise).
The worker re-checks scope before starting any process, enforces a timeout, supports
cancellation and streams logs over SSE:

    python -m app.jobs.worker            # separate worker process

- `GET /jobs`, `GET /jobs/{id}`, `POST /jobs/{id}/cancel`
- `GET /jobs/{id}/logs` - stored log lines as JSON
- `GET /jobs/{id}/events` - live Server-Sent Events stream

Available tools so far: `subfinder`, `dnsx`, `httpx`, `naabu`, `nmap`, `nuclei`, `katana`, `ffuf`, `wpscan` (only when WordPress is detected), `gitleaks`, `trufflehog`, `zap`.
Secrets are stored only as a SHA-256 fingerprint and a masked preview; the raw value is
never stored or logged, and online verification is off by default. Discovered names are re-checked against
scope before they are stored as assets.

## Pipeline and scheduling

`POST /pipeline/run {"seed": "example.test"}` runs subfinder -> dnsx -> httpx ->
naabu -> nmap -> nuclei and returns a diff (`new`, `reopened`, `fixed`) against
the previous run. `GET/POST /schedules`, `DELETE /schedules/{id}` manage periodic
runs; `python -m app.jobs.scheduler` executes due schedules.

## CVE library

`Cve` rows merge NVD, CISA KEV and EPSS. Parsing/merging is pure and unit tested;
the network sync is a manual CLI that is never run by the tests:

    python -m app.cve.fetch     # NVD + KEV + EPSS -> database

`GET /cves` (filters `kev`, `severity`, `q`) and `GET /cves/{id}` expose the library.
`POST /cves/match` matches CVEs to asset technologies and creates prioritised findings
(KEV first, then EPSS/severity); references are linked but exploit code is never executed.

## SOC alerts

Alerts are normalized into one table with a unique `(source, external_id)`:

- `POST /alerts/ingest/wazuh` - ingest Wazuh alert JSON (read-only API user; the fetch
  helper is a manual CLI path and is never used by tests).
- `POST /alerts/ingest/suricata` - ingest Suricata EVE alert objects (non-alert events ignored).
- `GET /alerts` - list/filter by `source`, `severity`, `host`.
- `GET /risk` - per-host risk score combining correlated alerts and findings.
- `GET/POST /detections`, `POST /detections/{id}/run` - MITRE ATT&CK-mapped detection tests.
  A run requires an explicitly approved, `safe` test and only checks ingested alerts; it never attacks a target.

## LLM client

`app/llm/client.py` talks to an OpenAI-compatible gateway, selects a model per feature
(`LLM_MODEL` default, `LLM_MODEL_<FEATURE>` overrides), redacts secret-shaped text before
sending, and charges every response against `LLM_TOKEN_BUDGET`. It never uses a free tier.

## Agents

- `POST /findings/{id}/triage` asks the configured LLM for impact/reproduction/remediation and stores a **draft**.
- `GET /findings/{id}/drafts` lists drafts; `POST /drafts/{id}/accept` lets a human apply one.
Agents propose; a finding is never changed without acceptance, and triage returns 503 if no LLM is configured.

- `POST /findings/{id}/verification` proposes verification steps using only the
  non-destructive allow-list (`httpx`, `dnsx`, `nmap`, `nuclei`) and only in-scope targets.
- `POST /verification/steps/{id}/approve` then `POST /verification/steps/{id}/execute`
  require explicit per-step approval; executing an unapproved step returns 403.
- `POST /findings/{id}/remediation` opens the patch as a pull request and **never merges it**.
  `POST /remediations/{id}/merged` records a human/CI merge; `POST /remediations/{id}/retest`
  only runs after that and is scope-checked.

## Planner (agentic loop)

A bounded, human-approved recon loop. Given a seed target, a planner (the LLM when
configured, otherwise a deterministic fallback) proposes **one** non-destructive
step at a time from `dnsx, httpx, naabu, nmap, nuclei, katana`:

- `POST /plans {"target", "goal", "max_steps"}` creates a run and proposes the first
  step (scope-checked; 403 outside scope). `GET /plans`, `GET /plans/{id}`.
- `POST /plans/{id}/steps/{step_id}/approve` approves a step.
- `POST /plans/{id}/advance` runs the approved step through the normal scope-checked
  job path and feeds a summary observation back into the next proposal. Capped by
  `max_steps` (max 10). Executing an unapproved step returns 403.
- `POST /plans/{id}/stop`.

Proposals are validated (allow-list + scope) and the LLM is asked to retry once on
malformed output. Both planners receive a short context of observed assets,
findings and per-host risk, so live URLs/high-risk hosts are prioritised. The agent
never gets a shell and never runs a tool itself; a human gates every step.

## API scanning

- `POST /api/discover {"target", "bearer_token"?}` fetches common OpenAPI/Swagger
  paths and probes GraphQL introspection for an in-scope target; an optional bearer
  token is sent to the owned API but never stored. Endpoints are stored as assets
  and exposure as findings.
- `POST /api/openapi/import {"target", "document"}` parses a supplied spec offline
  (no request) and stores its endpoints.
- `POST /api/openapi/probe {"target", "document", "approved": true}` generates
  safe GET/HEAD requests for documented endpoints without path parameters (bounded)
  and records 5xx / reachable-sensitive-path findings. Requires approval; optional
  `bearer_token` is sent to the owned API and never stored.
- `POST /api/jwt/analyze {"token"}` decodes a JWT (never verifies or cracks it) and
  flags `alg=none`, missing/expired/long-lived `exp`, and missing `iss`/`aud`.
- `POST /api/fuzz {"target", "approved": true}` requests a short fixed list of
  well-known sensitive paths (GET only) and records a 200 on leaky paths as findings.
  Requires explicit approval; out-of-scope targets are refused.

All of this uses an injectable fetcher and the same `app.scope` policy as everything
else.

## Safe PoCs and attack graph

- `GET /findings/{id}/poc` returns a non-destructive verification plan from a small
  curated library of safe CVE/class templates (with a recommended verification
  tool); commands are suggestions only and are never executed here. `POST /findings/{id}/poc/verify` creates a
  normal verification run so any execution stays allow-listed, scope-checked and
  human-approved. Exploitation is never automated.
- `GET /graph` returns an attack-surface graph: nodes for assets, findings, alerts,
  CVEs and hosts, with `affects`, `references`, `observed_on` and `targets` edges.

## Notifications

Set `WEBHOOK_URL` to POST a small JSON payload for each **new high/critical
finding** (summary fields only; never reproduction/impact or secrets). Off by
default, and a failing webhook never breaks the request. Payloads are shaped for
the destination: Slack (`{"text": ...}`), Discord (`{"content": ..., "finding": ...}`),
or a generic `{"text": ..., "finding": ...}` body.

## Reports

- `GET /reports/findings.md` - Markdown summary + findings.
- `GET /reports/findings.pdf` - PDF generated with ReportLab; all dynamic text is XML-escaped
  so scanned titles/descriptions cannot inject markup.

## Proxy

Set `UPSTREAM_PROXY` (e.g. `http://127.0.0.1:8080`) to route web tools (`httpx`, `katana`,
`nuclei`, `ffuf`) through a Caido or Burp proxy; unset it to go direct.

## External intelligence

`POST /intel/{shodan|censys|zoomeye}` looks up an **in-scope** asset (403 otherwise) using
keys from the environment (`SHODAN_API_KEY`, `CENSYS_API_ID`/`CENSYS_API_SECRET`,
`ZOOMEYE_API_KEY`). Open ports are stored as service assets; a missing key returns 503.

## Lab modules (import only)

`POST /ad/import/bloodhound` and `POST /ad/import/pingcastle` import analysis results and
create findings. These endpoints do not contact AD or any network.

- `POST /password-audit` runs hashcat only for an **approved**, in-scope target. Results are
  stored encrypted with `AUDIT_ENCRYPTION_KEY`; plaintext is never returned or logged.
- `POST /wifi/import` imports Wi-Fi observations from an external sensor, keeping only SSIDs
  that are in scope.
- `POST /binary/import/capa` and `POST /binary/import/yara` import recorded binary-analysis
  results (`app/lab/binary.ghidra_argv` builds the Ghidra headless argv for a no-network container).

## Scanner runtime

The workers run the real binaries listed in `tools/versions.txt`; install them with
`scripts/install-tools.sh` (Go + apt). A non-unit end-to-end check that runs `gitleaks`
and `nmap` against local, in-scope targets is in `scripts/smoke_scanners.py`.

The remediation agent uses a real Gitea client (`app/agents/vcs.py`) when `GITEA_TOKEN`
and `REPO_URL` are set; otherwise the VCS remains unconfigured and the endpoint returns 503.

## Frontend

    cd frontend
    npm ci
    npm run dev    # http://localhost:5173, proxies the API to 127.0.0.1:8000
    npm run build  # production build in frontend/dist

The app is a single-page command centre with a grouped sidebar:

- **Dashboard** - severity/status counts, per-host risk, recent findings, alerts
  and jobs, plus a quick pipeline run.
- **Findings** - filters (search, severity, status, KEV) and JSON import; the
  detail view has Details, Triage drafts, Verification (incl. safe PoC plan) and
  Remediation tabs.
- **Recon & Scans** - tool launcher (scope-checked), job queue with live SSE
  logs and cancel, recon pipeline with diff, and schedules.
- **Automation** - planner (create/approve/advance/stop), API discovery, JWT
  analysis and the approval-gated exposure probe.
- **CVE & Intel** - CVE library (filter, match to assets) and Shodan/Censys/ZoomEye
  lookups for in-scope assets.
- **SOC** - alerts (Wazuh/Suricata ingestion), risk by host, MITRE-mapped
  detection tests with explicit approval, and an attack-surface graph (SVG
  visualisation + node/edge tables).
- **Lab** - BloodHound/PingCastle, password audit, Wi-Fi and capa/YARA imports.
- **Reports** - preview/download Markdown and PDF, and manage scheduled email deliveries.
- **Scope** - allow/deny entries and a target check.
- **Saved views** - name and reload filter presets on the Findings page.
- **Theme** - light/dark toggle (persisted in the browser).
- **Users** (admin) - create local accounts and change roles / active state.
- **Audit log** (admin) - filter and page the append-only audit trail.
- Findings are paginated (25/page) with total counts.

The dev proxy sends browser navigations for paths that are both API and SPA routes
(e.g. `/findings`, `/scope`, `/intel`, `/reports`) to the app shell, while API
calls are proxied to the backend. The production build injects a strict
Content-Security-Policy (no `unsafe-inline` or `unsafe-eval`) and the UI never uses
`dangerouslySetInnerHTML`; scanned text is rendered as plain text only.

## Report scheduling

- `GET/POST /report-schedules`, `DELETE /report-schedules/{id}` manage recurring
  email deliveries of the findings report (markdown or PDF). `POST
  /report-schedules/{id}/run` sends one immediately; `GET /report-runs` lists
  delivery attempts.
- `python -m app.reports.scheduler` runs due schedules (polls every
  `REPORT_SCHEDULER_INTERVAL` seconds). Delivery uses `SMTP_HOST`/`SMTP_PORT`/
  `MAIL_FROM` (Mailpit in development). A failed send is recorded and never stops
  the loop.

## MCP server

A dependency-free Model Context Protocol server lets external agents read the
centre's data over stdio (JSON-RPC 2.0). It reuses the same database models and
scope policy as the web app:

    cd backend
    python -m app.mcp            # newline-delimited JSON on stdin/stdout

- **Tools (read-only):** `list_findings`, `get_finding`, `finding_stats`,
  `list_cves`, `get_cve`, `list_alerts`, `risk_by_host`, `list_jobs`, `get_job`,
  `get_job_logs`, `list_scope`, `check_scope`, `list_detections`,
  `list_schedules`, `findings_report_markdown`, `attack_graph`, `poc_plan`,
  `list_plans`, `get_plan`.
- **Resources:** `soc://report/findings.md` (Markdown), `soc://risk`,
  `soc://scope`, `soc://findings`, `soc://graph`, `soc://plans` (JSON).
- **Actions are off by default.** Set `SOC_MCP_ALLOW_ACTIONS=1` to add
  `queue_scan` (scope-checked), `approve_plan_step` and `stop_plan`. The server
  never executes a tool itself; a separate worker runs jobs.

Point an MCP client at the command above with `DATABASE_URL` set the same way as
the API. Tool output is plain text/JSON (scanned data is never treated as
instructions or rendered as HTML).

MCP is also available over HTTP (streamable transport) at `POST /mcp`, separate
from the browser session and protected by a static bearer token:

    MCP_HTTP_TOKEN=... uvicorn app.main:app
    curl -s -H "Authorization: Bearer $MCP_HTTP_TOKEN" -H 'Content-Type: application/json' \
      -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
      http://127.0.0.1:8000/mcp
    # echo the returned Mcp-Session-Id on later requests; DELETE /mcp ends it

`GET /mcp` (server-initiated stream) is not offered; notifications return `202`.

## Test

    cd backend && python -m unittest discover -s tests

The suite includes an Alembic upgrade/downgrade test (on a throwaway SQLite DB).
Two heavier checks run in CI and can be run locally:

    # real scanner smoke (gitleaks + nmap against loopback; needs the tools)
    export DATABASE_URL=sqlite:////tmp/smoke.db
    (cd backend && python -m alembic upgrade head)
    python scripts/smoke_scanners.py

    # browser e2e: sqlite + backend + built frontend + Playwright (self-contained)
    PYTHON=backend/.venv/bin/python bash scripts/e2e.sh
