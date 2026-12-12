# ADR 0001: Python orchestrator instead of Go/Rust

- **Status:** Accepted
- **Date:** 2026-12-12
- **Supersedes:** none

## Context

`soc-center` is a command centre for SOC triage and authorised pentesting. The real work
(recon, scanning, secret detection, cracking, binary analysis) is done by external tools:

- Go: `nuclei`, `subfinder`, `httpx`, `naabu`, `katana`, `ffuf`, `gitleaks`, `trufflehog`
- C: `nmap`, `hashcat`
- Python: `capa`
- Java: `zap`

Our code is the control plane around them: scope enforcement, a job queue and workers,
findings/asset storage with history and dedup, an authenticated API, a React UI, and an
OpenAI-compatible LLM client. That is mostly I/O-bound glue over HTTP, PostgreSQL, Redis,
subprocesses and the model gateway.

## Decision

Implement the backend in Python 3.12 + FastAPI (SQLAlchemy + Alembic, uvicorn), the frontend
in React + TypeScript (Vite), and orchestrate scanner binaries as subprocesses. This matches
the stack recorded in `docs/SPEC.md`. We do not rewrite the control plane in Go or Rust.

## Rationale

- **The work is orchestration, not computation.** The bottleneck is the scanner binary and the
  target, not our process. A faster language would not make `nmap` or `nuclei` finish sooner.
- **The payloads are already compiled.** Every hot, CPU-heavy step is a Go/Rust/C binary we
  invoke; we do not reimplement parsing of their output at high volume.
- **I/O-bound concurrency fits.** API requests, DB access, subprocess supervision and LLM calls
  are I/O-bound, where Python's GIL is not the limit; `httpx` + async workers are sufficient.
- **Ecosystem for the glue.** SQLAlchemy/Alembic migrations, argon2-cffi, reportlab (PDF
  reports), cryptography (encrypted password-audit results) and an OpenAI-compatible client are
  mature in Python and would be re-built or re-bound in Go/Rust.
- **Iteration speed.** Security tooling changes quickly (new scanners, parsers, integrations);
  Python keeps task-sized changes small and testable with the existing `unittest`/Playwright
  suites.

## Consequences

- We accept higher per-worker memory and slower single-thread CPU than Go/Rust, and the runtime
  image is larger. Memory limits and worker counts are set in the compose/container config.
- We depend on external binaries being present and pinned; `scripts/install-tools.sh` and the
  runtime image own that.
- We must be disciplined about not doing CPU-heavy parsing in Python (large scans, big reports).

## When to revisit

Move a specific path to Go or Rust (as a sidecar or replacement binary), not the whole stack, if:

- a component becomes CPU- or latency-bound under real load (e.g. high-volume alert ingestion,
  large report rendering, or parsing very large scanner outputs);
- we start writing our own scanners/parsers that need tight concurrency and low memory;
- shipping a single static binary with no interpreter becomes a hard requirement.

Keep the API contract and scope checks in one place; a sidecar communicates over the existing
HTTP/queue boundary.
