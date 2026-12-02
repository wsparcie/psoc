#!/usr/bin/env python3
"""Real end-to-end smoke test for the job workers (NOT part of unit tests).

Runs the actual scanner binaries against local, in-scope targets only, then
asserts the worker wrote the expected rows. Requires `scripts/install-tools.sh`
and a migrated database (DATABASE_URL).

Usage:
    DATABASE_URL=postgresql+psycopg://... python scripts/smoke_scanners.py
"""

import functools
import hashlib
import http.server
import os
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from app import db  # noqa: E402
from app.jobs.runner import SubprocessRunner  # noqa: E402
from app.jobs.scanners import default_tools  # noqa: E402
from app.jobs.service import enqueue, run_job  # noqa: E402
from app.models import Asset, AssetKind, Scope, ScopeKind, Secret  # noqa: E402
from sqlalchemy import select  # noqa: E402

URL = os.environ["DATABASE_URL"]


def run(tool: str, target: str, params: dict | None = None):
    factory = db.session_factory(URL)
    with factory() as session:
        job = enqueue(
            session, tool=tool, target=target, params=params or {}, tools=default_tools()
        )
        job_id = job.id
    result = run_job(factory, job_id, runner=SubprocessRunner(), tools=default_tools())
    assert result.status.value == "completed", f"{tool} failed: {result.error}"
    return result


def main() -> int:
    factory = db.session_factory(URL)
    with factory() as session:
        if not session.execute(
            select(Scope).where(Scope.kind == ScopeKind.allow, Scope.value == "127.0.0.1")
        ).scalar_one_or_none():
            session.add(Scope(kind=ScopeKind.allow, value="127.0.0.1"))
            session.commit()

    # 1. gitleaks against a local git repo containing a secret (masked on store).
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    repo = tempfile.mkdtemp()
    subprocess.run(["git", "init", "-q", repo], check=True)
    subprocess.run(
        ["git", "-C", repo, "-c", "user.email=t@t", "-c", "user.name=t",
         "commit", "-q", "--allow-empty", "-m", "init"],
        check=True,
    )
    with open(os.path.join(repo, ".env"), "w") as handle:
        handle.write(f'AWS_ACCESS_KEY_ID = "{key}"\n')
    subprocess.run(["git", "-C", repo, "add", ".env"], check=True)
    subprocess.run(
        ["git", "-C", repo, "-c", "user.email=t@t", "-c", "user.name=t",
         "commit", "-q", "--no-verify", "-m", "add"],
        check=True,
    )
    run("gitleaks", repo, {"path": repo})

    # 2. nmap against a local HTTP server.
    directory = tempfile.mkdtemp()
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        run("nmap", "127.0.0.1")
    finally:
        server.shutdown()

    with factory() as session:
        secrets = session.execute(select(Secret)).scalars().all()
        services = session.execute(
            select(Asset).where(Asset.kind == AssetKind.service)
        ).scalars().all()

    assert any(
        secret.fingerprint == hashlib.sha256(key.encode()).hexdigest()
        and key not in (secret.preview or "")
        for secret in secrets
    ), "gitleaks secret was not stored masked"
    assert any(asset.value == "127.0.0.1:8080" for asset in services), "nmap did not find 8080"

    print("OK: gitleaks secret masked; nmap found 127.0.0.1:8080")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
