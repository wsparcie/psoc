"""Standalone worker loop: pull the oldest queued job and run it."""

import time

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app import db
from app.config import Settings
from app.jobs.service import run_job
from app.models import Job, ScanStatus


def run_once(session_factory: sessionmaker[Session]) -> Job | None:
    with session_factory() as session:
        job = (
            session.execute(
                select(Job)
                .where(Job.status == ScanStatus.pending)
                .order_by(Job.id)
            )
            .scalars()
            .first()
        )
        job_id = job.id if job is not None else None
    if job_id is None:
        return None
    return run_job(session_factory, job_id)


def main() -> None:
    settings = Settings.from_env()
    session_factory = db.session_factory(settings.database_url)
    while True:
        job = run_once(session_factory)
        if job is None:
            time.sleep(2)


if __name__ == "__main__":
    main()
