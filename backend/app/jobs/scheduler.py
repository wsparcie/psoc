"""Scheduler loop: run due pipeline schedules."""

import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app import db
from app.config import Settings
from app.jobs.pipeline import PipelineDiff, make_executor, run_pipeline
from app.models import Schedule


def _aware(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


def run_due(
    session_factory: sessionmaker[Session],
    executor,
    now: datetime | None = None,
) -> list[tuple[int, PipelineDiff]]:
    now = now or datetime.now(timezone.utc)
    with session_factory() as session:
        due = []
        schedules = (
            session.execute(select(Schedule).where(Schedule.enabled.is_(True)))
            .scalars()
            .all()
        )
        for schedule in schedules:
            last = _aware(schedule.last_run_at)
            if last is None or now - last >= timedelta(seconds=schedule.interval_seconds):
                due.append((schedule.id, schedule.seed))

    results = []
    for schedule_id, seed in due:
        result = run_pipeline(session_factory, seed, executor)
        with session_factory() as session:
            schedule = session.get(Schedule, schedule_id)
            if schedule is not None:
                schedule.last_run_at = now
                session.commit()
        results.append((schedule_id, result))
    return results


def main() -> None:
    settings = Settings.from_env()
    session_factory = db.session_factory(settings.database_url)
    executor = make_executor(session_factory)
    while True:
        run_due(session_factory, executor)
        time.sleep(30)


if __name__ == "__main__":
    main()
