# soc-center

Self-hosted security operations and pentest centre for assets you own or are authorised to test.

- Specification: `docs/SPEC.md`
- Ordered task list: `docs/TASKS.md`
- Rules for coding agents: `AGENTS.md`

## Run

    cp .env.example .env
    docker compose up --build
    curl http://127.0.0.1:8000/health

## Database

SQLAlchemy models live in `backend/app/models.py` (scope, asset, scan, finding and
finding history) and share the declarative base in `backend/app/db.py`. Schema changes
go through Alembic migrations in `backend/alembic/`:

    cd backend
    alembic upgrade head

The connection URL comes from the `DATABASE_URL` environment variable, the same value
the API uses.

## Test

    cd backend && python -m unittest discover -s tests
