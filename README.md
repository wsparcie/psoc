# soc-center

Self-hosted security operations and pentest centre for assets you own or are authorised to test.

- Specification: `docs/SPEC.md`
- Ordered task list: `docs/TASKS.md`
- Rules for coding agents: `AGENTS.md`

## Run

    cp .env.example .env
    docker compose up --build
    curl http://127.0.0.1:8000/health

## Test

    cd backend && python -m unittest discover -s tests
