#!/bin/sh
set -e
alembic upgrade heads
python3 -c "
from app.db import engine
from app.models import Base
e = engine()
Base.metadata.create_all(e, checkfirst=True)
"
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
