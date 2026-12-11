#!/usr/bin/env bash
# Self-contained browser e2e: sqlite DB + backend + built frontend + Playwright.
# Requires backend deps for $PYTHON and Node/npm. No Postgres/Redis needed.
#
#   PYTHON=backend/.venv/bin/python scripts/e2e.sh
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
API_PORT="${API_PORT:-8000}"
WEB_PORT="${WEB_PORT:-5173}"
ADMIN_USER="${E2E_USERNAME:-admin}"
ADMIN_PASS="${E2E_PASSWORD:-e2e-password}"
TMP="$(mktemp -d)"
API_PID=""
WEB_PID=""

cleanup() {
  [ -n "$API_PID" ] && kill "$API_PID" 2>/dev/null || true
  [ -n "$WEB_PID" ] && kill "$WEB_PID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

export DATABASE_URL="sqlite:///$TMP/e2e.db"
export ADMIN_USERNAME="$ADMIN_USER"
export SESSION_SECRET="$("$PYTHON" -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ADMIN_PASSWORD_HASH="$(
  cd "$ROOT/backend" && ADMIN_PW="$ADMIN_PASS" "$PYTHON" -c \
    'import os; from app.security import hash_password; print(hash_password(os.environ["ADMIN_PW"]))'
)"

echo "== migrate ($DATABASE_URL) =="
(cd "$ROOT/backend" && "$PYTHON" -m alembic upgrade head) >/"$TMP"/migrate.log 2>&1 \
  || { cat "$TMP"/migrate.log; exit 1; }

echo "== start backend on :$API_PORT =="
(cd "$ROOT/backend" && exec "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "$API_PORT") \
  >"$TMP"/api.log 2>&1 &
API_PID=$!
for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:$API_PORT/health" >/dev/null 2>&1 && break
  sleep 0.5
done
if ! curl -fsS "http://127.0.0.1:$API_PORT/health" >/dev/null 2>&1; then
  cat "$TMP"/api.log; exit 1
fi

echo "== seed data =="
JAR="$TMP"/cookies.txt
curl -fsS -c "$JAR" -X POST "http://127.0.0.1:$API_PORT/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}" >/dev/null
for entry in '{"kind":"allow","value":"lab.test"}' '{"kind":"allow","value":"*.lab.test"}'; do
  curl -s -b "$JAR" -X POST "http://127.0.0.1:$API_PORT/scope" \
    -H 'Content-Type: application/json' -d "$entry" >/dev/null
done
curl -s -b "$JAR" -X POST "http://127.0.0.1:$API_PORT/findings/import" \
  -H 'Content-Type: application/json' \
  -d '{"title":"E2E weak TLS","severity":"high","location":"https://e2e.lab.test","impact":"E2E impact","remediation":"E2E fix","asset":{"kind":"url","value":"https://e2e.lab.test"}}' \
  >/dev/null

echo "== build frontend =="
(cd "$ROOT/frontend" && { [ -d node_modules ] || npm ci; } && npm run build) \
  >"$TMP"/build.log 2>&1 || { cat "$TMP"/build.log; exit 1; }

echo "== start preview on :$WEB_PORT =="
(cd "$ROOT/frontend" && VITE_PROXY_TARGET="http://127.0.0.1:$API_PORT" \
  exec ./node_modules/.bin/vite preview --host 127.0.0.1 --port "$WEB_PORT") \
  >"$TMP"/web.log 2>&1 &
WEB_PID=$!
for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:$WEB_PORT/" >/dev/null 2>&1 && break
  sleep 0.5
done
if ! curl -fsS "http://127.0.0.1:$WEB_PORT/" >/dev/null 2>&1; then
  cat "$TMP"/web.log; exit 1
fi

echo "== run Playwright =="
cd "$ROOT/frontend"
E2E_BASE_URL="http://127.0.0.1:$WEB_PORT" \
E2E_USERNAME="$ADMIN_USER" \
E2E_PASSWORD="$ADMIN_PASS" \
  npx playwright test "$@"
