#!/bin/sh
# Production start: diagnostics -> migrations -> web server. Each step prints a marker so failures are easy to locate.
set -e
echo "[start] preflight checks"
python -u -m scripts.preflight
echo "[start] applying database migrations"
alembic upgrade head
echo "[start] starting web server on port ${PORT:-8000}"
exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --proxy-headers --forwarded-allow-ips='*'
