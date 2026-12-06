#!/bin/sh
# Production start: diagnostics -> migrations -> web server. Each step prints a marker so failures are easy to locate.
set -e
echo "[start] preflight checks"
python -u -m scripts.preflight
echo "[start] applying database migrations"
alembic upgrade head
echo "[start] starting web server on port ${PORT:-8000}"
# --no-proxy-headers: uvicorn must not rewrite the client address from X-Forwarded-For (with '*' it would trust the
# leftmost, client-supplied entry). app.util.client_ip reads the header itself according to TRUSTED_PROXY_HOPS.
exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --no-proxy-headers
