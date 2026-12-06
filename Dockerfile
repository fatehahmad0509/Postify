# Postify: FastAPI + AsyncPG + Redis. Start sequence (scripts/start.sh): preflight -> alembic upgrade head -> uvicorn.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=8000

WORKDIR /app

# Dependencies first so code changes don't invalidate the pip layer.
COPY requirements.txt .
RUN pip install -r requirements.txt

# Unprivileged runtime user; outbox/media_store are the only paths the app writes to.
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin postify \
 && mkdir -p /app/outbox /app/media_store \
 && chown postify:postify /app/outbox /app/media_store

COPY --chown=root:root . .
# Guard against CRLF line endings if the repo is checked out on Windows.
RUN sed -i 's/\r$//' scripts/start.sh

USER postify
EXPOSE 8000

# /healthz checks PostgreSQL and Redis (answers GET and HEAD).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD python -c "import os,urllib.request as u; u.urlopen(u.Request(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/healthz', method='HEAD'), timeout=4)" || exit 1

CMD ["sh", "scripts/start.sh"]
