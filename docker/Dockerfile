# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# Stage 1: builder — compilers live here and NEVER reach the final image.
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libssl-dev \
        libffi-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -U pip setuptools wheel \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# ---------------------------------------------------------------------------
# Stage 2: runtime — slim, no toolchain, non-root.
# ---------------------------------------------------------------------------
FROM python:3.11-slim AS runtime

# Only runtime utilities. build-essential/libssl-dev intentionally absent (audit: DevOps).
RUN apt-get update && apt-get install -y --no-install-recommends \
        dnsutils \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# S7 (Medium): unprivileged user.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin app

COPY --from=builder /opt/venv /opt/venv

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    REPORT_DIR=/var/tmp/osint_reports \
    DATA_DIR=/data

WORKDIR /app
COPY --chown=app:app . .

# Report dir + DB dir owned by app. `read_only: true` in compose is satisfied
# because both paths are mounted as writable volumes/tmpfs.
RUN mkdir -p /var/tmp/osint_reports /data \
    && chown -R app:app /var/tmp/osint_reports /data \
    && chmod 700 /var/tmp/osint_reports

USER app

HEALTHCHECK --interval=60s --timeout=10s --start-period=20s --retries=3 \
    CMD ["python", "-m", "bot.healthcheck"]

CMD ["python", "-m", "bot.main"]
