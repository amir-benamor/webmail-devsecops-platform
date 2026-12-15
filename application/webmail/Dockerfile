# ---------------------------------------------------------------------------
# Stage 1 — build Python wheels in an isolated builder image
# ---------------------------------------------------------------------------
FROM python:3.12-slim-trixie AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY requirements.txt .
RUN pip install --upgrade pip && \
    pip wheel --wheel-dir=/wheels -r requirements.txt

# ---------------------------------------------------------------------------
# Stage 2 — hardened runtime image (non-root, minimal packages)
# ---------------------------------------------------------------------------
FROM python:3.12-slim-trixie AS runtime

ARG APP_VERSION=1.1.0
LABEL org.opencontainers.image.title="webmail-app" \
      org.opencontainers.image.description="Instrumented FastAPI webmail service for the DevSecOps & Observability platform" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEBMAIL_HOST=0.0.0.0 \
    WEBMAIL_PORT=8000 \
    APP_VERSION=${APP_VERSION}

# Apply Debian security updates present in the base image at build time, then
# remove package lists and create the unprivileged service account.
RUN apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 webmail && \
    useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home webmail && \
    mkdir -p /app /var/log/webmail && \
    chown -R webmail:webmail /app /var/log/webmail

WORKDIR /app
COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip setuptools wheel && \
    pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt && \
    rm -rf /wheels && \
    pip uninstall -y pip setuptools wheel

COPY --chown=webmail:webmail app/ ./app/

USER webmail
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
