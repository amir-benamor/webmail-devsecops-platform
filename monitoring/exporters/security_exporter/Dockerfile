FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECURITY_REPORTS_DIR=/security/reports \
    SECURITY_EXPORTER_PORT=9115

RUN groupadd --gid 10002 exporter && \
    useradd --uid 10002 --gid 10002 --shell /usr/sbin/nologin --create-home exporter

WORKDIR /opt/security-exporter
COPY exporter.py ./exporter.py
USER exporter
EXPOSE 9115

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9115/health', timeout=2)"

CMD ["python", "exporter.py"]
