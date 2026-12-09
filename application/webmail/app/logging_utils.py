import json
import logging
import os
import sys
from datetime import datetime, timezone
from typing import Any

try:
    from opentelemetry import trace as otel_trace
except ImportError:  # pragma: no cover - fallback when OTel is not installed
    otel_trace = None

SENSITIVE_KEYS = frozenset(
    {"password", "secret", "token", "cookie", "authorization", "api_key", "session"}
)


def _sanitize_dict(data: dict[str, Any]) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key, value in data.items():
        if any(s in key.lower() for s in SENSITIVE_KEYS):
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[key] = _sanitize_dict(value)
        else:
            sanitized[key] = value
    return sanitized


class JsonTraceFormatter(logging.Formatter):
    """Formats logs as structured JSON with OpenTelemetry trace correlation."""

    def __init__(self, service_name: str = "webmail-app") -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        trace_id = "0" * 32
        span_id = "0" * 16
        if otel_trace is not None:
            span = otel_trace.get_current_span()
            ctx = span.get_span_context() if span else None
            if ctx and ctx.is_valid:
                trace_id = format(ctx.trace_id, "032x")
                span_id = format(ctx.span_id, "016x")

        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "service": self.service_name,
            "message": record.getMessage(),
            "trace_id": trace_id,
            "span_id": span_id,
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            payload.update(_sanitize_dict(extra_fields))
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(
    level: str = "INFO", service_name: str = "webmail-app", log_file: str = ""
) -> logging.Logger:
    """Configure root and application loggers to emit structured JSON logs."""
    logger = logging.getLogger("webmail")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.handlers.clear()
    logger.propagate = False

    formatter = JsonTraceFormatter(service_name=service_name)
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file:
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger
