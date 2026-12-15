from collections.abc import Iterator
from contextlib import contextmanager

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

try:
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    OTEL_AVAILABLE = True
except ImportError:  # pragma: no cover
    OTEL_AVAILABLE = False
    trace = None


HTTP_REQUESTS_TOTAL = Counter(
    "http_requests_total",
    "Total HTTP requests handled by the Webmail application",
    ["method", "route", "status_code"],
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

HTTP_ERRORS_TOTAL = Counter(
    "http_errors_total",
    "Total HTTP 4xx/5xx error responses",
    ["method", "route", "status_code"],
)

DB_QUERY_DURATION_SECONDS = Histogram(
    "db_query_duration_seconds",
    "Database query execution duration in seconds",
    ["operation", "table"],
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
)

DB_QUERIES_TOTAL = Counter(
    "db_queries_total",
    "Total database queries executed",
    ["operation", "table", "status"],
)

AUTH_ATTEMPTS_TOTAL = Counter(
    "webmail_auth_attempts_total",
    "Total login attempts by outcome",
    ["result"],
)

LOGIN_RATE_LIMITED_TOTAL = Counter(
    "webmail_login_rate_limited_total",
    "Total login requests rejected by the brute-force rate limiter",
)

MESSAGES_SENT_TOTAL = Counter(
    "webmail_messages_sent_total",
    "Total outbound Webmail messages by delivery status",
    ["status"],
)

ACTIVE_SESSIONS = Gauge(
    "webmail_active_sessions",
    "Approximate active authenticated Webmail sessions",
)

APP_INFO = Gauge(
    "webmail_app_info",
    "Static Webmail application metadata",
    ["version", "env"],
)

# Real User Monitoring (RUM) & Synthetic UX Metrics (explicitly tagged by source)
RUM_PAGE_LOAD_SECONDS = Histogram(
    "webmail_rum_page_load_seconds",
    "Browser navigation page load duration in seconds",
    ["page", "source"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 1.5, 2.5, 4.0, 6.0, 10.0),
)

RUM_FCP_SECONDS = Histogram(
    "webmail_rum_fcp_seconds",
    "First Contentful Paint (FCP) in seconds",
    ["page", "source"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 1.8, 3.0, 5.0),
)

RUM_LCP_SECONDS = Histogram(
    "webmail_rum_lcp_seconds",
    "Largest Contentful Paint (LCP) in seconds",
    ["page", "source"],
    buckets=(0.1, 0.25, 0.5, 1.0, 1.5, 2.5, 4.0, 6.0),
)

RUM_INP_SECONDS = Histogram(
    "webmail_rum_inp_seconds",
    "Interaction to Next Paint (INP) in seconds",
    ["page", "source"],
    buckets=(0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1.0),
)

RUM_CLS_SCORE = Histogram(
    "webmail_rum_cls_score",
    "Cumulative Layout Shift (CLS) score",
    ["page", "source"],
    buckets=(0.01, 0.05, 0.1, 0.15, 0.25, 0.5, 1.0),
)

RUM_JS_ERRORS_TOTAL = Counter(
    "webmail_rum_js_errors_total",
    "Frontend JavaScript errors reported by RUM",
    ["page", "error_type", "source"],
)


class _NoopSpan:
    def set_attribute(self, key: str, value: object) -> None:
        return None


def configure_telemetry(
    app: object, service_name: str, otlp_endpoint: str, version: str, env: str
) -> None:
    """Initialize Prometheus metadata gauge and OpenTelemetry tracing."""
    APP_INFO.labels(version=version, env=env).set(1)
    if not OTEL_AVAILABLE or not otlp_endpoint:
        return

    resource = Resource.create(
        {"service.name": service_name, "deployment.environment": env, "service.version": version}
    )
    provider = TracerProvider(resource=resource)
    exporter = OTLPSpanExporter(endpoint=f"{otlp_endpoint.rstrip('/')}/v1/traces", timeout=3)
    provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    if app is not None:
        FastAPIInstrumentor.instrument_app(app, excluded_urls="health,ready,metrics")


@contextmanager
def traced_span(name: str, attributes: dict[str, str] | None = None) -> Iterator[object]:
    """Create an OpenTelemetry child span when tracing is configured."""
    if not OTEL_AVAILABLE or trace is None:
        yield _NoopSpan()
        return
    tracer = trace.get_tracer("webmail")
    with tracer.start_as_current_span(name) as span:
        if attributes:
            for k, v in attributes.items():
                span.set_attribute(k, v)
        yield span


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Return encoded Prometheus exposition payload and content type."""
    return generate_latest(), CONTENT_TYPE_LATEST
