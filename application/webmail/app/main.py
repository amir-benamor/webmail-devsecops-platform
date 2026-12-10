import hmac
import logging
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Form, HTTPException, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from .auth import (
    SessionUser,
    create_session_token,
    generate_csrf_token,
    verify_csrf_token,
    verify_password,
    verify_session_token,
)
from .config import Settings, load_settings
from .db import MailRepository
from .logging_utils import configure_logging
from .mail_service import dispatch_smtp_message
from .telemetry import (
    ACTIVE_SESSIONS,
    AUTH_ATTEMPTS_TOTAL,
    HTTP_ERRORS_TOTAL,
    HTTP_REQUEST_DURATION_SECONDS,
    HTTP_REQUESTS_TOTAL,
    RUM_CLS_SCORE,
    RUM_FCP_SECONDS,
    RUM_INP_SECONDS,
    RUM_JS_ERRORS_TOTAL,
    RUM_LCP_SECONDS,
    RUM_PAGE_LOAD_SECONDS,
    configure_telemetry,
    render_prometheus_metrics,
    traced_span,
)

BASE_DIR = Path(__file__).resolve().parent
VALID_FOLDERS = ("inbox", "sent", "drafts", "trash")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
SESSION_COOKIE = "webmail_session"


class SendMessageAPIRequest(BaseModel):
    recipient: str = Field(min_length=3, max_length=255)
    subject: str = Field(min_length=1, max_length=250)
    body: str = Field(min_length=1, max_length=20000)


class RumPayload(BaseModel):
    page: str = Field(default="/", max_length=128)
    source: str = Field(default="rum", pattern="^(rum|synthetic)$")
    navigation_ms: Optional[float] = Field(default=None, ge=0, le=60000)
    fcp_ms: Optional[float] = Field(default=None, ge=0, le=60000)
    lcp_ms: Optional[float] = Field(default=None, ge=0, le=60000)
    inp_ms: Optional[float] = Field(default=None, ge=0, le=30000)
    cls: Optional[float] = Field(default=None, ge=0, le=10)
    js_error: Optional[dict[str, str]] = None


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    if route and hasattr(route, "path"):
        return str(route.path)
    return request.url.path


def _sanitize_header_input(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()


def _format_timestamp(value: Any) -> str:
    """Render database timestamps consistently for SQLite (str) and PostgreSQL (datetime)."""
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return str(value.isoformat())[:19].replace("T", " ")
    return str(value)[:19]


def create_app(custom_settings: Optional[Settings] = None) -> FastAPI:
    settings = custom_settings or load_settings()
    logger = configure_logging(
        level=settings.log_level,
        service_name=settings.otel_service_name,
        log_file=settings.log_file,
    )
    repo = MailRepository(settings)
    app_state: dict[str, Any] = {"force_unhealthy": False, "sessions_seen": set()}

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        repo.init_schema()
        logger.info("Webmail application initialized", extra={"extra_fields": {"env": settings.env}})
        yield

    app = FastAPI(
        title="Integrated Webmail Service",
        version=settings.app_version,
        docs_url=None if settings.env == "production" else "/api/docs",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.repo = repo
    app.state.app_state = app_state

    configure_telemetry(
        app=app,
        service_name=settings.otel_service_name,
        otlp_endpoint=settings.otel_exporter_endpoint,
        version=settings.app_version,
        env=settings.env,
    )

    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
    templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
    templates.env.filters["format_timestamp"] = _format_timestamp

    def get_current_user(request: Request) -> tuple[Optional[SessionUser], str]:
        token = request.cookies.get(SESSION_COOKIE, "")
        user = verify_session_token(token, settings.secret_key)
        return user, token

    @app.middleware("http")
    async def observability_and_security_middleware(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        elapsed = time.perf_counter() - start
        route = _route_template(request)

        if route != "/metrics":
            status_str = str(response.status_code)
            HTTP_REQUESTS_TOTAL.labels(
                method=request.method, route=route, status_code=status_str
            ).inc()
            HTTP_REQUEST_DURATION_SECONDS.labels(
                method=request.method, route=route
            ).observe(elapsed)
            if response.status_code >= 400:
                HTTP_ERRORS_TOTAL.labels(
                    method=request.method, route=route, status_code=status_str
                ).inc()
            logger.info(
                "HTTP request completed",
                extra={
                    "extra_fields": {
                        "method": request.method,
                        "path": request.url.path,
                        "route": route,
                        "status_code": response.status_code,
                        "duration_ms": round(elapsed * 1000, 2),
                    }
                },
            )

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'"
        )
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health", tags=["system"])
    def health_check() -> JSONResponse:
        if app_state["force_unhealthy"]:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "unhealthy", "reason": "chaos_availability_override"},
            )
        try:
            db_ok = repo.ping()
        except Exception as exc:
            logger.error("Health check database failure", extra={"extra_fields": {"error": str(exc)}})
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "unhealthy", "database": "unreachable"},
            )
        if not db_ok:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "unhealthy", "database": "failed"},
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "healthy", "database": "ok", "version": settings.app_version},
        )

    @app.get("/ready", tags=["system"])
    def readiness_check() -> JSONResponse:
        return health_check()

    @app.get("/metrics", tags=["system"])
    def prometheus_metrics() -> Response:
        payload, content_type = render_prometheus_metrics()
        return Response(content=payload, media_type=content_type)

    @app.get("/", response_class=HTMLResponse)
    def root(request: Request) -> RedirectResponse:
        user, _ = get_current_user(request)
        target = "/inbox" if user else "/login"
        return RedirectResponse(url=target, status_code=status.HTTP_302_FOUND)

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, error: str = "") -> Response:
        user, _ = get_current_user(request)
        if user:
            return RedirectResponse(url="/inbox", status_code=status.HTTP_302_FOUND)
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"error": error, "page_name": "/login"},
        )

    @app.post("/login")
    def login_submit(
        request: Request,
        email: str = Form(...),
        password: str = Form(...),
    ) -> Response:
        normalized_email = email.strip().lower()
        with traced_span("auth.login", {"user.domain": normalized_email.split("@")[-1]}):
            user_row = repo.get_user_by_email(normalized_email)
            if not user_row or not verify_password(password, user_row["password_hash"]):
                AUTH_ATTEMPTS_TOTAL.labels(result="failure").inc()
                logger.warning(
                    "Authentication failed",
                    extra={"extra_fields": {"email": normalized_email}},
                )
                return templates.TemplateResponse(
                    request=request,
                    name="login.html",
                    context={"error": "Invalid email or password.", "page_name": "/login"},
                    status_code=status.HTTP_401_UNAUTHORIZED,
                )

            token = create_session_token(
                user_id=int(user_row["id"]),
                email=user_row["email"],
                display_name=user_row["display_name"],
                secret_key=settings.secret_key,
                ttl_seconds=settings.session_ttl_seconds,
            )
            AUTH_ATTEMPTS_TOTAL.labels(result="success").inc()
            app_state["sessions_seen"].add(user_row["email"])
            ACTIVE_SESSIONS.set(len(app_state["sessions_seen"]))
            logger.info(
                "Authentication succeeded",
                extra={"extra_fields": {"email": user_row["email"]}},
            )
            response = RedirectResponse(url="/inbox", status_code=status.HTTP_302_FOUND)
            response.set_cookie(
                key=SESSION_COOKIE,
                value=token,
                httponly=True,
                samesite="lax",
                secure=(settings.env == "production"),
                max_age=settings.session_ttl_seconds,
            )
            return response

    @app.post("/logout")
    def logout_submit(request: Request, csrf_token: str = Form("")) -> Response:
        user, token = get_current_user(request)
        if user and not verify_csrf_token(token, csrf_token, settings.secret_key):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")
        if user and user.email in app_state["sessions_seen"]:
            app_state["sessions_seen"].discard(user.email)
            ACTIVE_SESSIONS.set(len(app_state["sessions_seen"]))
        response = RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
        response.delete_cookie(SESSION_COOKIE)
        return response

    def _render_folder(request: Request, folder: str, q: str = "") -> Response:
        user, token = get_current_user(request)
        if not user:
            return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
        messages = repo.list_messages(user.email, folder=folder, search=q)
        unread_count = repo.count_unread(user.email)
        return templates.TemplateResponse(
            request=request,
            name="mailbox.html",
            context={
                "user": user,
                "folder": folder,
                "messages": messages,
                "unread_count": unread_count,
                "search_query": q,
                "csrf_token": generate_csrf_token(token, settings.secret_key),
                "page_name": f"/{folder}",
            },
        )

    @app.get("/inbox", response_class=HTMLResponse)
    def inbox_page(request: Request, q: str = "") -> Response:
        return _render_folder(request, "inbox", q)

    @app.get("/sent", response_class=HTMLResponse)
    def sent_page(request: Request, q: str = "") -> Response:
        return _render_folder(request, "sent", q)

    @app.get("/drafts", response_class=HTMLResponse)
    def drafts_page(request: Request, q: str = "") -> Response:
        return _render_folder(request, "drafts", q)

    @app.get("/trash", response_class=HTMLResponse)
    def trash_page(request: Request, q: str = "") -> Response:
        return _render_folder(request, "trash", q)

    @app.get("/compose", response_class=HTMLResponse)
    def compose_page(
        request: Request, to: str = "", subject: str = "", error: str = ""
    ) -> Response:
        user, token = get_current_user(request)
        if not user:
            return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
        unread_count = repo.count_unread(user.email)
        return templates.TemplateResponse(
            request=request,
            name="compose.html",
            context={
                "user": user,
                "unread_count": unread_count,
                "to": to,
                "subject": subject,
                "error": error,
                "csrf_token": generate_csrf_token(token, settings.secret_key),
                "page_name": "/compose",
            },
        )

    @app.post("/messages/send")
    def send_message_form(
        request: Request,
        recipient: str = Form(...),
        subject: str = Form(...),
        body: str = Form(...),
        csrf_token: str = Form(...),
    ) -> Response:
        user, token = get_current_user(request)
        if not user:
            return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
        if not verify_csrf_token(token, csrf_token, settings.secret_key):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")

        clean_recipient = _sanitize_header_input(recipient).lower()
        clean_subject = _sanitize_header_input(subject)
        if not EMAIL_RE.match(clean_recipient) or not clean_subject or not body.strip():
            return templates.TemplateResponse(
                request=request,
                name="compose.html",
                context={
                    "user": user,
                    "unread_count": repo.count_unread(user.email),
                    "to": recipient,
                    "subject": subject,
                    "error": "Provide a valid recipient email, subject, and message body.",
                    "csrf_token": generate_csrf_token(token, settings.secret_key),
                    "page_name": "/compose",
                },
                status_code=status.HTTP_400_BAD_REQUEST,
            )

        repo.store_sent_and_inbox(user.email, clean_recipient, clean_subject, body)
        dispatch_smtp_message(settings, user.email, clean_recipient, clean_subject, body)
        return RedirectResponse(url="/sent", status_code=status.HTTP_302_FOUND)

    @app.get("/messages/{message_id}", response_class=HTMLResponse)
    def view_message(request: Request, message_id: int) -> Response:
        user, token = get_current_user(request)
        if not user:
            return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
        msg = repo.get_message(user.email, message_id)
        if not msg:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Message not found")
        if not msg["is_read"]:
            repo.mark_read(user.email, message_id, is_read=True)
            msg["is_read"] = True
        unread_count = repo.count_unread(user.email)
        return templates.TemplateResponse(
            request=request,
            name="message.html",
            context={
                "user": user,
                "message": msg,
                "unread_count": unread_count,
                "csrf_token": generate_csrf_token(token, settings.secret_key),
                "page_name": "/messages/{id}",
            },
        )

    @app.post("/messages/{message_id}/delete")
    def delete_message(
        request: Request, message_id: int, csrf_token: str = Form(...)
    ) -> Response:
        user, token = get_current_user(request)
        if not user:
            return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
        if not verify_csrf_token(token, csrf_token, settings.secret_key):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")
        msg = repo.get_message(user.email, message_id)
        if not msg:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Message not found")
        repo.move_folder(user.email, message_id, "trash")
        return RedirectResponse(url="/inbox", status_code=status.HTTP_302_FOUND)

    @app.post("/messages/{message_id}/restore")
    def restore_message(
        request: Request, message_id: int, csrf_token: str = Form(...)
    ) -> Response:
        user, token = get_current_user(request)
        if not user:
            return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
        if not verify_csrf_token(token, csrf_token, settings.secret_key):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")
        msg = repo.get_message(user.email, message_id)
        if not msg:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Message not found")
        repo.move_folder(user.email, message_id, "inbox")
        return RedirectResponse(url="/trash", status_code=status.HTTP_302_FOUND)

    @app.get("/api/messages", tags=["api"])
    def api_list_messages(request: Request, folder: str = "inbox", q: str = "") -> JSONResponse:
        user, _ = get_current_user(request)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
        if folder not in VALID_FOLDERS:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid folder")
        items = repo.list_messages(user.email, folder=folder, search=q)
        return JSONResponse(
            jsonable_encoder({"folder": folder, "count": len(items), "messages": items})
        )

    @app.post("/api/messages", status_code=status.HTTP_201_CREATED, tags=["api"])
    def api_send_message(request: Request, payload: SendMessageAPIRequest) -> JSONResponse:
        user, _ = get_current_user(request)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
        clean_recipient = _sanitize_header_input(payload.recipient).lower()
        clean_subject = _sanitize_header_input(payload.subject)
        if not EMAIL_RE.match(clean_recipient) or not clean_subject:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid recipient or subject")
        msg_id = repo.store_sent_and_inbox(user.email, clean_recipient, clean_subject, payload.body)
        relayed = dispatch_smtp_message(
            settings, user.email, clean_recipient, clean_subject, payload.body
        )
        return JSONResponse(
            status_code=status.HTTP_201_CREATED,
            content={"id": msg_id, "status": "sent", "smtp_relayed": relayed},
        )

    @app.post("/api/rum/collect", status_code=status.HTTP_202_ACCEPTED, tags=["ux"])
    def collect_rum_metrics(payload: RumPayload) -> JSONResponse:
        page = payload.page or "/"
        source = payload.source
        if payload.navigation_ms is not None:
            RUM_PAGE_LOAD_SECONDS.labels(page=page, source=source).observe(
                payload.navigation_ms / 1000.0
            )
        if payload.fcp_ms is not None:
            RUM_FCP_SECONDS.labels(page=page, source=source).observe(payload.fcp_ms / 1000.0)
        if payload.lcp_ms is not None:
            RUM_LCP_SECONDS.labels(page=page, source=source).observe(payload.lcp_ms / 1000.0)
        if payload.inp_ms is not None:
            RUM_INP_SECONDS.labels(page=page, source=source).observe(payload.inp_ms / 1000.0)
        if payload.cls is not None:
            RUM_CLS_SCORE.labels(page=page, source=source).observe(payload.cls)
        if payload.js_error:
            err_type = str(payload.js_error.get("type", "Error"))[:64]
            err_msg = str(payload.js_error.get("message", ""))[:300]
            RUM_JS_ERRORS_TOTAL.labels(page=page, error_type=err_type, source=source).inc()
            logger.error(
                "Frontend JavaScript error captured",
                extra={
                    "extra_fields": {
                        "page": page,
                        "source": source,
                        "error_type": err_type,
                        "error_message": err_msg,
                    }
                },
            )
        return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content={"accepted": True})

    def _require_chaos_enabled(request: Request) -> None:
        if not settings.enable_chaos_endpoints:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
        provided = request.headers.get("X-Chaos-Token", "")
        if not hmac.compare_digest(provided, settings.chaos_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid chaos token")

    @app.get("/api/debug/slow", tags=["testing"])
    def debug_slow_endpoint(request: Request, delay_ms: int = 400) -> JSONResponse:
        _require_chaos_enabled(request)
        bounded_ms = max(0, min(delay_ms, 5000))
        with traced_span("chaos.artificial_delay", {"delay_ms": str(bounded_ms)}):
            time.sleep(bounded_ms / 1000.0)
            repo.ping()
            logger.info(
                "Artificial slow request executed",
                extra={"extra_fields": {"delay_ms": bounded_ms, "chaos": True}},
            )
        return JSONResponse({"delayed_ms": bounded_ms, "status": "ok"})

    @app.post("/api/chaos/availability", tags=["testing"])
    def chaos_availability(request: Request, down: bool = True) -> JSONResponse:
        _require_chaos_enabled(request)
        app_state["force_unhealthy"] = down
        logger.warning(
            "Chaos availability toggle updated",
            extra={"extra_fields": {"force_unhealthy": down}},
        )
        return JSONResponse({"force_unhealthy": down})

    return app


app = create_app()
