import logging
import smtplib
from email.message import EmailMessage

from .config import Settings
from .telemetry import MESSAGES_SENT_TOTAL, traced_span

logger = logging.getLogger("webmail.smtp")


def dispatch_smtp_message(
    settings: Settings, sender: str, recipient: str, subject: str, body: str
) -> bool:
    """Relay an outbound email to the configured isolated SMTP sink (Mailpit)."""
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.set_content(body)

    with traced_span(
        "smtp.send",
        {"smtp.host": settings.smtp_host, "smtp.port": str(settings.smtp_port)},
    ):
        try:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=3) as client:
                client.send_message(msg)
            MESSAGES_SENT_TOTAL.labels(status="delivered").inc()
            logger.info(
                "SMTP message delivered to relay",
                extra={"extra_fields": {"recipient": recipient, "smtp_host": settings.smtp_host}},
            )
            return True
        except Exception as exc:
            MESSAGES_SENT_TOTAL.labels(status="relay_unavailable").inc()
            logger.warning(
                "SMTP relay unavailable; message stored in database only",
                extra={"extra_fields": {"error": str(exc), "smtp_host": settings.smtp_host}},
            )
            return False
