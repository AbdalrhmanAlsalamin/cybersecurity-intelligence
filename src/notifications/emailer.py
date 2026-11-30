"""SMTP email delivery. Credentials come only from environment variables."""
from __future__ import annotations

import logging
import os
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

log = logging.getLogger("cvi.email")


@dataclass
class SmtpConfig:
    host: str
    port: int
    username: str | None
    password: str | None
    sender: str
    recipients: list[str]
    security: str  # starttls | ssl | none

    @classmethod
    def from_env(cls) -> "SmtpConfig | None":
        host = os.environ.get("SMTP_HOST", "").strip()
        to = [x.strip() for x in os.environ.get("EMAIL_TO", "").replace(";", ",").split(",") if x.strip()]
        sender = os.environ.get("EMAIL_FROM", "").strip() or os.environ.get("SMTP_USERNAME", "").strip()
        if not host or not to or not sender:
            return None
        port = int(os.environ.get("SMTP_PORT", "587") or 587)
        security = os.environ.get("SMTP_SECURITY", "").strip().lower() or ("ssl" if port == 465 else "starttls")
        return cls(host, port, os.environ.get("SMTP_USERNAME") or None, os.environ.get("SMTP_PASSWORD") or None,
                   sender, to, security)


def send_email(cfg: SmtpConfig, subject: str, text: str, html: str | None = None, timeout: int = 60) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.sender
    msg["To"] = ", ".join(cfg.recipients)
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain="cybersecurity-intelligence.local")
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    context = ssl.create_default_context()
    if cfg.security == "ssl":
        server: smtplib.SMTP = smtplib.SMTP_SSL(cfg.host, cfg.port, timeout=timeout, context=context)
    else:
        server = smtplib.SMTP(cfg.host, cfg.port, timeout=timeout)
    try:
        server.ehlo()
        if cfg.security == "starttls":
            server.starttls(context=context)
            server.ehlo()
        if cfg.username and cfg.password:
            server.login(cfg.username, cfg.password)
        refused = server.send_message(msg)
        if refused:
            raise smtplib.SMTPRecipientsRefused(refused)
    finally:
        try:
            server.quit()
        except Exception:  # pragma: no cover
            pass
    log.info("Email sent to %d recipient(s): %s", len(cfg.recipients), subject)
