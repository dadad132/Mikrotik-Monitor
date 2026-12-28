"""Email/SMTP notifier.

All alerts produced in a single poll are delivered as ONE digest email (grouped
by device, worst severity in the subject) so a multi-device incident doesn't
flood the admin's inbox with dozens of separate messages.
"""
from __future__ import annotations

import logging
import smtplib
import time as _time
import socket
import ssl
from email.message import EmailMessage

from ..alert import Severity
from . import render
from .base import Notifier

log = logging.getLogger(__name__)


# The last delivery attempt, so the health panel can say whether alerts are
# actually arriving rather than whether a relay is written in the settings.
_last_send = {"when": 0.0, "ok": None, "error": ""}


def last_send() -> dict:
    return dict(_last_send)


def _record(ok: bool, error: str) -> None:
    _last_send.update({"when": _time.time(), "ok": ok, "error": error})


class EmailNotifier(Notifier):
    name = "email"

    def __init__(self, cfg, auth_db: str | None = None):
        self.cfg = cfg
        self.auth_db = auth_db
        self.min_severity = (getattr(cfg, "min_severity", None)
                             or Severity.INFO)

    def _live_cfg(self):
        """Platform admin settings win over the YAML captured at startup."""
        if not self.auth_db:
            return self.cfg
        from ..auth import AuthStore
        from .org_email import effective_smtp
        try:
            auth = AuthStore(self.auth_db)
        except Exception:  # noqa: BLE001
            log.exception("EmailNotifier: cannot open auth DB")
            return self.cfg
        try:
            live = effective_smtp(auth, self.cfg)
            if live is not None:
                self.min_severity = getattr(live, "min_severity",
                                            self.min_severity)
            return live
        finally:
            auth.close()

    def send(self, alerts) -> None:
        cfg = self._live_cfg()
        if not cfg or not getattr(cfg, "host", ""):
            return
        alerts = [a for a in alerts if a.severity >= (
            getattr(cfg, "min_severity", None) or self.min_severity)]
        if not alerts:
            return
        self._deliver(cfg, render.subject(cfg.subject_prefix, alerts),
                      render.render_text(alerts), render.render_html(alerts))

    def send_test(self) -> None:
        cfg = self._live_cfg()
        if not cfg or not getattr(cfg, "host", ""):
            log.warning("EmailNotifier: no email server is configured")
            return
        subject = f"{cfg.subject_prefix} Test — monitoring is configured"
        body = ("This is a test message from MikroTik Monitor (mikromon).\n"
                "If you received it, email alerting is working.\n")
        self._deliver(cfg, subject, body, f"<p>{body.replace(chr(10), '<br>')}</p>")

    # ----- back-compat helpers (also used by tests) -------------------------
    def _plain(self, alerts):
        return render.render_text(alerts)

    def _html(self, alerts):
        return render.render_html(alerts)

    # ----- transport --------------------------------------------------------
    def _deliver(self, cfg, subject: str, text: str, html: str) -> None:
        to_addrs = list(getattr(cfg, "to_addrs", None) or [])
        if not to_addrs:
            return
        from ..email_settings import apply_headers
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = cfg.from_addr
        msg["To"] = ", ".join(to_addrs)
        msg.set_content(text)
        msg.add_alternative(html, subtype="html")
        apply_headers(msg, cfg)

        try:
            if cfg.use_ssl:
                ctx = ssl.create_default_context()
                with smtplib.SMTP_SSL(cfg.host, cfg.port,
                                      timeout=20, context=ctx) as srv:
                    self._login_send(srv, cfg, msg)
            else:
                with smtplib.SMTP(cfg.host, cfg.port, timeout=20) as srv:
                    if cfg.use_tls:
                        srv.starttls(context=ssl.create_default_context())
                    self._login_send(srv, cfg, msg)
            log.info("Email sent: %s", subject)
            _record(True, "")
        except (smtplib.SMTPException, OSError, socket.error) as exc:
            # Logged AND recorded. Logging alone meant the caller believed
            # the alert had gone out, and an alert nobody received that the
            # system thinks it sent is the worst of the three states.
            log.error("Failed to send email '%s': %s", subject, exc)
            _record(False, f"{type(exc).__name__}: {exc}")

    def _login_send(self, srv, cfg, msg):
        if cfg.username:
            srv.login(cfg.username, cfg.password)
        srv.send_message(msg)
