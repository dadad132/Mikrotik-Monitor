"""Notification layer.

`build_notifiers(config)` returns the configured channels. The layer is
deliberately pluggable (Telegram lives in telegram.py): add a WebhookNotifier with the same
`send(alerts)` interface and wire it in here — the engine stays unchanged.
"""
from __future__ import annotations

from .base import Notifier
from .email_smtp import EmailNotifier
from .file_outbox import OutboxNotifier
from .org_email import OrgEmailNotifier  # noqa: F401  (re-export)
from .org_telegram import OrgTelegramNotifier  # noqa: F401  (re-export)
from .telegram import TelegramNotifier


def build_notifiers(config):
    notifiers: list[Notifier] = []
    auth_db = getattr(config, "auth_db", None)
    devices_db = getattr(config, "devices_db", None)
    # YAML smtp: is optional: Platform admin can supply the mail server
    # later, and EmailNotifier / OrgEmailNotifier re-read it on every send.
    if config.smtp or auth_db:
        notifiers.append(EmailNotifier(config.smtp, auth_db=auth_db))
    if getattr(config, "outbox_dir", None):
        prefix = config.smtp.subject_prefix if config.smtp else "[MikroMon]"
        notifiers.append(OutboxNotifier(config.outbox_dir, subject_prefix=prefix))
    # Multi-tenant mode: route WAN alerts to per-org recipients.
    if auth_db and devices_db:
        notifiers.append(OrgEmailNotifier(
            config.smtp, auth_db, devices_db,
            alert_log_db=getattr(config, "alert_log_db", None),
            billing_db=(getattr(config, "billing", None) or {}).get("db")))
    # Telegram: Platform admin settings (auth.db) win over config.yaml; a
    # no-op while neither is set. Those chat ids cover one company — the
    # one recorded when a super admin saved the settings, else that super
    # admin's own company — and company chats are served per company below.
    # The platform bot token is still what the company chats use.
    if getattr(config, "telegram", None) or getattr(config, "auth_db", None):
        notifiers.append(TelegramNotifier(
            getattr(config, "telegram", None),
            auth_db=getattr(config, "auth_db", None),
            devices_db=getattr(config, "devices_db", None),
            billing_db=(getattr(config, "billing", None) or {}).get("db")))
    # Per-org Telegram: each company that connected a chat gets its own
    # copy of the alerts email already routes to that company. Needs the
    # device store to know which org a router belongs to; a no-op until an
    # org turns it on.
    if (getattr(config, "auth_db", None)
            and getattr(config, "devices_db", None)):
        notifiers.append(OrgTelegramNotifier(
            config.auth_db, config.devices_db,
            fallback=getattr(config, "telegram", None),
            billing_db=(getattr(config, "billing", None) or {}).get("db")))
    return notifiers
