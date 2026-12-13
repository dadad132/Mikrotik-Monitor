"""Per-organisation Telegram alerts, sent with the platform bot.

Mirrors OrgEmailNotifier: a router's alerts go to the organisation that owns
it, and only when that organisation has turned Telegram on and saved at least
one chat id. The bot token is the one the platform admin configured — an
organisation never has a token of its own.

A failure talking to Telegram is logged and swallowed. It must not stop the
email notifier, the poll, or the engine, and the log line never contains the
bot token.
"""
from __future__ import annotations

import logging
import threading
import time

from .base import Notifier
from .org_email import _should_notify
from .telegram import (AlertHold, frequency_seconds, platform_bot_token,
                       render_batch, send_message)

log = logging.getLogger(__name__)


def format_org_message(org_name: str, alerts, interval=0) -> str:
    """A readable Telegram message for one organisation's alerts."""
    head = org_name.strip() if org_name else "Easy MikroTik"
    body = render_batch(alerts, interval)
    text = f"{head}\n\n{body}" if body else head
    if len(text) > 4000:
        text = text[:3999] + "…"
    return text


class OrgTelegramNotifier(Notifier):
    """Delivers the same org-scoped alerts as email, over Telegram."""

    name = "org_telegram"

    def __init__(self, auth_db_path: str, devices_db_path: str,
                 fallback=None, billing_db: str | None = None, opener=None,
                 now_fn=None):
        self._auth_db = auth_db_path
        self._devices_db = devices_db_path
        self._fallback = fallback
        self._billing_db = billing_db
        self.opener = opener
        self.now_fn = now_fn
        self._holds: dict[int, AlertHold] = {}
        self._lock = threading.Lock()

    def _now(self) -> float:
        return self.now_fn() if self.now_fn else time.time()

    def _hold(self, org_id: int) -> AlertHold:
        return self._holds.setdefault(int(org_id), AlertHold())

    def _suspended_orgs(self) -> set:
        """Same rule as email: a suspended company is not told about its WAN."""
        if not self._billing_db:
            return set()
        try:
            from ..billing import BillingStore
            store = BillingStore(self._billing_db)
            try:
                return store.suspended_orgs()
            finally:
                store.db.close()
        except Exception:  # noqa: BLE001
            log.exception("could not read suspended orgs; alerting anyway")
            return set()

    def send(self, alerts) -> None:
        """Accept new alerts and send whatever each org's frequency allows.

        Instant (the default) delivers this batch now. A longer frequency
        holds the alerts and sends one message per window. Alerts for an
        org that has Telegram off are not kept: turning it on later must
        not replay them.
        """
        self._enqueue(alerts)
        self.flush()

    def _enqueue(self, alerts) -> None:
        targets = [a for a in alerts if _should_notify(a)]
        if not targets:
            return
        from ..auth import AuthStore
        from ..devices_store import DevicesStore
        try:
            ds = DevicesStore(self._devices_db)
            auth = AuthStore(self._auth_db)
        except Exception as exc:  # noqa: BLE001
            log.error("OrgTelegramNotifier: cannot open stores: %s",
                      type(exc).__name__)
            return
        try:
            token = platform_bot_token(auth, self._fallback)
            if not token:
                with self._lock:
                    for hold in self._holds.values():
                        hold.clear()
                return
            suspended = self._suspended_orgs()
            by_org: dict[int, list] = {}
            for a in targets:
                org_id = ds.org_of(a.device)
                if org_id is None:
                    continue
                by_org.setdefault(int(org_id), []).append(a)
            now = self._now()
            with self._lock:
                for org_id, org_alerts in by_org.items():
                    hold = self._hold(org_id)
                    if org_id in suspended:
                        hold.clear()
                        continue
                    cfg = auth.get_org_telegram(org_id)
                    if not cfg.get("enabled") or not cfg.get("chat_ids"):
                        hold.clear()
                        continue
                    hold.add(org_alerts, now)
        finally:
            ds.close()
            auth.close()

    def flush(self) -> None:
        """Send each org's held batch whose frequency window has elapsed."""
        with self._lock:
            pending_ids = [i for i, hold in self._holds.items() if hold.pending]
        if not pending_ids:
            return
        from ..auth import AuthStore
        try:
            auth = AuthStore(self._auth_db)
        except Exception as exc:  # noqa: BLE001
            log.error("OrgTelegramNotifier: cannot open stores: %s",
                      type(exc).__name__)
            return
        try:
            token = platform_bot_token(auth, self._fallback)
            if not token:
                with self._lock:
                    for hold in self._holds.values():
                        hold.clear()
                return
            suspended = self._suspended_orgs()
            now = self._now()
            for org_id in pending_ids:
                cfg = auth.get_org_telegram(org_id)
                if (org_id in suspended or not cfg.get("enabled")
                        or not cfg.get("chat_ids")):
                    with self._lock:
                        self._hold(org_id).clear()
                    continue
                interval = frequency_seconds(cfg.get("frequency"))
                with self._lock:
                    batch = self._hold(org_id).take(interval, now)
                if not batch:
                    continue
                org = auth.org(org_id) or {}
                text = format_org_message(org.get("name") or "", batch, interval)
                self._deliver(token, cfg["chat_ids"], text)
        finally:
            auth.close()

    def send_test(self) -> None:
        pass  # the Settings button calls send_org_test() with the org's chats

    def _deliver(self, token: str, chat_ids, text: str) -> None:
        for chat_id in chat_ids:
            try:
                send_message(token, chat_id, text, opener=self.opener)
            except Exception as exc:  # noqa: BLE001
                # The token is never interpolated. type(exc).__name__ only:
                # a URLError's message can echo the request URL, which
                # contains the token.
                log.warning("org telegram send to chat %s failed: %s",
                            chat_id, type(exc).__name__)


def send_org_test(auth, org_id: int, fallback=None, opener=None) -> tuple:
    """Send a test to this org's saved chats. (ok, message) for the button.

    The message never contains the bot token, even when Telegram's error
    text does.
    """
    token = platform_bot_token(auth, fallback)
    if not token:
        return False, ("Telegram is not set up on this server yet. "
                       "Ask the platform admin to add the bot under "
                       "Platform.")
    cfg = auth.get_org_telegram(org_id)
    ids = cfg.get("chat_ids") or []
    if not ids:
        return False, ("No Telegram chat is connected yet. Use the link "
                       "or paste a chat id, then try again.")
    org = auth.org(org_id) or {}
    name = org.get("name") or "your company"
    text = (f"Easy MikroTik test: Telegram alerts for {name} are working. "
            "You will be told here when a site goes offline, comes back, "
            "or switches internet line.")
    failed = []
    for chat_id in ids:
        try:
            send_message(token, chat_id, text, opener=opener)
        except Exception as exc:  # noqa: BLE001
            msg = str(exc).replace(token, "***")
            failed.append(f"{chat_id}: {type(exc).__name__}: {msg[:160]}")
            log.warning("org telegram test to chat %s failed: %s",
                        chat_id, type(exc).__name__)
    if failed and len(failed) == len(ids):
        return False, "Telegram test failed. " + "; ".join(failed)
    if failed:
        return False, ("Sent to some chats; these failed: "
                       + "; ".join(failed))
    return True, "Telegram test message sent."
