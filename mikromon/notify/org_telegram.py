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
from .telegram import (FollowUpClock, _state_data, format_message,
                       frequency_seconds, platform_bot_token, render_followup,
                       send_message)

log = logging.getLogger(__name__)


def format_org_message(org_name: str, alerts) -> str:
    """A readable Telegram message for one organisation's alerts."""
    head = org_name.strip() if org_name else "Easy MikroTik"
    body = format_message(alerts)
    text = f"{head}\n\n{body}" if body else head
    if len(text) > 4000:
        text = text[:3999] + "…"
    return text


class OrgTelegramNotifier(Notifier):
    """Delivers the same org-scoped alerts as email, over Telegram."""

    name = "org_telegram"
    # See TelegramNotifier: no follow-up during startup grace or a dry run.
    reminders_wait_for_grace = True

    def __init__(self, auth_db_path: str, devices_db_path: str,
                 fallback=None, billing_db: str | None = None, opener=None,
                 now_fn=None):
        self._auth_db = auth_db_path
        self._devices_db = devices_db_path
        self._fallback = fallback
        self._billing_db = billing_db
        self.opener = opener
        self.now_fn = now_fn
        self._clocks: dict[int, FollowUpClock] = {}
        self._lock = threading.Lock()
        self._shared_noted: set = set()

    def _now(self) -> float:
        return self.now_fn() if self.now_fn else time.time()

    def _clock(self, org_id: int) -> FollowUpClock:
        return self._clocks.setdefault(int(org_id), FollowUpClock())

    def _exclusive_chats(self, owners: dict, org_id: int, chat_ids) -> list:
        """Chats that belong to this company and to nobody else.

        A chat saved on two companies would otherwise receive both
        companies' routers. Until it is connected to only one, neither
        company's alerts go there. A chat missing from the index is this
        company's: we just read it off their row.
        """
        org_id = int(org_id)
        ok = []
        shared = []
        for cid in chat_ids or []:
            who = owners.get(str(cid).strip(), set())
            if not who or who == {org_id}:
                ok.append(cid)
            else:
                shared.append(str(cid).strip())
        for cid in shared:
            if cid in self._shared_noted:
                continue
            self._shared_noted.add(cid)
            log.warning(
                "telegram chat %s is connected to more than one company; "
                "not sending until it is connected to only one", cid)
        return ok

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
        """Send these alerts now, to each org that has Telegram on.

        The follow-up interval does not delay this. Alerts for an org that
        has Telegram off are not kept: turning it on later must not replay
        them.
        """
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
                    for clock in self._clocks.values():
                        clock.clear()
                return
            suspended = self._suspended_orgs()
            owners = auth.telegram_chat_owners()
            by_org: dict[int, list] = {}
            for a in targets:
                # No row in the device store means no company. Do not hand
                # that router to every company. The platform chats do not
                # get it either: they cover one company, and a router with
                # no company is not that company's.
                org_id = ds.org_of(a.device)
                if org_id is None:
                    continue
                by_org.setdefault(int(org_id), []).append(a)
            for org_id, org_alerts in by_org.items():
                if org_id in suspended:
                    with self._lock:
                        self._clock(org_id).clear()
                    continue
                cfg = auth.get_org_telegram(org_id)
                chats = self._exclusive_chats(
                    owners, org_id, cfg.get("chat_ids"))
                if not cfg.get("enabled") or not chats:
                    with self._lock:
                        self._clock(org_id).clear()
                    continue
                from .telegram_prefs import filter_alerts
                org_alerts = filter_alerts(org_alerts, cfg.get("message_types"))
                if not org_alerts:
                    continue
                org = auth.org(org_id) or {}
                text = format_org_message(org.get("name") or "", org_alerts)
                self._deliver(token, chats, text)
        finally:
            ds.close()
            auth.close()

    def check_outage_reminders(self, state, devices_store) -> None:
        """Remind each org, at its own interval, while its sites stay down.

        Same poll-loop hook as the email outage reminder, and the same idea
        of reading who is down from live state rather than from what we
        managed to send earlier. Each company has its own clock and its own
        interval. Off, a suspended company, and Telegram being switched off
        send nothing and forget the clock, so turning it back on does not
        dump a reminder in that moment.
        """
        if devices_store is None:
            return
        from ..auth import AuthStore
        from .org_email import offline_devices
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
                    for clock in self._clocks.values():
                        clock.clear()
                return
            suspended = self._suspended_orgs()
            owners = auth.telegram_chat_owners()
            data = _state_data(state)
            now = self._now()
            seen = set()
            for org in auth.list_orgs_summary():
                org_id = int(org["id"])
                seen.add(org_id)
                cfg = auth.get_org_telegram(org_id)
                interval = frequency_seconds(cfg.get("frequency"))
                chats = self._exclusive_chats(
                    owners, org_id, cfg.get("chat_ids"))
                from .telegram_prefs import followups_allowed
                if (org_id in suspended or interval <= 0
                        or not cfg.get("enabled") or not chats
                        or not followups_allowed(cfg.get("message_types"))):
                    with self._lock:
                        self._clock(org_id).clear()
                    continue
                names = devices_store.names_for_org(org_id)
                offline = offline_devices(names, data, now)
                with self._lock:
                    due = self._clock(org_id).due(offline, interval, now)
                if not due:
                    continue
                text = render_followup(due, interval, org.get("name") or "")
                if self._deliver(token, chats, text):
                    with self._lock:
                        self._clock(org_id).mark_sent(
                            [d["name"] for d in due], now)
                    log.info("org telegram follow-up: %d site(s) still down "
                             "at '%s'", len(due), org.get("name") or org_id)
            with self._lock:
                for stale in list(self._clocks):
                    if stale not in seen:
                        self._clocks.pop(stale, None)
        finally:
            auth.close()

    def send_test(self) -> None:
        pass  # the Settings button calls send_org_test() with the org's chats

    def _deliver(self, token: str, chat_ids, text: str) -> bool:
        """True when at least one chat accepted the message."""
        sent_any = False
        for chat_id in chat_ids:
            try:
                send_message(token, chat_id, text, opener=self.opener)
                sent_any = True
            except Exception as exc:  # noqa: BLE001
                # The token is never interpolated. type(exc).__name__ only:
                # a URLError's message can echo the request URL, which
                # contains the token.
                log.warning("org telegram send to chat %s failed: %s",
                            chat_id, type(exc).__name__)
        return sent_any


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
