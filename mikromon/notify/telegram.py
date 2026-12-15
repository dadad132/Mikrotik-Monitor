"""
Telegram alerts via Bot API sendMessage; settings from Platform admin (auth.db key "telegram") win over the telegram: block in config.yaml.
"""
from __future__ import annotations
import json
import logging
import re
import threading
import time
import urllib.request
from dataclasses import dataclass
from ..alert import Severity
from .base import Notifier
log = logging.getLogger(__name__)

# Follow-up reminders while a device stays down. The initial alert is never
# delayed by this: down, up, failover, and any new alert go out immediately.
# 0 is Off (the initial alert only). Stored as seconds in auth.db under the
# same "frequency" key the previous preset list used, so an existing row is
# still a usable interval. Missing, or the old Instant value 0, means Off.
FOLLOWUP_PRESETS = (
    (0, "Off"),
    (900, "15 min"),
    (1800, "30 min"),
    (3600, "1 hour"),
    (21600, "6 hours"),
    (86400, "Daily"),
)
# Kept for callers that still say FREQUENCIES. Same list as the buttons.
FREQUENCIES = FOLLOWUP_PRESETS
DEFAULT_FREQUENCY = 0
MIN_FOLLOWUP_SECONDS = 60
MAX_FOLLOWUP_SECONDS = 7 * 24 * 3600
_PRESET_LABELS = {seconds: label for seconds, label in FOLLOWUP_PRESETS}


def _parse_seconds(value):
    """A non-negative whole number of seconds, or None."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        if int(value) != value or value < 0:
            return None
        return int(value)
    text = str(value).strip()
    if not re.fullmatch(r"\d+", text):
        return None
    return int(text)


def _label_for(seconds: int) -> str:
    label = _PRESET_LABELS.get(int(seconds))
    if label is not None:
        return label
    if int(seconds) <= 0:
        return "Off"
    if int(seconds) % 3600 == 0:
        hours = int(seconds) // 3600
        return f"{hours} hour" + ("" if hours == 1 else "s")
    minutes = int(seconds) // 60
    return f"{minutes} minute" + ("" if minutes == 1 else "s")


def frequency_choice(value):
    """(seconds, label) for Off, a preset, or a custom whole-minute interval.

    None when `value` is not a follow-up we will store. Custom intervals are
    any whole number of minutes from 1 minute through 7 days, which includes
    values written by the previous preset list (for example 5 minutes).
    """
    seconds = _parse_seconds(value)
    if seconds is None:
        return None
    if seconds != 0 and not (MIN_FOLLOWUP_SECONDS <= seconds <= MAX_FOLLOWUP_SECONDS
                             and seconds % 60 == 0):
        return None
    return seconds, _label_for(seconds)


def frequency_seconds(value, default=DEFAULT_FREQUENCY) -> int:
    choice = frequency_choice(value)
    return choice[0] if choice else int(default)


def frequency_label(value) -> str:
    choice = frequency_choice(value)
    if choice:
        return choice[1]
    return _label_for(frequency_seconds(value))


def followup_every(seconds: int) -> str:
    """'15 minutes', 'hour', 'day' — the phrase after 'every'."""
    seconds = int(seconds or 0)
    if seconds <= 0:
        return "never"
    if seconds == 86400:
        return "day"
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return "hour" if hours == 1 else f"{hours} hours"
    minutes = seconds // 60
    return "minute" if minutes == 1 else f"{minutes} minutes"


def followup_saved_text(seconds: int) -> str:
    """What the settings page says after a successful save."""
    if int(seconds) <= 0:
        return ("Follow-up reminders are off. A site going down, coming "
                "back online, or switching WAN is still sent to Telegram "
                "immediately.")
    return (f"Follow-up reminders will be sent every {followup_every(seconds)} "
            "while a site stays down. The first alert is still sent "
            "immediately.")


def followup_custom_fields(seconds) -> tuple:
    """(amount, unit) for the custom-time inputs.

    A preset, including Off, leaves the amount blank so the highlighted
    button is the active choice. Anything else (a custom value, or an older
    row such as 5 minutes) is shown in the inputs.
    """
    try:
        seconds = int(seconds or 0)
    except (TypeError, ValueError):
        seconds = 0
    if seconds in _PRESET_LABELS:
        return "", "minutes"
    if seconds >= 3600 and seconds % 3600 == 0:
        return str(seconds // 3600), "hours"
    if seconds >= 60:
        return str(seconds // 60), "minutes"
    return "", "minutes"


def followup_from_form(flat) -> tuple:
    """(seconds, None) from a settings form, or (None, error).

    A preset button submits `frequency`. Custom time submits
    `frequency_custom=1` with `followup_amount` and `followup_unit`.
    """
    flat = flat or {}
    if str(flat.get("frequency_custom") or "") == "1":
        return _custom_followup(flat.get("followup_amount"),
                                flat.get("followup_unit"))
    choice = frequency_choice(flat.get("frequency"))
    if choice is None:
        return None, ("Choose a follow-up time, or enter a custom one of "
                      "at least 1 minute.")
    return choice[0], None


def _custom_followup(amount, unit):
    unit = str(unit or "").strip().lower()
    if unit not in ("minutes", "hours"):
        return None, "Choose minutes or hours for the custom follow-up time."
    raw = str(amount if amount is not None else "").strip()
    if not re.fullmatch(r"\d+", raw):
        return None, "Enter a whole number for the custom follow-up time."
    n = int(raw)
    if n < 1:
        return None, "Custom follow-up time must be at least 1 minute."
    seconds = n * 60 if unit == "minutes" else n * 3600
    if seconds > MAX_FOLLOWUP_SECONDS:
        return None, "Custom follow-up time cannot be longer than 7 days."
    return seconds, None


@dataclass
class TelegramConfig:
    bot_token: str
    chat_ids: list
    min_severity: Severity = Severity.WARNING
    api_base: str = "https://api.telegram.org"
    frequency: int = DEFAULT_FREQUENCY

def _ids(v) -> list:
    """Convert list/tuple to [str(x).strip() for non-empty]; None/"" -> []; else split str(v) on commas and whitespace, drop empties."""
    if v is None or v == "":
        return []
    if isinstance(v, (list, tuple)):
        return [str(x).strip() for x in v if str(x).strip()]
    return [str(x).strip() for x in re.split(r'[,\s]+', str(v)) if str(x).strip()]

def parse_telegram(t) -> TelegramConfig | None:
    """Parse YAML block into TelegramConfig."""
    if not isinstance(t, dict):
        return None
    token = str(t.get("bot_token") or "").strip()
    ids = _ids(t.get("chat_ids", t.get("chat_id")))
    if not token or not ids:
        return None
    min_severity = Severity.parse(t.get("min_severity") or "WARNING", Severity.WARNING)
    return TelegramConfig(bot_token=token, chat_ids=ids, min_severity=min_severity,
                          frequency=frequency_seconds(t.get("frequency")))

def effective_telegram(auth, fallback) -> dict | None:
    """Combine auth settings and fallback config."""
    d = None
    try:
        if auth is not None:
            d = auth.get_setting("telegram")
    except Exception:
        d = None
    if isinstance(d, dict) and d.get("bot_token"):
        if d.get("enabled") is False:
            return None
        token = str(d.get("bot_token") or "").strip()
        ids = _ids(d.get("chat_ids"))
        if token and ids:
            return {
                "bot_token": token,
                "chat_ids": ids,
                "min_severity": Severity.parse(d.get("min_severity") or "WARNING", Severity.WARNING),
                "api_base": "https://api.telegram.org",
                "frequency": frequency_seconds(d.get("frequency")),
            }
        return None
    if fallback is not None and fallback.bot_token and fallback.chat_ids:
        return {
            "bot_token": fallback.bot_token,
            "chat_ids": fallback.chat_ids,
            "min_severity": fallback.min_severity,
            "api_base": fallback.api_base,
            "frequency": frequency_seconds(getattr(fallback, "frequency", 0)),
        }
    return None

def format_message(alerts) -> str:
    """Format alerts into a message string."""
    blocks = []
    for a in alerts:
        lines = [a.one_line()]
        if a.cause:
            lines.append(f"  cause: {a.cause}")
        if a.detail:
            lines.append(f"  detail: {a.detail}")
        blocks.append("\n".join(lines))
    message = "\n\n".join(blocks)
    if len(message) > 4000:
        message = message[:3999] + "…"
    return message


def _state_data(state) -> dict:
    if state is None:
        return {}
    if isinstance(state, dict):
        return state
    data = getattr(state, "data", None)
    return data if isinstance(data, dict) else {}


def render_followup(offline, interval, heading="") -> str:
    """A reminder that these sites are still offline, and for how long.

    Not a new fault. One message per pass, however many sites are due.
    """
    from .org_email import _for_how_long

    offline = list(offline or [])
    if not offline:
        return ""
    every = followup_every(interval)

    def _where(d):
        return " · ".join(x for x in (d.get("model"), d.get("host")) if x)

    if len(offline) == 1:
        d = offline[0]
        label = d.get("identity") or d.get("name") or "This site"
        where = _where(d)
        body = (f"Still offline: {label}\n"
                f"Down for {_for_how_long(d.get('seconds'))}.")
        if where:
            body += f"\n{where}"
        tail = ("This is a reminder, not a new fault. It repeats every "
                f"{every} while this site stays down, and stops when the "
                "site comes back online.")
    else:
        rows = []
        for d in offline:
            label = d.get("identity") or d.get("name") or "Site"
            where = _where(d)
            line = (f"• {label} — still offline, down "
                    f"{_for_how_long(d.get('seconds'))}")
            if where:
                line += f" ({where})"
            rows.append(line)
        body = f"{len(offline)} sites still offline\n\n" + "\n".join(rows)
        tail = ("This is a reminder, not a new fault. It repeats every "
                f"{every} while a site stays down, and stops when the site "
                "comes back online.")
    text = f"{heading}\n\n{body}" if heading else body
    text = f"{text}\n\n{tail}"
    if len(text) > 4000:
        text = text[:3999] + "…"
    return text


class FollowUpClock:
    """When the next "still offline" reminder is due, per device.

    In memory only. A restart, the end of the startup grace window, and
    turning Telegram on all start from an empty clock, so none of them
    replay an alert or fire a reminder in that same moment. The first
    reminder waits one full interval after this process first sees the
    outage. A device that recovers is forgotten; the next time it goes
    down is a new outage with its own interval.
    """

    def __init__(self):
        # name -> {"since", "armed", "last"}
        self.devices = {}

    def clear(self) -> None:
        self.devices.clear()

    def due(self, offline, interval, now) -> list:
        """Devices to remind now. Does not mark them sent.

        A device seen for the first time (or whose outage `since` changed)
        is armed at `now` and is not due yet. Recovered devices are dropped.
        """
        interval = int(interval)
        alive = {}
        ready = []
        for d in offline or []:
            name = d.get("name")
            if not name:
                continue
            since = d.get("since")
            rec = self.devices.get(name)
            if rec is None or rec.get("since") != since:
                alive[name] = {"since": since, "armed": now, "last": None}
                continue
            alive[name] = rec
            anchor = rec["last"] if rec.get("last") is not None else rec.get("armed")
            if anchor is not None and now >= anchor + interval:
                ready.append(d)
        self.devices = alive
        return ready

    def mark_sent(self, names, now) -> None:
        for name in names or []:
            rec = self.devices.get(name)
            if rec is not None:
                rec["last"] = now

def platform_bot_token(auth, fallback=None) -> str:
    """The platform bot token, from Platform admin or the config.yaml fallback.

    Empty when Telegram is not configured. A disabled platform setting still
    yields the token: disabling the superadmin's own chat must not stop
    organisations that connected to the same bot.
    """
    d = None
    try:
        if auth is not None:
            d = auth.get_setting("telegram")
    except Exception:
        d = None
    if isinstance(d, dict):
        token = str(d.get("bot_token") or "").strip()
        if token:
            return token
    if fallback is not None and getattr(fallback, "bot_token", ""):
        return str(fallback.bot_token).strip()
    return ""


def _api(method, bot_token, payload=None, *, api_base="https://api.telegram.org",
         opener=None, timeout=10):
    """One Bot API call. Raises RuntimeError with Telegram's description
    (never the token) when the response says ok=false."""
    body = json.dumps(payload or {}).encode()
    req = urllib.request.Request(
        f"{api_base}/bot{bot_token}/{method}",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST")
    resp = (opener or urllib.request.urlopen)(req, timeout=timeout)
    raw = resp.read() if hasattr(resp, "read") else b""
    try:
        data = json.loads(raw or b"{}")
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict) and data.get("ok") is False:
        raise RuntimeError(str(data.get("description") or "telegram error"))
    return data if isinstance(data, dict) else {}


def bot_username(bot_token, *, api_base="https://api.telegram.org", opener=None,
                 timeout=10) -> str:
    """The bot's @username, from getMe. Empty when Telegram does not say."""
    data = _api("getMe", bot_token, {}, api_base=api_base, opener=opener,
                timeout=timeout)
    result = data.get("result") if isinstance(data, dict) else None
    if isinstance(result, dict):
        return str(result.get("username") or "").strip()
    return ""


def recent_updates(bot_token, *, api_base="https://api.telegram.org", opener=None,
                   timeout=10, limit=100) -> list:
    """Pending updates, read without consuming them (offset is not advanced).

    Used by "Check connection": the org's one-time code is matched against
    /start payloads. A later successful match acknowledges up to that update
    so the same tap cannot connect a second organisation.
    """
    data = _api("getUpdates", bot_token, {
        "limit": int(limit), "timeout": 0,
        "allowed_updates": ["message"],
    }, api_base=api_base, opener=opener, timeout=timeout)
    result = data.get("result") if isinstance(data, dict) else None
    return result if isinstance(result, list) else []


def acknowledge_updates(bot_token, update_id, *, api_base="https://api.telegram.org",
                       opener=None, timeout=10) -> None:
    """Drop updates up to and including `update_id`."""
    _api("getUpdates", bot_token, {"offset": int(update_id) + 1, "timeout": 0},
         api_base=api_base, opener=opener, timeout=timeout)


def send_message(bot_token, chat_id, text, *, api_base="https://api.telegram.org", opener=None, timeout=10):
    """Send message via Telegram Bot API."""
    _api("sendMessage", bot_token, {
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": True,
    }, api_base=api_base, opener=opener, timeout=timeout)

class TelegramNotifier(Notifier):
    name = "telegram"
    # The engine stays quiet during startup grace and a dry run. Follow-up
    # reminders wait with it, so a site that was already down is not
    # announced just because this process started.
    reminders_wait_for_grace = True

    def __init__(self, fallback=None, auth_db=None, settings=None, opener=None,
                 now_fn=None):
        self.fallback = fallback
        self.auth_db = auth_db
        self._fixed = settings
        self.opener = opener
        self.now_fn = now_fn
        self._followups = FollowUpClock()
        self._lock = threading.Lock()

    def _now(self) -> float:
        return self.now_fn() if self.now_fn else time.time()

    def _settings(self):
        """Get effective Telegram settings."""
        if self._fixed is not None:
            f = dict(self._fixed)
            if not f.get("bot_token") or not f.get("chat_ids"):
                return None
            f["min_severity"] = Severity.parse(f.get("min_severity") or "WARNING", Severity.WARNING)
            f.setdefault("api_base", "https://api.telegram.org")
            f["frequency"] = frequency_seconds(f.get("frequency"))
            return f
        if self.auth_db:
            try:
                from ..auth import AuthStore
                auth = AuthStore(self.auth_db)
                try:
                    return effective_telegram(auth, self.fallback)
                finally:
                    auth.close()
            except Exception as exc:
                log.warning("telegram settings unavailable: %s", type(exc).__name__)
                return effective_telegram(None, self.fallback)
        return effective_telegram(None, self.fallback)

    def _company_chat_ids(self) -> set:
        """Chat ids any company has saved, or an empty set if we cannot tell.

        A failure here leaves the set empty, so the platform channel keeps
        its current recipients rather than going silent because auth.db
        would not open. The steady state is what stops a company chat
        seeing the whole fleet.
        """
        if not self.auth_db:
            return set()
        try:
            from ..auth import AuthStore
            auth = AuthStore(self.auth_db)
            try:
                return set(auth.telegram_chat_owners())
            finally:
                auth.close()
        except Exception as exc:  # noqa: BLE001
            log.warning("telegram company chats unreadable: %s",
                        type(exc).__name__)
            return set()

    def _platform_chats(self, chat_ids) -> list:
        """Platform recipients that are not a company's chat.

        Super Admin → Platform → Telegram alerts may list the same chat a
        company connected under Account → Company details. That chat must
        not receive every router on the platform. OrgTelegramNotifier sends
        it only that company's own routers, and nothing at all while that
        company is suspended. A chat listed only here is the operator's
        channel and still hears about every device, including a suspended
        company's, so cutting a customer off does not hide the outage from
        the person running the platform.
        """
        claimed = self._company_chat_ids()
        if not claimed:
            return list(chat_ids or [])
        return [c for c in (chat_ids or []) if str(c).strip() not in claimed]

    def _deliver(self, s, text, raise_first) -> bool:
        """Deliver message to all chat IDs. True when at least one accepted it."""
        first_exc = None
        sent_any = False
        for chat_id in s.get("chat_ids", []):
            try:
                send_message(
                    s["bot_token"],
                    chat_id,
                    text,
                    api_base=s.get("api_base", "https://api.telegram.org"),
                    opener=self.opener
                )
                sent_any = True
            except Exception as exc:
                log.warning("telegram send to chat %s failed: %s", chat_id, type(exc).__name__)
                if first_exc is None:
                    first_exc = exc
        if raise_first and first_exc:
            raise first_exc
        return sent_any

    def send(self, alerts):
        """Send these alerts now.

        The follow-up interval does not delay this. A device going down,
        coming back, switching WAN, or raising any other new alert is
        delivered on this call. Alerts that arrive while Telegram is not
        configured are dropped, not kept to send when it is turned on.
        """
        s = self._settings()
        if not s:
            with self._lock:
                self._followups.clear()
            return
        kept = [a for a in alerts if a.severity >= s["min_severity"]]
        if not kept:
            return
        dest = self._platform_chats(s.get("chat_ids"))
        if not dest:
            return
        delivered = dict(s)
        delivered["chat_ids"] = dest
        self._deliver(delivered, format_message(kept), False)

    def check_outage_reminders(self, state, _devices_store=None) -> None:
        """Remind while a device stays unreachable.

        Called from the poll loop, beside the email outage reminder. The
        initial down alert is `send()` and has already gone out; this only
        repeats, at the saved interval, that the site is still offline and
        for how long. Off sends nothing here. A device that is back is
        dropped and not reminded again.

        The clock lives in memory. The first time this process sees an
        outage — including one that was already open at startup, or one
        that was open when Telegram was turned on — the reminder waits one
        full interval. A failed send is not marked, so the next poll tries
        again instead of skipping the whole interval.
        """
        s = self._settings()
        if not s:
            with self._lock:
                self._followups.clear()
            return
        interval = frequency_seconds(s.get("frequency"))
        if interval <= 0:
            with self._lock:
                self._followups.clear()
            return
        dest = self._platform_chats(s.get("chat_ids"))
        if not dest:
            # No operator chat. Company chats are reminded by
            # OrgTelegramNotifier, on that company's own clock. Clearing
            # here means adding an operator chat later does not dump a
            # reminder in that same moment.
            with self._lock:
                self._followups.clear()
            return
        s = dict(s)
        s["chat_ids"] = dest
        from .org_email import offline_devices
        data = _state_data(state)
        now = self._now()
        names = list((data.get("devices") or {}).keys())
        offline = offline_devices(names, data, now)
        with self._lock:
            due = self._followups.due(offline, interval, now)
        if not due:
            return
        if self._deliver(s, render_followup(due, interval), False):
            with self._lock:
                self._followups.mark_sent([d["name"] for d in due], now)
            log.info("telegram follow-up: %d site(s) still down", len(due))

    def send_test(self):
        """Send test message. Not a follow-up, and not delayed."""
        s = self._settings()
        if not s:
            raise RuntimeError("Telegram is not set up")
        self._deliver(s, "Easy MikroTik test: Telegram alerts are working.", True)
