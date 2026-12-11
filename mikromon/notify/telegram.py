"""
Telegram alerts via Bot API sendMessage; settings from Platform admin (auth.db key "telegram") win over the telegram: block in config.yaml.
"""
from __future__ import annotations
import json
import logging
import re
import urllib.request
from dataclasses import dataclass
from ..alert import Severity
from .base import Notifier
log = logging.getLogger(__name__)

@dataclass
class TelegramConfig:
    bot_token: str
    chat_ids: list
    min_severity: Severity = Severity.WARNING
    api_base: str = "https://api.telegram.org"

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
    return TelegramConfig(bot_token=token, chat_ids=ids, min_severity=min_severity)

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
                "api_base": "https://api.telegram.org"
            }
        return None
    if fallback is not None and fallback.bot_token and fallback.chat_ids:
        return {
            "bot_token": fallback.bot_token,
            "chat_ids": fallback.chat_ids,
            "min_severity": fallback.min_severity,
            "api_base": fallback.api_base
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

    def __init__(self, fallback=None, auth_db=None, settings=None, opener=None):
        self.fallback = fallback
        self.auth_db = auth_db
        self._fixed = settings
        self.opener = opener

    def _settings(self):
        """Get effective Telegram settings."""
        if self._fixed is not None:
            f = dict(self._fixed)
            if not f.get("bot_token") or not f.get("chat_ids"):
                return None
            f["min_severity"] = Severity.parse(f.get("min_severity") or "WARNING", Severity.WARNING)
            f.setdefault("api_base", "https://api.telegram.org")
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

    def _deliver(self, s, text, raise_first):
        """Deliver message to all chat IDs."""
        first_exc = None
        for chat_id in s.get("chat_ids", []):
            try:
                send_message(
                    s["bot_token"],
                    chat_id,
                    text,
                    api_base=s.get("api_base", "https://api.telegram.org"),
                    opener=self.opener
                )
            except Exception as exc:
                log.warning("telegram send to chat %s failed: %s", chat_id, type(exc).__name__)
                if first_exc is None:
                    first_exc = exc
        if raise_first and first_exc:
            raise first_exc

    def send(self, alerts):
        """Send alerts via Telegram."""
        s = self._settings()
        if not s:
            return
        kept = [a for a in alerts if a.severity >= s["min_severity"]]
        if not kept:
            return
        self._deliver(s, format_message(kept), False)

    def send_test(self):
        """Send test message."""
        s = self._settings()
        if not s:
            raise RuntimeError("Telegram is not set up")
        self._deliver(s, "Easy MikroTik test: Telegram alerts are working.", True)
