"""Org Settings: connect Telegram alerts through the platform bot.

The bot token stays in Platform admin. An organisation gets a deep link
(t.me/<bot>?start=<one-time code>), a button that reads getUpdates and saves
the chat that used the code, a box for pasting chat ids by hand, an Enabled
switch, and a test send. Nothing here prints or logs the token.
"""
from __future__ import annotations

import logging
import secrets
import time
from html import escape

from .notify.telegram import (
    acknowledge_updates, bot_username, platform_bot_token, recent_updates)
from .notify.telegram_prefs import (preference_controls, prefs_from_form,
                                    prefs_saved_text)
from .web_telegram import frequency_controls

log = logging.getLogger(__name__)

# Long enough to open Telegram and tap Start, short enough that a leaked
# link cannot be claimed days later.
CONNECT_TTL = 15 * 60
_USERNAME_TTL = 3600
_username_cache: dict = {}


def esc(s) -> str:
    return escape(str(s), quote=True)


def _cache_get(token: str):
    hit = _username_cache.get(token)
    if not hit:
        return None
    name, at = hit
    if time.time() - at > _USERNAME_TTL:
        return None
    return name


def bot_username_cached(token: str, opener=None) -> str:
    """getMe, remembered for an hour so the Settings page is not a Telegram
    call on every refresh. A failed lookup is not cached."""
    if not token:
        return ""
    cached = _cache_get(token)
    if cached:
        return cached
    try:
        name = bot_username(token, opener=opener)
    except Exception as exc:  # noqa: BLE001
        log.warning("telegram getMe failed: %s", type(exc).__name__)
        return ""
    if name:
        _username_cache[token] = (name, time.time())
    return name


def new_connect_code(auth, org_id: int, now=None) -> str:
    """Mint a one-time /start code and store it on the org."""
    now = time.time() if now is None else now
    code = secrets.token_urlsafe(9)
    auth.set_org_telegram(org_id, connect={"code": code,
                                           "expires": now + CONNECT_TTL})
    return code


def deep_link(username: str, code: str) -> str:
    return f"https://t.me/{username}?start={code}"


def _start_codes(message: dict) -> list:
    """The /start payload of a private message, if it has one."""
    text = str((message or {}).get("text") or "").strip()
    parts = text.split(None, 1)
    if len(parts) == 2 and parts[0].split("@", 1)[0].lower() == "/start":
        return [parts[1].strip()]
    return []


def _chat_of(message: dict) -> str:
    chat = (message or {}).get("chat") or {}
    cid = chat.get("id")
    return "" if cid is None else str(cid).strip()


def check_connection(auth, org_id: int, fallback=None, opener=None,
                     now=None) -> tuple:
    """Look for this org's /start code in getUpdates and save that chat.

    Returns (ok, message). The code is single use: the first org whose check
    sees it wins, and the update is acknowledged so a second org cannot
    claim the same tap. The chat itself is exclusive too: saving it here
    removes it from every other company.
    """
    now = time.time() if now is None else now
    token = platform_bot_token(auth, fallback)
    if not token:
        return False, ("Telegram is not set up on this server yet. "
                       "Ask the platform admin to add the bot under "
                       "Platform.")
    cfg = auth.get_org_telegram(org_id)
    connect = cfg.get("connect") or {}
    code = str(connect.get("code") or "")
    expires = float(connect.get("expires") or 0)
    if not code:
        return False, ("Open the link above first, tap Start in Telegram, "
                       "then check the connection.")
    if expires and expires < now:
        auth.set_org_telegram(org_id, connect=None)
        return False, ("That link has expired. Open a fresh one, tap Start "
                       "in Telegram, and check again.")
    try:
        updates = recent_updates(token, opener=opener)
    except Exception as exc:  # noqa: BLE001
        log.warning("telegram getUpdates failed: %s", type(exc).__name__)
        msg = str(exc).replace(token, "***")
        return False, (f"Could not reach Telegram ({type(exc).__name__}"
                       + (f": {msg[:160]}" if msg else "") + ").")
    match_chat = ""
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        msg = upd.get("message") or {}
        if code in _start_codes(msg):
            match_chat = _chat_of(msg)
            if match_chat:
                break
    if not match_chat:
        _drain_updates(auth, token, updates, now, opener)
        return False, ("No connection yet. Open the link, tap Start in "
                       "Telegram, then check again.")
    ids = list(cfg.get("chat_ids") or [])
    if match_chat not in ids:
        ids.append(match_chat)
    auth.set_org_telegram(org_id, chat_ids=ids, enabled=True, connect=None)
    _drain_updates(auth, token, updates, now, opener)
    return True, f"Connected. Alerts will go to chat {match_chat}."


def _drain_updates(auth, token, updates, now, opener) -> None:
    """Confirm a leading run of updates that no organisation is waiting on.

    Telegram's offset drops every earlier update too, so the run stops at
    the first /start whose code is still live for some other organisation.
    """
    try:
        pending = set(auth.pending_telegram_codes(now))
    except Exception as exc:  # noqa: BLE001
        log.warning("telegram pending codes unreadable: %s",
                    type(exc).__name__)
        return
    ack_upto = None
    for upd in updates:
        if not isinstance(upd, dict) or upd.get("update_id") is None:
            continue
        codes = _start_codes(upd.get("message") or {})
        if any(c in pending for c in codes):
            break
        ack_upto = upd["update_id"]
    if ack_upto is None:
        return
    try:
        acknowledge_updates(token, ack_upto, opener=opener)
    except Exception as exc:  # noqa: BLE001
        log.warning("telegram ack failed: %s", type(exc).__name__)


def save_from_form(auth, org_id: int, flat) -> str:
    """Apply the manual chat-id box and the Enabled switch."""
    from .notify.telegram import _ids
    ids = _ids(flat.get("tg_chat_ids"))
    auth.set_org_telegram(org_id, chat_ids=ids,
                          enabled=flat.get("tg_enabled") == "1")
    if not ids:
        return "Telegram disconnected."
    if flat.get("tg_enabled") == "1":
        return "Telegram alerts saved."
    return "Telegram chat ids saved. Alerts stay off until you enable them."


def save_prefs(auth, org_id: int, flat) -> tuple:
    """Save which Telegram alert types this company wants.

    (ok, message). Does not touch chat ids, the Enabled switch, or the
    follow-up interval. Dashboard monitoring and email are unchanged.
    """
    prefs = prefs_from_form(flat)
    auth.set_org_telegram(org_id, message_types=prefs)
    return True, prefs_saved_text(prefs)


def save_frequency(auth, org_id: int, flat) -> tuple:
    """Set how often this company is reminded while a site stays down.

    (ok, message). Does not touch chat ids or the Enabled switch. The first
    alert is not affected: it is always sent immediately.
    """
    from .notify.telegram import followup_from_form, followup_saved_text
    seconds, err = followup_from_form(flat)
    if err:
        return False, err
    auth.set_org_telegram(org_id, frequency=seconds)
    return True, followup_saved_text(seconds)


def settings_box(auth, org_id: int, csrf: str, fallback=None,
                 opener=None) -> str:
    """The Company-details block. `auth` may be None (renders nothing)."""
    if auth is None or org_id is None:
        return ""
    token = platform_bot_token(auth, fallback)
    cfg = auth.get_org_telegram(org_id)
    ids = esc(", ".join(cfg.get("chat_ids") or []))
    checked = " checked" if cfg.get("enabled") else ""
    c = esc(csrf)
    if not token:
        note = ('<p class="muted" style="margin:0 0 12px;color:'
                'var(--warning-text)">Telegram is not set up on this server '
                'yet. The platform admin adds the bot on the '
                '<b>Platform admin</b> page; once that is done, '
                'connect it here. You do not create your own bot.</p>')
        link = ""
    else:
        note = ('<p class="muted" style="margin:0 0 12px">Uses the Telegram '
                'bot already set up for this server, so you do not create '
                'your own. Alerts go out when a site goes offline, comes '
                'back online, or switches internet line. A chat can be '
                'connected to one company only, and it only hears about '
                'this company\'s routers.</p>')
        username = bot_username_cached(token, opener=opener)
        connect = cfg.get("connect") or {}
        code = str(connect.get("code") or "")
        fresh = bool(code and float(connect.get("expires") or 0) > time.time())
        if username and fresh:
            url = deep_link(username, code)
            link = (
                f'<p style="margin:0 0 6px"><b>1. Open this link and tap '
                f'Start</b></p>'
                f'<p style="margin:0 0 8px"><a href="{esc(url)}">'
                f'{esc(url)}</a></p>'
                f'<p class="muted" style="margin:0 0 10px;font-size:12px">'
                f'The link works for 15 minutes and only once. It opens a '
                f'chat with @{esc(username)}; tap <b>Start</b> there.</p>'
                f'<form method="POST" action="/account/telegram" '
                f'style="margin:0 0 14px">'
                f'<input type="hidden" name="csrf" value="{c}">'
                f'<input type="hidden" name="action" value="check">'
                f'<button class="btn" type="submit">Check connection</button>'
                f'</form>')
        elif username:
            link = (
                f'<form method="POST" action="/account/telegram" '
                f'style="margin:0 0 14px">'
                f'<input type="hidden" name="csrf" value="{c}">'
                f'<input type="hidden" name="action" value="link">'
                f'<button class="btn" type="submit">Get a Telegram link'
                f'</button></form>'
                f'<p class="muted" style="margin:-6px 0 14px;font-size:12px">'
                f'Opens a chat with @{esc(username)}. Tap <b>Start</b>, then '
                f'come back and press <b>Check connection</b>.</p>')
        else:
            link = ('<p class="muted" style="margin:0 0 12px;color:'
                    'var(--warning-text)">The bot is configured, but its '
                    'username could not be looked up just now. Paste a chat '
                    'id below, or try the link again in a moment.</p>')
    return (
        f'<h3 style="margin:20px 0 8px" id="telegram">Telegram alerts</h3>'
        f'{note}{link}'
        f'{frequency_controls(cfg.get("frequency"), csrf, "/account/telegram")}'
        f'{preference_controls(cfg.get("message_types"), csrf, "/account/telegram")}'
        f'<form method="POST" action="/account/telegram">'
        f'<input type="hidden" name="csrf" value="{c}">'
        f'<input type="hidden" name="action" value="save">'
        f'<label class="f full">Chat id(s)'
        f'<span style="color:var(--text-faint);font-size:12px;font-weight:normal;'
        f'margin-left:6px">Filled in by Check connection, or paste one or more '
        f'yourself (comma or space separated). Clear the box and save to '
        f'disconnect.</span>'
        f'<input name="tg_chat_ids" value="{ids}" '
        f'placeholder="-1001234567890" style="width:100%"></label>'
        f'<label class="chk" style="display:block;margin:10px 0">'
        f'<input type="checkbox" name="tg_enabled" value="1"{checked}> '
        f'Enabled</label>'
        f'<button class="btn" type="submit">Save Telegram</button>'
        f'</form>'
        f'<form method="POST" action="/account/telegram" '
        f'style="margin-top:10px">'
        f'<input type="hidden" name="csrf" value="{c}">'
        f'<input type="hidden" name="action" value="test">'
        f'<button class="btn ghost" type="submit">Send test message</button>'
        f'</form>')
