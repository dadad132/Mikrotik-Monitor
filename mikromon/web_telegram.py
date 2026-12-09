"""Platform admin: Telegram alert settings (box, save, test).

Settings live in the platform settings DB (key "telegram", sealed at rest) and
win over the telegram: block in config.yaml.
"""
from __future__ import annotations

from html import escape

from .notify.telegram import TelegramNotifier, _ids, effective_telegram

SEVERITIES = ("INFO", "WARNING", "CRITICAL")


def esc(s) -> str:
    return escape(str(s), quote=True)


def settings_box(tg, csrf, source="") -> str:
    t = tg if isinstance(tg, dict) else {}
    cur = str(t.get("min_severity") or "WARNING").upper()
    opts = "".join(
        f'<option value="{s}"' + (" selected" if s == cur else "") + f">{s}</option>"
        for s in SEVERITIES)
    checked = "" if t.get("enabled") is False else " checked"
    ph = "•••••• (saved)" if t.get("bot_token") else "123456:ABC-DEF…"
    ids = esc(", ".join(_ids(t.get("chat_ids"))))
    c = esc(csrf)
    src = ('<p class="muted">Currently using the telegram: settings from '
           'config.yaml.</p>' if source == "config" else "")
    clear = (f'<form method="POST" action="/superadmin/telegram" '
             f'style="display:inline"><input type="hidden" name="csrf" value="{c}">'
             f'<input type="hidden" name="clear" value="1">'
             f'<button class="btn ghost" type="submit">Clear</button></form>'
             if t.get("bot_token") else "")
    return (
        '<div class="box"><h2>Telegram alerts</h2>'
        '<p class="muted">Send router-down and failover alerts to Telegram. '
        'Create a bot with @BotFather, send it one message, then enter its '
        'token and your chat id. Leave empty to use the telegram: block in '
        'config.yaml.</p>' + src +
        '<form method="POST" action="/superadmin/telegram">'
        f'<input type="hidden" name="csrf" value="{c}">'
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,'
        'minmax(220px,1fr));gap:10px">'
        '<label>Bot token<br><input name="bot_token" type="password" value="" '
        f'autocomplete="off" placeholder="{esc(ph)}" style="width:100%"></label>'
        f'<label>Chat id(s)<br><input name="chat_ids" value="{ids}" '
        'style="width:100%"></label>'
        f'<label>Minimum severity<br><select name="min_severity">{opts}</select>'
        '</label></div>'
        '<div style="margin:10px 0"><label class="chk"><input type="checkbox" '
        f'name="enabled" value="1"{checked}> Enabled</label></div>'
        '<button class="btn" type="submit">Save Telegram settings</button>'
        '</form>'
        '<div style="margin-top:10px;display:flex;gap:8px">'
        '<form method="POST" action="/superadmin/telegram-test">'
        f'<input type="hidden" name="csrf" value="{c}">'
        '<button class="btn ghost" type="submit">Send test message</button>'
        '</form>' + clear + '</div></div>')


def save_from_form(auth, flat) -> str:
    if flat.get("clear") == "1":
        auth.set_setting("telegram", {})
        return "Telegram settings cleared."
    old = auth.get_setting("telegram")
    old = old if isinstance(old, dict) else {}
    token = (flat.get("bot_token") or "").strip() or old.get("bot_token", "")
    sev = (flat.get("min_severity") or "WARNING").upper()
    auth.set_setting("telegram", {
        "bot_token": token,
        "chat_ids": _ids(flat.get("chat_ids")),
        "min_severity": sev if sev in SEVERITIES else "WARNING",
        "enabled": flat.get("enabled") == "1"})
    return "Telegram settings saved."


def send_test(auth, fallback, opener=None):
    s = effective_telegram(auth, fallback)
    if not s:
        return False, ("Telegram is not set up yet: save a bot token and "
                       "chat id first.")
    try:
        TelegramNotifier(settings=s, opener=opener).send_test()
        return True, "Telegram test message sent."
    except Exception as exc:  # noqa: BLE001
        msg = f"Telegram test failed: {type(exc).__name__}: {str(exc)[:200]}"
        return False, msg.replace(s["bot_token"], "***")


def source(auth, fallback) -> str:
    d = auth.get_setting("telegram") if auth is not None else None
    has_db = isinstance(d, dict) and bool(d.get("bot_token"))
    return "config" if fallback is not None and not has_db else ""
