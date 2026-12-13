"""Platform admin: Telegram alert settings (box, save, test).

Settings live in the platform settings DB (key "telegram", sealed at rest) and
win over the telegram: block in config.yaml.
"""
from __future__ import annotations

from html import escape

from .notify.telegram import (FREQUENCIES, TelegramNotifier, _ids,
                              effective_telegram, frequency_seconds)

SEVERITIES = ("INFO", "WARNING", "CRITICAL")


def esc(s) -> str:
    return escape(str(s), quote=True)


def frequency_controls(current, csrf: str, action: str) -> str:
    """One-click frequency buttons. The active choice is filled in.

    A separate form from the token/chat-id save, so picking a frequency does
    not resubmit those fields. `action` is the form's POST path.
    """
    cur = frequency_seconds(current)
    buttons = []
    for seconds, label in FREQUENCIES:
        on = seconds == cur
        style = (
            "background:var(--accent-fill,#1d4ed8);color:#fff;"
            "border:1px solid var(--accent-fill,#1d4ed8);font-weight:700"
            if on else
            "background:var(--surface,#fff);color:var(--text,#1e293b);"
            "border:1px solid var(--border,#cbd5e1);font-weight:600")
        buttons.append(
            f'<button type="submit" name="frequency" value="{seconds}" '
            f'aria-pressed="{"true" if on else "false"}" '
            f'style="{style};padding:6px 10px;border-radius:7px;'
            f'cursor:pointer;font:inherit;font-size:13px">{esc(label)}</button>')
    if action == "/account/telegram":
        which = '<input type="hidden" name="action" value="frequency">'
    else:
        which = '<input type="hidden" name="set_frequency" value="1">'
    return (
        f'<form method="POST" action="{esc(action)}" style="margin:0 0 14px">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'{which}'
        f'<div style="margin:0 0 6px;font-weight:600">How often</div>'
        f'<p class="muted" style="margin:0 0 8px">The highlighted choice is '
        f'active. Click another to switch. Instant sends each new alert as it '
        f'happens. The others collect new alerts and send them together, at '
        f'most once per period. Alerts already sent are not sent again, and '
        f'ones from before Telegram was turned on are not sent either.</p>'
        f'<div style="display:flex;flex-wrap:wrap;gap:6px">{"".join(buttons)}'
        f'</div></form>')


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
        frequency_controls(t.get("frequency"), csrf, "/superadmin/telegram") +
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
    if flat.get("set_frequency") == "1":
        from .notify.telegram import frequency_choice
        choice = frequency_choice(flat.get("frequency"))
        if choice is None:
            return "Choose one of the listed frequencies."
        old["frequency"] = choice[0]
        auth.set_setting("telegram", old)
        return f"Telegram alerts will be sent: {choice[1]}."
    token = (flat.get("bot_token") or "").strip() or old.get("bot_token", "")
    sev = (flat.get("min_severity") or "WARNING").upper()
    auth.set_setting("telegram", {
        "bot_token": token,
        "chat_ids": _ids(flat.get("chat_ids")),
        "min_severity": sev if sev in SEVERITIES else "WARNING",
        "enabled": flat.get("enabled") == "1",
        "frequency": frequency_seconds(old.get("frequency"))})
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
