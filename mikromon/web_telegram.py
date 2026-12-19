"""Platform admin: Telegram alert settings (box, save, test).

Settings live in the platform settings DB (key "telegram", sealed at rest) and
win over the telegram: block in config.yaml.
"""
from __future__ import annotations

from html import escape

from .notify.telegram import (FOLLOWUP_PRESETS, TelegramNotifier, _ids,
                              effective_telegram, followup_custom_fields,
                              followup_every, followup_from_form,
                              followup_saved_text, frequency_seconds)
from .notify.telegram_prefs import (preference_controls, prefs_from_form,
                                    prefs_saved_text)

SEVERITIES = ("INFO", "WARNING", "CRITICAL")


def esc(s) -> str:
    return escape(str(s), quote=True)


def frequency_controls(current, csrf: str, action: str) -> str:
    """Follow-up reminder controls: presets plus a custom time.

    A separate form from the token/chat-id save, so picking a time does not
    resubmit those fields. `action` is the form's POST path. The initial
    alert is not controlled here; the copy says it always goes immediately.
    """
    cur = frequency_seconds(current)
    buttons = []
    for seconds, label in FOLLOWUP_PRESETS:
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
    amount, unit = followup_custom_fields(cur)
    custom_on = cur not in {s for s, _ in FOLLOWUP_PRESETS}
    min_sel = " selected" if unit == "minutes" else ""
    hr_sel = " selected" if unit == "hours" else ""
    custom_style = (
        "margin-top:10px;padding:8px 10px;border-radius:8px;"
        "border:1px solid var(--accent-fill,#1d4ed8);"
        "background:var(--accent-soft,#eff6ff)"
        if custom_on else "margin-top:10px")
    custom_note = (
        f'<p style="margin:0 0 8px"><b>Custom time is active:</b> every '
        f'{esc(followup_every(cur))}.</p>' if custom_on else "")
    if action == "/account/telegram":
        which = '<input type="hidden" name="action" value="frequency">'
    else:
        which = '<input type="hidden" name="set_frequency" value="1">'
    return (
        f'<form method="POST" action="{esc(action)}" style="margin:0 0 14px">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'{which}'
        f'<div style="margin:0 0 6px;font-weight:600">Follow-up reminders</div>'
        f'<p style="margin:0 0 8px">The first alert always goes out '
        f'immediately. This sets how often a reminder is sent while a site '
        f'stays down.</p>'
        f'<p class="muted" style="margin:0 0 8px">A site going down, coming '
        f'back online, switching WAN, or raising a new alert is sent as soon '
        f'as it happens. Nothing here delays that. The buttons below choose '
        f'how often Telegram repeats that the site is still offline, and for '
        f'how long, until it comes back. Off sends only the first alert.</p>'
        f'<div style="display:flex;flex-wrap:wrap;gap:6px">{"".join(buttons)}'
        f'</div>'
        f'<div style="{custom_style}">'
        f'{custom_note}'
        f'<div style="margin:0 0 6px;font-weight:600">Custom time</div>'
        f'<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">'
        f'<input name="followup_amount" value="{esc(amount)}" type="number" '
        f'min="1" max="10080" step="1" inputmode="numeric" '
        f'placeholder="e.g. 45" aria-label="Custom follow-up time" '
        f'style="width:7em">'
        f'<select name="followup_unit" aria-label="Custom follow-up unit">'
        f'<option value="minutes"{min_sel}>minutes</option>'
        f'<option value="hours"{hr_sel}>hours</option></select>'
        f'<button type="submit" name="frequency_custom" value="1" '
        f'aria-pressed="{"true" if custom_on else "false"}" '
        f'style="padding:6px 10px;border-radius:7px;cursor:pointer;'
        f'font:inherit;font-size:13px;font-weight:600;'
        f'background:var(--surface,#fff);color:var(--text,#1e293b);'
        f'border:1px solid var(--border,#cbd5e1)">Save custom time</button>'
        f'</div>'
        f'<p class="muted" style="margin:6px 0 0">At least 1 minute, at most '
        f'7 days. A whole number of minutes or hours.</p>'
        f'</div></form>')


def _owner_org(value):
    """A company id to store, or None. True is not company 1."""
    if isinstance(value, bool) or value is None or value == "":
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def covered_company(auth) -> str:
    """Name of the company the platform Telegram chats cover, or "".

    Empty when that company cannot be determined. The page then says
    nothing is sent, which is also what the notifier does.
    """
    if auth is None:
        return ""
    try:
        org_id = auth.platform_telegram_org()
    except Exception:  # noqa: BLE001
        return ""
    if org_id is None:
        return ""
    org = auth.org(org_id) or {}
    return str(org.get("name") or "")


def _coverage_copy(company: str) -> str:
    """What the platform page says these chats are told about."""
    if company:
        who = esc(company)
        return (
            f"These chats cover <b>{who}</b> only. They are told about "
            f"routers that belong to {who}, and about no one else. "
            f"Routers from another company, and routers with no company, "
            f"are not sent here. If {who} is suspended, nothing is sent. "
            f"A chat id that a company saved under Account is used for "
            f"that company only, even when the same id is also listed here.")
    return (
        "These chats are not sent any router alerts until the company "
        "they cover is known. Save these settings while signed in as the "
        "super admin of that company. If that company cannot be "
        "determined, nothing is sent.")


def settings_box(tg, csrf, source="", company="") -> str:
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
        'config.yaml. ' + _coverage_copy(company) + '</p>' + src +
        frequency_controls(t.get("frequency"), csrf, "/superadmin/telegram") +
        preference_controls(t.get("message_types"), csrf,
                            "/superadmin/telegram") +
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


def save_from_form(auth, flat, org_id=None) -> str:
    """Save the platform Telegram settings.

    ``org_id`` is the company of the super admin who saved them. That
    company is who the chats cover. A later save by a super admin of
    another company records that company instead. A caller that does not
    pass one leaves a company already stored on the row in place.
    """
    if flat.get("clear") == "1":
        auth.set_setting("telegram", {})
        return "Telegram settings cleared."
    old = auth.get_setting("telegram")
    old = old if isinstance(old, dict) else {}
    owner = _owner_org(org_id)
    if owner is None:
        owner = _owner_org(old.get("org_id"))
    if flat.get("set_frequency") == "1":
        seconds, err = followup_from_form(flat)
        if err:
            return err
        old["frequency"] = seconds
        if owner is not None:
            old["org_id"] = owner
        auth.set_setting("telegram", old)
        return followup_saved_text(seconds)
    if flat.get("set_prefs") == "1":
        prefs = prefs_from_form(flat)
        old["message_types"] = prefs
        if owner is not None:
            old["org_id"] = owner
        auth.set_setting("telegram", old)
        return prefs_saved_text(prefs)
    token = (flat.get("bot_token") or "").strip() or old.get("bot_token", "")
    sev = (flat.get("min_severity") or "WARNING").upper()
    saved = {
        "bot_token": token,
        "chat_ids": _ids(flat.get("chat_ids")),
        "min_severity": sev if sev in SEVERITIES else "WARNING",
        "enabled": flat.get("enabled") == "1",
        "frequency": frequency_seconds(old.get("frequency"))}
    if isinstance(old.get("message_types"), dict) and old.get("message_types"):
        saved["message_types"] = old["message_types"]
    if owner is not None:
        saved["org_id"] = owner
    auth.set_setting("telegram", saved)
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
