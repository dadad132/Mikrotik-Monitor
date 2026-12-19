"""Which Telegram alert types a company wants to receive.

Every condition key the checks and the engine emit maps to one category.
A missing or empty saved filter means every category is on, so existing
accounts keep the messages they already get. Recovery notices have their
own toggle: turning recoveries off still leaves the original fault alerts
on, and turning a fault type off also drops that type's recoveries.
"""
from __future__ import annotations

from html import escape

# id, label, short help. Order is the order of the checkboxes.
CATEGORIES = (
    ("reachability", "Device offline / unreachable",
     "The router is offline, or many routers dropped at once."),
    ("api_error", "RouterOS API errors",
     "The monitor can reach the router but cannot log in or read it."),
    ("wan", "WAN failover & internet down",
     "Primary line down, backup line down, or no internet at all."),
    ("traffic", "Traffic anomalies / low traffic",
     "WAN throughput far above normal, or a line that has gone quiet."),
    ("security", "Security & login alerts",
     "Failed logins, admin sessions, new or removed logins, config changes."),
    ("resources", "CPU / memory / temperature / resources",
     "High CPU, low RAM or storage, heat, reboots, firmware, save failures."),
    ("interfaces", "Interface down & flapping",
     "A watched port went down, or kept dropping."),
    ("clients", "Client count & new DHCP clients",
     "Unusually many or few devices, or a never-before-seen DHCP client."),
    ("other", "Other alerts",
     "Anything that does not match a category above."),
    ("recovery", "Recovery messages",
     "The all-clear when a problem above has ended."),
)

CATEGORY_IDS = tuple(cid for cid, _label, _help in CATEGORIES)

# Exact keys from the engine and the checks.
_EXACT = {
    "reachability": "reachability",
    "fleet_unreachable": "reachability",
    "api_error": "api_error",
    "wan_failover": "wan",
    "internet_down": "wan",
    "reboot": "resources",
    "version_change": "resources",
    "cpu": "resources",
    "cpu_anomaly": "resources",
    "memory": "resources",
    "memory_anomaly": "resources",
    "storage": "resources",
    "config_unsaveable": "resources",
    "temperature": "resources",
    "client_count": "clients",
    "client_count_low": "clients",
    "login_list_unreadable": "security",
}

# Prefixes, longest first so wan_traffic_low is not swallowed by wan_.
_PREFIXES = (
    ("wan_traffic_low:", "traffic"),
    ("wan_traffic:", "traffic"),
    ("wan_link:", "wan"),
    ("iface_down:", "interfaces"),
    ("iface_flap:", "interfaces"),
    ("dhcp_new:", "clients"),
    ("router_user_gone:", "security"),
    ("router_user:", "security"),
    ("security:", "security"),
)


def category_for(key) -> str:
    """The preference category for an alert key. Unknown keys are 'other'."""
    text = str(key or "")
    hit = _EXACT.get(text)
    if hit:
        return hit
    for prefix, cat in _PREFIXES:
        if text.startswith(prefix):
            return cat
    return "other"


def default_prefs() -> dict:
    """Every category on. Used when nothing has been saved yet."""
    return {cid: True for cid in CATEGORY_IDS}


def normalize_prefs(raw) -> dict:
    """A full {category: bool} map.

    None, missing, or a non-dict means no filter has been saved: all on.
    A saved dict turns a category off only when it is explicitly false.
    Unknown keys in the saved dict are ignored. A category missing from a
    saved dict stays on, so adding a category later does not silence it.
    """
    out = default_prefs()
    if not isinstance(raw, dict) or not raw:
        return out
    for cid in CATEGORY_IDS:
        if cid in raw:
            out[cid] = bool(raw[cid])
    return out


def prefs_from_form(flat) -> dict:
    """Read the preference checkboxes. Unchecked boxes are absent, so off."""
    flat = flat or {}
    return {cid: str(flat.get("tg_pref_" + cid) or "") == "1"
            for cid in CATEGORY_IDS}


def alert_allowed(alert, prefs) -> bool:
    """True when this alert's type, and recovery if it is one, are enabled."""
    prefs = normalize_prefs(prefs)
    if getattr(alert, "recovery", False) and not prefs.get("recovery", True):
        return False
    cat = category_for(getattr(alert, "key", ""))
    return bool(prefs.get(cat, True))


def filter_alerts(alerts, prefs) -> list:
    return [a for a in (alerts or []) if alert_allowed(a, prefs)]


def followups_allowed(prefs) -> bool:
    """Follow-up reminders are 'still offline'. They follow the offline toggle."""
    return bool(normalize_prefs(prefs).get("reachability", True))


def prefs_saved_text(prefs) -> str:
    prefs = normalize_prefs(prefs)
    off = [label for cid, label, _help in CATEGORIES if not prefs.get(cid)]
    if not off:
        return ("Telegram message preferences saved. Every alert type is on.")
    if len(off) == len(CATEGORIES):
        return ("Telegram message preferences saved. Every alert type is off, "
                "so this chat will stay quiet until you turn some back on.")
    return ("Telegram message preferences saved. Not sending: "
            + ", ".join(off) + ".")


def preference_controls(prefs, csrf: str, action: str) -> str:
    """Grouped checkboxes. A separate form so saving chats does not wipe them."""
    prefs = normalize_prefs(prefs)
    c = escape(str(csrf), quote=True)
    if action == "/account/telegram":
        which = '<input type="hidden" name="action" value="prefs">'
    else:
        which = '<input type="hidden" name="set_prefs" value="1">'
    rows = []
    for cid, label, help_text in CATEGORIES:
        checked = " checked" if prefs.get(cid) else ""
        rows.append(
            f'<label class="chk" style="display:block;margin:6px 0">'
            f'<input type="checkbox" name="tg_pref_{escape(cid, quote=True)}" '
            f'value="1"{checked}> '
            f'<b>{escape(label)}</b>'
            f'<span class="muted" style="display:block;margin:2px 0 0 22px;'
            f'font-size:12px;font-weight:normal">{escape(help_text)}</span>'
            f'</label>')
    return (
        f'<form method="POST" action="{escape(action, quote=True)}" '
        f'style="margin:0 0 14px">'
        f'<input type="hidden" name="csrf" value="{c}">'
        f'{which}'
        f'<input type="hidden" name="prefs_saved" value="1">'
        f'<div style="margin:0 0 6px;font-weight:600">Which messages to send'
        f'</div>'
        f'<p class="muted" style="margin:0 0 8px">Choose the Telegram alerts '
        f'this chat should receive. Unchecked types are not sent, including '
        f'their recoveries and, for a site staying offline, the follow-up '
        f'reminders. Dashboard monitoring and email alerts are unchanged. '
        f'Until you save a choice, every type stays on.</p>'
        f'{"".join(rows)}'
        f'<button class="btn" type="submit" style="margin-top:8px">'
        f'Save message preferences</button>'
        f'</form>')
