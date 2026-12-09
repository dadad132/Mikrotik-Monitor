"""
NAT Module for Mikrotik Monitor Telegram Bot
Handles NAT rule listing, reordering, and management
"""

from __future__ import annotations
from html import escape
from .api import PlanRefused
from .plan import Operation, Plan

NAT = ("ip", "firewall", "nat")

def _t(v) -> str:
    """Convert value to string, handling None and booleans."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "yes" if v else "no"
    return str(v)

def _on(v) -> bool:
    """Check if value is truthy, handling string representations."""
    return v is True or str(v).lower() in ("true", "yes")

def rule_text(r) -> str:
    """Generate display text for a NAT rule."""
    parts = [_t(r.get("chain")), _t(r.get("action"))]
    for k in ("protocol", "src-address", "dst-address", "dst-port",
              "in-interface", "out-interface"):
        if (val := r.get(k)) not in (None, ""):
            parts.append(f"{k}={_t(val)}")
    to_addrs, to_ports = r.get("to-addresses"), r.get("to-ports")
    if to_addrs or to_ports:
        tgt = "→ " + _NoneToEmpty(to_addrs)
        if to_ports not in (None, ""):
            tgt += ":" + _NoneToEmpty(to_ports)
        parts.append(tgt)
    text = " ".join(p for p in parts if p)
    if _on(r.get("disabled")):
        text += " [disabled]"
    if comment := r.get("comment"):
        text += " — " + _t(comment)
    return text

def _NoneToEmpty(val):
    """Convert None to empty string."""
    return str(val) if val is not None else ""

def read(pusher, cfg):
    """Fetch current NAT rules from the router."""
    return list(pusher.api.fetch(NAT))

def summary(current, cfg):
    """Generate summary text for NAT rules."""
    if not current:
        return ["No NAT rules on this router."]
    return [f"#{i+1} {rule_text(r)}" for i, r in enumerate(current)]

def ids_hash(current) -> str:
    """Generate hash of rule IDs for validation."""
    return ",".join(str(r.get(".id")) for r in current)

def form(current, cfg):
    """Generate form structure for NAT rule ordering."""
    byid = {str(r.get(".id")): r for r in current}
    return [{
        "type": "order",
        "name": "nat",
        "label": "NAT rules (top runs first)",
        "hint": "Use Up/Down, then preview. Dynamic rules are made by RouterOS and cannot be moved.",
        "rows": [{
            "id": str(r.get(".id")),
            "text": rule_text(r),
            "fixed": _on(r.get("dynamic"))
        } for r in current],
        "ids_hash": ids_hash(current)
    }]

def reorder_ops(current_ids, wanted_ids) -> list[tuple]:
    """Generate operations to reorder NAT rules."""
    cur = list(current_ids)
    pairs = []
    for i, want in enumerate(wanted_ids):
        if cur[i] != want:
            pairs.append((want, cur[i]))
            cur.remove(want)
            cur.insert(i, want)
    return pairs

def plan(pusher, cfg, flat, multi):
    """Generate plan to reorder NAT rules."""
    current = read(pusher, cfg)
    byid = {str(r.get(".id")): r for r in current}
    if (flat.get("nat_ids_hash") or "") != ids_hash(current):
        raise PlanRefused("The NAT rules changed on the router since this page loaded. Reload the tab and try again.")
    movable = [str(r.get(".id")) for r in current if not _on(r.get("dynamic"))]
    wanted = [i for i in (multi.get("nat__id") or []) if i in movable]
    if sorted(wanted) != sorted(movable) or len(set(wanted)) != len(wanted):
        raise PlanRefused("The NAT list sent does not match the router. Reload the tab.")
    ops = [
        Operation(
            "run",
            NAT,
            {"_cmd": "move", "numbers": m, "destination": d},
            desc=f"move NAT rule '{rule_text(byid[m])}' above '{rule_text(byid[d])}'"
        )
        for m, d in reorder_ops(movable, wanted)
    ]
    return Plan(cfg.name, ops, summary="reorder NAT rules" if ops else "NAT order unchanged")

def render_order_field(desc) -> str:
    """Generate HTML for the NAT rule ordering form field."""
    e = lambda s: escape(str(s), quote=True)
    name = desc["name"]
    html = (
        f'<div class="f full"><label class="f">{e(desc.get("label", ""))}</label>'
        f'<input type="hidden" name="{name}_ids_hash" value="{e(desc.get("ids_hash", ""))}">'
        '<table class="rowtbl"><tbody>'
    )
    for r in desc["rows"]:
        html += (
            f'<tr><td>'
            f'<input type="hidden" name="{name}__id" value="{e(r["id"])}">'
            f'{e(r["text"])}'
            '</td><td style="white-space:nowrap">'
        )
        if r.get("fixed"):
            html += f'<span class="muted">dynamic</span>'
        else:
            html += (
                '<button type="button" class="btn ghost" '
                'onclick="var r=this.closest(\'tr\'),p=r.previousElementSibling;if(p)r.parentNode.insertBefore(r,p)">Up</button>'
                '<button type="button" class="btn ghost" '
                'onclick="var r=this.closest(\'tr\'),n=r.nextElementSibling;if(n)r.parentNode.insertBefore(n,r)">Down</button>'
            )
        html += '</td></tr>'
    html += '</tbody></table>'
    if desc.get("hint"):
        html += f'<div class="muted" style="font-size:12px">{e(desc["hint"])}</div>'
    html += '</div>'
    return html

FEATURE = {
    "title": "NAT",
    "write": True,
    "read": read,
    "summary": summary,
    "form": form,
    "plan": plan
}
