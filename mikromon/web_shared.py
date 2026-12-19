"""Shared constants, CSS, and lightweight HTML helpers for the web dashboard.

Imported by web.py and web_auth.py so neither needs to duplicate these.
"""
from __future__ import annotations

import html
import json
import re
from itertools import count

esc = html.escape


def confirm_attr(text: str) -> str:
    """`return confirm("...")`, ready to sit inside an onclick or onsubmit
    attribute: f'onsubmit="{confirm_attr(msg)}"'.

    The browser decodes an attribute before it runs it as script, so
    escaping the message for HTML is not enough. "Joe's Shop" came back as
    Joe's, ended the quoted message early, and a handler that does not
    parse never runs -- the button did its job WITHOUT asking. The
    server-backup Restore button ("every company's current data") did
    exactly that. A JSON string is valid script whatever the text, and
    escaping it once more keeps it inside the attribute.
    """
    return f"return confirm({esc(json.dumps(text))})"

_MULTIPART_BOUNDARY_RE = re.compile(r'boundary="?([^";]+)"?')
_MULTIPART_NAME_RE = re.compile(r'name="([^"]*)"')


def parse_multipart_form(content_type: str, body: bytes) -> dict:
    """Minimal multipart/form-data parser: returns {field_name: bytes}.

    Only what's needed for a small admin form (a CSRF token + one uploaded
    file) — not a general MIME parser. Returns {} if `content_type` isn't
    multipart/form-data or has no boundary."""
    m = _MULTIPART_BOUNDARY_RE.search(content_type or "")
    if not m:
        return {}
    boundary = ("--" + m.group(1)).encode()
    fields: dict = {}
    for part in body.split(boundary)[1:-1]:
        part = part.strip(b"\r\n")
        if not part:
            continue
        header_blob, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        name_m = _MULTIPART_NAME_RE.search(header_blob.decode("latin-1"))
        if not name_m:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        fields[name_m.group(1)] = content
    return fields

_BRAND = "easymikrotik"

# Safe mode: how long after a change the router checks it can still reach the
# hub, and the server then checks it can still log in. A broken tunnel shows
# within seconds -- WireGuard notices on its next keepalive -- so a minute is
# enough to see it and short enough that a site cut off by a bad change is
# back on its old settings in a couple of minutes. Must match
# push/safemode.py's CHECK_SECONDS (a test holds them together).
_SAFE_CHECK_SECONDS = 60

_PAGE_CSS = """
 *{box-sizing:border-box}
 body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:var(--bg);
   color:var(--text)}
 a{color:var(--accent);text-decoration:none}
 /* Links in running text: the colour says "link", the underline comes on
    hover. An underline on every router name and "back" link made pages look
    unfinished. Anything with a class (buttons, nav, tabs) styles itself. */
 a:not([class]):hover{text-decoration:underline;text-underline-offset:2px}
 h1{font-size:22px;margin:0 0 16px}
 /* A sub-heading inside a card. Left at the browser's size it came out
    bigger than the card's own title above it. */
 h3{font-size:15px}
 /* device card grid */
 .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));
   gap:16px;padding:18px 20px}
 .card{background:var(--surface);border-radius:10px;padding:14px 18px;
   box-shadow:var(--shadow);border-left:4px solid var(--success)}
 .card h2{font-size:16px;margin:0 0 10px;display:flex;align-items:center;gap:8px}
 .card.warn{border-left-color:var(--warning)}.card.crit{border-left-color:var(--danger)}
 .dot{width:11px;height:11px;border-radius:50%;display:inline-block}
 .state{margin-left:auto;font-size:11px;color:var(--text-faint);font-weight:600}
 /* NOC summary bar */
 .noc{display:grid;grid-template-columns:repeat(auto-fit,minmax(132px,1fr));
   gap:12px;padding:18px 20px 0}
 .tile{background:var(--surface);border-radius:10px;padding:12px 14px;
   box-shadow:var(--shadow);border-top:3px solid var(--text-faint);cursor:default}
 .tile.click{cursor:pointer}.tile.click:hover{box-shadow:var(--shadow-md)}
 .tile .num{font-size:28px;font-weight:700;line-height:1}
 .tile .lbl{font-size:11px;color:var(--text-faint);text-transform:uppercase;
   letter-spacing:.04em;margin-top:6px}
 .tile.green{border-top-color:var(--success)}.tile.green .num{color:var(--success-text)}
 .tile.red{border-top-color:var(--danger)}.tile.red .num{color:var(--danger-text)}
 .tile.amber{border-top-color:var(--warning)}.tile.amber .num{color:var(--warning-text)}
 .tile.planned{border-top-color:var(--border)}
 .tile.planned .num{color:var(--text-faint);font-size:20px}
 .tile.planned .lbl::after{content:" · soon";color:var(--text-faint)}
 /* filter / search bar */
 .fbar{display:flex;gap:8px;align-items:center;padding:16px 20px 0;flex-wrap:wrap}
 .fbar input{flex:1;min-width:200px}
 .fbtn{background:var(--surface-2);border:0;padding:7px 13px;border-radius:7px;
   cursor:pointer;font-size:13px;color:var(--text)}
 .fbtn:hover{background:var(--border)}
 .fbtn.on{background:var(--accent-fill);color:#fff}
 .muted{color:var(--text-faint);font-size:12px}
 /* tables */
 table{width:100%;border-collapse:collapse;font-size:13px}
 th{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--text-faint);
   border-bottom:2px solid var(--border)}
 td,th{padding:8px 8px;border-bottom:1px solid var(--border);text-align:left;
   vertical-align:middle}
 tr:last-child td{border-bottom:0}
 .probs{margin-top:8px;color:var(--danger-text);font-size:13px}.probs ul{margin:4px 0 0 18px}
 .ok{margin-top:8px;color:var(--success-text);font-size:13px}
 /* layout + forms */
 .wrap{max-width:960px;margin:26px auto;padding:0 20px}
 .box{background:var(--surface);border-radius:10px;padding:20px;margin:16px 0;
   box-shadow:var(--shadow)}
 .box h2{font-size:16px;margin:0 0 14px}
 form.inline{display:inline}
 /* font-weight is reset after `inherit`: a field inside a bold caption took
    the caption's weight, so its value and placeholder rendered bold. */
 input,select,textarea{font:inherit;font-weight:400;font-size:14px;
   padding:7px 9px;border:1px solid var(--border);border-radius:7px;
   background:var(--surface);color:var(--text)}
 input:focus,select:focus,textarea:focus{outline:2px solid var(--accent-soft);
   border-color:var(--accent)}
 input::placeholder,textarea::placeholder{color:var(--text-faint)}
 /* A field's caption reads the same whichever way the form was written --
    "Name<br><input>" in a label or a paragraph matches .fields label.f, where
    it used to be body-size text on some pages and small caps-weight on
    others. Tick-boxes and switches keep their own look. */
 label:has(>input:not([type=checkbox]):not([type=radio]):not([type=hidden])),
 label:has(>select),label:has(>textarea),
 p:has(>br+input:not([type=checkbox]):not([type=radio])){font-size:12.5px;
   font-weight:600;color:var(--text-muted);line-height:1.6}
 /* A button element with no class drew as the browser's grey default --
    "Save" on the pay-link box, among others. */
 button:not([class]){font:inherit;font-size:13px;font-weight:600;cursor:pointer;
   padding:7px 13px;border-radius:7px;border:1px solid var(--border);
   background:var(--surface-2);color:var(--text)}
 button:not([class]):hover{border-color:var(--accent)}
 .fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));
   gap:14px 16px}
 .fields label.f{display:block;font-size:12px;color:var(--text-muted);font-weight:600;
   margin-bottom:4px}
 .fields .f input:not([type=checkbox]):not([type=radio]),
 .fields .f select{width:100%}
 .full{grid-column:1/-1}
 .chkrow{display:flex;flex-wrap:wrap;gap:8px 18px;align-items:center;
   min-height:38px}
 .chips{display:flex;flex-wrap:wrap;gap:6px;margin:2px 0}
 .chips label{background:var(--surface-2);border:1px solid var(--border);
   border-radius:999px;padding:4px 11px;font-size:12px;cursor:pointer;user-select:none}
 .chips label:hover{background:var(--border)}
 .chips input{margin:0 5px 0 0;vertical-align:middle}
 .chk{display:inline-flex;align-items:center;gap:6px;margin-right:12px;font-size:13px}
 input.switch{appearance:none;-webkit-appearance:none;width:38px;height:20px;
   background:var(--danger);border-radius:999px;position:relative;cursor:pointer;
   vertical-align:middle;transition:.15s;flex:none}
 input.switch:checked{background:var(--success)}
 input.switch::after{content:"";position:absolute;top:2px;left:2px;width:16px;
   height:16px;background:#fff;border-radius:50%;transition:.15s}
 input.switch:checked::after{left:20px}
 .chk:has(.switch){display:inline-flex;align-items:center;gap:8px}
 .wanrow{display:flex;gap:8px;align-items:center;margin-bottom:7px}
 .wanrow .prio{width:24px;height:24px;border-radius:50%;background:var(--accent-fill);
   color:#fff;display:flex;align-items:center;justify-content:center;font-size:12px;
   font-weight:700;flex-shrink:0}
 .wanrow input{flex:1;min-width:90px}
 .wanrow .wandel{padding:4px 10px;line-height:1}
 .rowtbl{width:100%;margin-top:6px}
 .rowtbl th{font-size:11px;color:var(--text-faint);text-transform:uppercase;
   letter-spacing:.03em;padding:4px 6px;border-bottom:1px solid var(--border)}
 .rowtbl td{padding:4px 6px;border-bottom:1px solid var(--border)}
 .rowtbl input{padding:6px 8px}
 .btn{background:var(--accent-fill);color:#fff;border:0;padding:8px 15px;border-radius:7px;
   cursor:pointer;font:inherit;font-weight:600;text-decoration:none;
   display:inline-block}.btn:hover{background:var(--accent-fill-hover)}
 .btn:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid
   var(--accent);outline-offset:2px}
 /* Destructive, but not the loudest thing on the page: a solid red Delete on
    every row out-shouted the rows themselves. It turns solid on hover, and
    every one of them still asks before it does anything. */
 .btn.red{background:var(--danger-bg);color:var(--danger-text)}
 .btn.red:hover{background:var(--danger);color:#fff}
 .btn.ghost{background:var(--surface-2);color:var(--text)}
 .btn.ghost:hover{background:var(--border)}
 .actions{display:flex;gap:8px;align-items:center}
 .pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;
   font-weight:700;text-transform:uppercase;letter-spacing:.03em}
 .pill.owner{background:#ede9fe;color:#6d28d9}.pill.member{background:#e0f2fe;color:#0369a1}
 @media (prefers-color-scheme:dark){
   :root:not([data-theme="light"]) .pill.owner{background:#3b1f6b;color:#c4b5fd}
   :root:not([data-theme="light"]) .pill.member{background:#0c3a52;color:#7dd3fc}
 }
 :root[data-theme="dark"] .pill.owner{background:#3b1f6b;color:#c4b5fd}
 :root[data-theme="dark"] .pill.member{background:#0c3a52;color:#7dd3fc}
 /* NOC charts */
 .charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));
   gap:14px;padding:14px 20px 0}
 .chart{background:var(--surface);border-radius:10px;padding:14px;box-shadow:var(--shadow);
   display:flex;flex-direction:column;align-items:center}
 .chart.wide{align-items:stretch}
 .chart .ct{font-size:12px;font-weight:700;color:var(--text-muted);text-transform:uppercase;
   letter-spacing:.04em;margin-bottom:8px;align-self:flex-start}
 .legend{margin-top:8px;width:100%}
 .lg{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--text-muted);
   margin:2px 0}
 .sw{width:10px;height:10px;border-radius:2px;display:inline-block}
 .lg b{margin-left:auto;color:var(--text)}
 .vlist{display:flex;flex-direction:column;gap:8px}
 .vrow{display:flex;align-items:center;gap:10px;font-size:13px}
 .vlabel{width:150px;flex-shrink:0}
 .vbar{flex:1;height:10px;background:var(--border);border-radius:6px;overflow:hidden}
 .vbar i{display:block;height:100%}
 .vn{width:24px;text-align:right;font-weight:700}
 .up{background:var(--warning-bg);color:var(--warning-text);font-size:10px;font-weight:700;
   padding:1px 6px;border-radius:999px;text-transform:uppercase}
 /* gauges + device overview */
 .gauge{margin:8px 0}
 .gl{display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px}
 .gl span{font-weight:700}
 .gbar{height:12px;background:var(--border);border-radius:7px;overflow:hidden}
 .gbar i{display:block;height:100%}
 .factgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
   gap:12px}
 .fact .k{font-size:11px;color:var(--text-faint);text-transform:uppercase;
   letter-spacing:.03em}
 .fact .val{font-size:15px;font-weight:600;margin-top:2px;color:var(--text)}
 .tabs{display:flex;gap:4px;flex-wrap:wrap;border-bottom:2px solid var(--border);
   margin-bottom:16px}
 .tabs a{padding:8px 13px;font-size:14px;color:var(--text-muted);text-decoration:none;
   border-bottom:2px solid transparent;margin-bottom:-2px}
 .tabs a.on{color:var(--accent);border-bottom-color:var(--accent);font-weight:600}
 .tabs a.soon{color:var(--text-faint);cursor:not-allowed}
 .tabs a.soon::after{content:" · soon";font-size:10px}
 /* The "?" that replaced the grey blurb under every tab. Pushed to the far
    right so it never competes with the tab you came to click, but always in
    the same place, so it becomes muscle memory rather than something to hunt
    for. */
 .tabs a.helpbtn{margin-left:auto;align-self:center;width:26px;height:26px;
   padding:0;margin-bottom:4px;border:1.5px solid var(--text-faint);
   border-radius:50%;color:var(--text-faint);font-size:13px;font-weight:700;
   line-height:1;display:inline-flex;align-items:center;justify-content:center;
   border-bottom-color:var(--text-faint);flex:none}
 .tabs a.helpbtn:hover{color:var(--accent);border-color:var(--accent);
   background:var(--accent-soft)}
 /* Same affordance, next to a box heading instead of on the tab bar. */
 .helpdot{width:24px;height:24px;flex:none;border:1.5px solid var(--text-faint);
   border-radius:50%;color:var(--text-faint);font-size:12px;font-weight:700;
   line-height:1;display:inline-flex;align-items:center;justify-content:center;
   text-decoration:none;vertical-align:middle}
 .helpdot:hover{color:var(--accent);border-color:var(--accent);
   background:var(--accent-soft)}
 /* Result banners. Sized to be seen: the previous one-line version was read
    past, and someone who cannot tell whether their click worked clicks
    again. */
 .flash{display:flex;align-items:flex-start;gap:10px;margin:0 0 16px;
   padding:13px 16px;border-radius:8px;font-size:14.5px;line-height:1.5;
   border:1px solid transparent}
 .flash-i{flex:none;font-weight:700;line-height:1.35}
 /* First-visit explainer. A panel, not a modal: it must not stand between a
    person and the work they came to do. */
 .tipcard{border-left:4px solid var(--accent);background:var(--accent-soft)}
 .tiphead{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
 .tipbadge{font-size:10.5px;font-weight:700;text-transform:uppercase;
   letter-spacing:.09em;color:#fff;background:var(--accent-fill);
   padding:3px 8px;border-radius:20px}
 .flash.ok{background:#dcfce7;border-color:#86efac;color:#14532d}
 .flash.bad{background:#fee2e2;border-color:#fca5a5;color:#7f1d1d}
 @media (prefers-color-scheme:dark){
   :root:not([data-theme="light"]) .flash.ok{background:#052e16;
     border-color:#166534;color:#bbf7d0}
   :root:not([data-theme="light"]) .flash.bad{background:#3a0d0d;
     border-color:#991b1b;color:#fecaca}
 }
 :root[data-theme="dark"] .flash.ok{background:#052e16;border-color:#166534;
   color:#bbf7d0}
 :root[data-theme="dark"] .flash.bad{background:#3a0d0d;border-color:#991b1b;
   color:#fecaca}
 /* Guide: figures, numbered steps, and the warnings that stayed on the tabs
    when the explanatory grey text moved into the guide. */
 .gfig{margin:16px 0;padding:14px;background:var(--surface-2);
   border:1px solid var(--border);border-radius:10px}
 .gfig svg{display:block;width:100%;height:auto;max-width:660px;margin:0 auto}
 .gfig figcaption{font-size:12px;color:var(--text-faint);text-align:center;
   margin:10px auto 0;max-width:560px;line-height:1.5}
 .gsteps{counter-reset:gstep;list-style:none;padding:0;margin:12px 0}
 .gsteps li{position:relative;padding-left:34px;margin-bottom:11px}
 .gsteps li::before{counter-increment:gstep;content:counter(gstep);
   position:absolute;left:0;top:1px;width:23px;height:23px;border-radius:50%;
   background:var(--accent-fill);color:#fff;font-size:12px;font-weight:700;
   display:flex;align-items:center;justify-content:center}
 .gwarn,.fwarn{border-left:3px solid var(--warning);background:var(--warning-bg);
   border-radius:0 8px 8px 0;color:var(--text)}
 .gwarn{padding:9px 12px;margin:12px 0;font-size:13px}
 .fwarn{padding:7px 10px;margin-top:6px;font-size:12px}
 .gtabhead{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap;
   margin:26px 0 4px;padding-top:16px;border-top:1px solid var(--border)}
 .gtabhead:first-of-type{border-top:0;padding-top:0;margin-top:8px}
 .gtabhead h3{margin:0;font-size:16px}
 .gtabhead .gwhere{font-size:11px;color:var(--text-faint);
   text-transform:uppercase;letter-spacing:.05em}
 /* Arriving from a tab's "?" drops you into the middle of a long page. Clear
    the sticky nav so the heading is not hidden under it, and mark the section
    you landed on -- otherwise the jump looks like it did nothing. */
 .gtabhead{scroll-margin-top:74px}
 .gtabhead:target h3{color:var(--accent)}
 .gtabhead:target::before{content:"";position:absolute;left:-14px;width:4px;
   height:22px;border-radius:2px;background:var(--accent-fill)}
 .gtabhead{position:relative}
 .tabdrop{position:relative;display:flex;align-items:stretch}
 .tabdrop>.dropbtn{padding:8px 13px;font-size:14px;color:var(--text-muted);
   text-decoration:none;border-bottom:2px solid transparent;margin-bottom:-2px;
   cursor:pointer;user-select:none;display:flex;align-items:center}
 .tabdrop>.dropbtn.on{color:var(--accent);border-bottom-color:var(--accent);
   font-weight:600}
 .tabdrop>.dropbtn:hover{color:var(--text)}
 .tabdrop:hover>.tabmenu,.tabdrop:focus-within>.tabmenu{display:block}
 .tabmenu{display:none;position:absolute;top:100%;left:0;z-index:30;
   background:var(--surface);border:1px solid var(--border);border-radius:8px;
   box-shadow:var(--shadow-md);min-width:175px;padding:5px}
 .tabmenu a,.tabmenu button{display:block;width:100%;box-sizing:border-box;
   text-align:left;padding:8px 12px;font-size:14px;color:var(--text-muted);
   text-decoration:none;background:none;border:0;border-radius:6px;cursor:pointer;
   margin:0}
 .tabmenu a:hover,.tabmenu button:hover{background:var(--surface-2);color:var(--text)}
 .tabmenu a.on{color:var(--accent);font-weight:600}
 .tabmenu form{margin:0}
 .tabmenu button.reboot{color:var(--danger-text)}
 .tabmenu button.reboot:hover{background:var(--danger-bg)}
 .cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}
 /* Device overview columns space their cards with `gap`; a .box's own
    margin added on top of it (flex margins never collapse) tripled it. */
 /* One WAN line on the device overview. Classes rather than inline colours
    so dark mode can have its own -- the light tints glared on a dark page. */
 .wst{display:flex;align-items:center;gap:12px;padding:10px 14px;
   border-radius:8px;border:1px solid}
 .wst.ok{background:#f0fdf4;border-color:#bbf7d0}
 .wst.bad{background:#fef2f2;border-color:#fecaca}
 .wst-nm{font-weight:600;font-size:13px;color:var(--text);flex:1}
 .wst-pr{font-size:11px;color:var(--text-faint);margin-right:6px}
 .wst-tag{font-size:11px;font-weight:600;padding:2px 10px;border-radius:10px}
 .wst.ok .wst-tag{background:#dcfce7;color:#15803d}
 .wst.bad .wst-tag{background:#fee2e2;color:#b91c1c}
 @media (prefers-color-scheme:dark){
   :root:not([data-theme="light"]) .wst.ok{background:#04210f;border-color:#14532d}
   :root:not([data-theme="light"]) .wst.bad{background:#260a0a;border-color:#7f1d1d}
   :root:not([data-theme="light"]) .wst.ok .wst-tag{background:#14532d;color:#86efac}
   :root:not([data-theme="light"]) .wst.bad .wst-tag{background:#7f1d1d;color:#fecaca}
 }
 :root[data-theme="dark"] .wst.ok{background:#04210f;border-color:#14532d}
 :root[data-theme="dark"] .wst.bad{background:#260a0a;border-color:#7f1d1d}
 :root[data-theme="dark"] .wst.ok .wst-tag{background:#14532d;color:#86efac}
 :root[data-theme="dark"] .wst.bad .wst-tag{background:#7f1d1d;color:#fecaca}
 .ovgrid{display:grid;grid-template-columns:220px minmax(0,1fr) 280px;gap:16px;
   align-items:start}
 .ovcol{display:flex;flex-direction:column;gap:16px;min-width:0}
 .ovcol>.box{margin:0}
 @media(max-width:980px){.ovgrid{grid-template-columns:220px minmax(0,1fr)}
   .ovgrid>.ovcol:last-child{grid-column:1/-1}}
 @media(max-width:640px){.ovgrid{grid-template-columns:minmax(0,1fr)}}
 .badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;
   font-weight:700}
 .badge.ok{background:var(--success-bg);color:var(--success-text)}
 .badge.warn{background:var(--warning-bg);color:var(--warning-text)}
 .badge.crit{background:var(--danger-bg);color:var(--danger-text)}
 .linkrow{display:flex;align-items:center;gap:10px;padding:8px 0;
   border-bottom:1px solid var(--border)}
 .linkrow .prio{width:22px;height:22px;border-radius:50%;background:var(--accent-fill);
   color:#fff;display:flex;align-items:center;justify-content:center;font-size:11px;
   font-weight:700;flex-shrink:0}
 /* modal overlay */
 .modal-backdrop{display:none;position:fixed;inset:0;background:rgba(0,0,0,.5);
   z-index:200;align-items:flex-start;justify-content:center;padding:60px 20px 20px;
   overflow-y:auto}
 .modal-backdrop.open{display:flex}
 .modal{background:var(--surface);border-radius:12px;padding:28px 28px 22px;width:100%;
   max-width:720px;box-shadow:var(--shadow-md);position:relative}
 .modal h2{font-size:17px;margin:0 0 18px}
 .modal-close{position:absolute;top:14px;right:16px;background:none;border:0;
   font-size:20px;cursor:pointer;color:var(--text-faint);line-height:1;padding:2px 6px}
 .modal-close:hover{color:var(--text)}
"""


# The AI monitor's pieces (web_ai.py): the dashboard banner and the box on a
# router's page. Kept apart from _PAGE_CSS because the dashboard has its own
# stylesheet and includes this one alongside it.
_AI_CSS = """
.bk-card{background:var(--surface);border:1px solid var(--border);
  border-left:4px solid var(--warning);border-radius:12px;padding:14px 18px;
  box-shadow:var(--shadow);margin-bottom:18px}
.bk-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;
  margin-bottom:6px}
.bk-head h2{font-size:15px;margin:0}
.bk-pill{font-size:11px;font-weight:700;padding:2px 9px;border-radius:999px;
  background:var(--warning-bg);color:var(--warning-text);text-transform:uppercase;
  letter-spacing:.04em}
.bk-row{padding:9px 0;border-top:1px solid var(--border);font-size:13.5px;
  line-height:1.5}
.bk-row:first-of-type{border-top:0}
.bk-row a.bk-dev{font-weight:700;color:var(--text);text-decoration:none}
.bk-row a.bk-dev:hover{text-decoration:underline}
.bk-meta{color:var(--text-muted)}
.bk-cause{color:var(--text-muted);font-size:13px;margin-top:2px}
.bk-cause b{color:var(--text)}
.bk-src{font-size:12px;margin-right:10px}
.ai-box h2{display:flex;align-items:center;gap:8px}
.ai-tag{font-size:10.5px;font-weight:700;letter-spacing:.06em;
  text-transform:uppercase;color:#fff;background:var(--accent-fill);
  border-radius:999px;padding:2px 8px}
.ai-verdict{border-left:3px solid var(--accent);background:var(--accent-soft);
  border-radius:0 8px 8px 0;padding:9px 12px;margin:8px 0;font-size:13.5px;
  line-height:1.5}
.ai-status{font-size:12px;color:var(--text-faint);margin-top:8px}
.ai-ev{margin:6px 0 0;padding-left:18px;font-size:12.5px;
  color:var(--text-muted)}
"""
_PAGE_CSS += _AI_CSS
_PAGE_CSS += """
.box h1{font-size:20px;margin:0 0 14px}
/* A wide table scrolls inside its box. Without this the whole page slid
   sideways on a phone, taking the buttons at the end of each row with it. */
@media(max-width:820px){.box{overflow-x:auto}}
/* Client billing: a short summary, then plan cards, then invoices. */
.bill-sum{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));
  gap:12px;margin:0 0 16px}
.bill-sum .tile{cursor:default}
.bill-sum .tile .num{font-size:20px;line-height:1.2}
.bill-hero{display:flex;align-items:center;justify-content:space-between;
  gap:12px;flex-wrap:wrap}
.bill-hero p{margin:0;flex:1;min-width:220px}
.bill-cta{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.bill-plans{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));
  gap:12px}
.bill-plan{background:var(--surface-2);border:1px solid var(--border);
  border-radius:10px;padding:14px;display:flex;flex-direction:column;gap:8px;
  min-width:0;align-items:flex-start}
.bill-plan.current{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent)}
.bill-plan.fits{border-color:var(--accent)}
.bill-plan .nm{font-weight:700;font-size:15px}
.bill-plan .price{font-size:22px;font-weight:700;line-height:1.1}
.bill-plan .price span{font-size:12px;font-weight:600;color:var(--text-faint)}
.bill-plan .act{margin-top:auto}
.bill-how{margin:16px 0}
.bill-how summary{cursor:pointer;font-weight:600}
.bill-how ul{margin:8px 0 0 18px;padding:0}
.bill-how li{margin:6px 0;font-size:13px;color:var(--text-muted);line-height:1.45}
"""

# ---------------------------------------------------------------------------
# Light/dark theme: CSS custom properties + a persisted toggle. _PAGE_CSS
# above already references these tokens (var(--text) etc.) rather than
# hardcoded colors, which is why the constants need to exist before it's
# used — Python just needs this module fully loaded either way, so
# ordering here is a readability choice, not a runtime requirement.
# ---------------------------------------------------------------------------
_THEME_VARS = """
:root{
  --bg:#f1f5f9;--surface:#ffffff;--surface-2:#f8fafc;--border:#e2e8f0;
  --text:#0f172a;--text-muted:#475569;--text-faint:#5b6b82;
  --success-text:#166534;--warning-text:#92400e;--danger-text:#b91c1c;
  --accent:#2563eb;--accent-hover:#1d4ed8;--accent-soft:#eff6ff;
  --accent-fill:#2563eb;--accent-fill-hover:#1d4ed8;
  --success:#16a34a;--success-bg:#dcfce7;
  --warning:#d97706;--warning-bg:#fef3c7;
  --danger:#dc2626;--danger-bg:#fee2e2;
  --shadow:0 1px 3px rgba(15,23,42,.08);
  --shadow-md:0 8px 28px rgba(15,23,42,.10);
}
@media (prefers-color-scheme:dark){
  :root:not([data-theme="light"]){
    --bg:#0b1220;--surface:#111827;--surface-2:#0d1526;--border:#1f2937;
    --text:#e5e7eb;--text-muted:#94a3b8;--text-faint:#8d9cb2;
  --success-text:#4ade80;--warning-text:#fbbf24;--danger-text:#f87171;
    --accent:#60a5fa;--accent-hover:#93c5fd;--accent-soft:#13213b;
  --accent-fill:#2563eb;--accent-fill-hover:#1d4ed8;
    --success:#22c55e;--success-bg:#052e16;
    --warning:#f59e0b;--warning-bg:#3a2a06;
    --danger:#ef4444;--danger-bg:#3a0d0d;
    --shadow:0 1px 3px rgba(0,0,0,.5);
    --shadow-md:0 8px 28px rgba(0,0,0,.5);
  }
}
:root[data-theme="dark"]{
  --bg:#0b1220;--surface:#111827;--surface-2:#0d1526;--border:#1f2937;
  --text:#e5e7eb;--text-muted:#94a3b8;--text-faint:#8d9cb2;
  --success-text:#4ade80;--warning-text:#fbbf24;--danger-text:#f87171;
  --accent:#60a5fa;--accent-hover:#93c5fd;--accent-soft:#13213b;
  --accent-fill:#2563eb;--accent-fill-hover:#1d4ed8;
  --success:#22c55e;--success-bg:#052e16;
  --warning:#f59e0b;--warning-bg:#3a2a06;
  --danger:#ef4444;--danger-bg:#3a0d0d;
  --shadow:0 1px 3px rgba(0,0,0,.5);
  --shadow-md:0 8px 28px rgba(0,0,0,.5);
}
.theme-toggle{background:var(--surface-2);border:1px solid var(--border);
  color:var(--text-muted);width:34px;height:34px;border-radius:9px;cursor:pointer;
  font-size:15px;display:inline-flex;align-items:center;justify-content:center;
  transition:.12s;flex-shrink:0}
.theme-toggle:hover{color:var(--text);border-color:var(--accent)}
/* Off screen until reached with Tab: a keyboard user's way past the nav. */
.skip-link{position:fixed;top:8px;left:8px;z-index:100;padding:8px 14px;
  border-radius:8px;background:var(--text);color:var(--surface);font-size:14px;
  font-weight:600;text-decoration:none;transform:translateY(-200%)}
.skip-link:focus{transform:none}
/* Read out, not shown: a name for an empty table heading. */
.sr-only{position:absolute;width:1px;height:1px;margin:-1px;padding:0;
  overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
/* In flow, or it escapes the scrolling box around a wide table and widens
   the whole page. */
th .sr-only{position:relative}
main:focus{outline:0}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
/* A link inside a sentence needs more than its colour to be seen as one. */
p a:not([class]){text-decoration:underline;text-underline-offset:2px}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation-duration:.01ms!important;
    animation-iteration-count:1!important;transition-duration:.01ms!important;
    scroll-behavior:auto!important}
}
"""

# ---------------------------------------------------------------------------
# The persistent top nav bar (_header, below) — same chrome on every
# authenticated page, not just the dashboard, so navigating between them never
# swaps the look out from under you. Fixed-position + a body margin (rather
# than normal flow) because the page content after it isn't consistently a
# single wrapped element across every page in this app.
#
# The markup is still the <aside class="dash-side"> the sidebar build emitted;
# only the layout differs. Moving the nav is then a pure stylesheet change,
# which is why the icons, the theme toggle and the account footer all keep
# working untouched — and why putting the sidebar back later is the same
# small edit in reverse.
# ---------------------------------------------------------------------------
_NAV_H = 54  # keep in step with body.has-sidebar's margin-top below
_NAV_H_PHONE = 96  # the same, with the nav on a row of its own

_SHELL_CSS = """
.dash-side{position:fixed;top:0;left:0;right:0;height:%(h)spx;
  background:var(--surface);border-bottom:1px solid var(--border);
  display:flex;flex-direction:row;align-items:center;gap:16px;
  padding:0 18px;z-index:50}
.dash-logo{display:flex;align-items:center;gap:8px;font-weight:700;
  font-size:16px;color:var(--text);text-decoration:none;flex-shrink:0}
.dash-logo .dot{color:var(--accent);font-size:17px}
.brand-mark{display:block;flex:0 0 auto;vertical-align:middle}
.dash-nav{display:flex;flex-direction:row;align-items:center;gap:2px;flex:1;
  min-width:0;overflow-x:auto;-webkit-overflow-scrolling:touch;
  scrollbar-width:none}
.dash-nav::-webkit-scrollbar{display:none}
.dash-nav a{display:flex;align-items:center;gap:8px;color:var(--text-muted);
  padding:8px 12px;border-radius:8px;font-size:14px;font-weight:500;
  text-decoration:none;white-space:nowrap;flex-shrink:0}
.dash-nav a .ic{flex-shrink:0}
.dash-nav a:hover{background:var(--surface-2);color:var(--text)}
.dash-nav a.on{background:var(--accent-soft);color:var(--accent)}
/* Vertical rule between nav groups now the bar runs horizontally. */
.dash-nav-sep{width:1px;height:20px;background:var(--border);margin:0 8px;
  flex-shrink:0}
.dash-side-foot{display:flex;flex-direction:row;align-items:center;gap:12px;
  flex-shrink:0;border-left:1px solid var(--border);padding-left:16px}
.dash-side-foot-row{display:flex;align-items:center;gap:8px}
.dash-who{font-size:12px;color:var(--text);line-height:1.3;overflow:hidden;
  text-overflow:ellipsis;white-space:nowrap;max-width:190px}
.dash-who small{display:block;color:var(--text-faint);font-size:11px}
.dash-logout{font-size:12px;color:var(--text-faint);text-decoration:none;
  padding:6px 2px;
  flex-shrink:0}
.dash-logout:hover{color:var(--accent)}
/* Padding, not margin: a top margin here collapsed into the page's own
   .wrap margin, which left every page title pressed against the nav. */
body.has-sidebar{padding-top:%(h)spx;min-height:100vh}
/* So a link to a heading does not leave it under the fixed nav. */
html{scroll-padding-top:calc(%(h)spx + 12px)}
@media(max-width:820px){
  /* Narrow: the account block is the first thing worth losing -- the nav
     itself has to stay reachable. It gets a row of its own: squeezed in
     beside the logo it showed one link and a sliver, with nothing to say
     there were more. The fade at the end is that hint. */
  .dash-side{height:auto;flex-wrap:wrap;gap:4px 10px;padding:6px 12px}
  .dash-side-foot{border-left:0;padding-left:0;margin-left:auto}
  .dash-side-foot .dash-who{display:none}
  .dash-nav{order:3;flex:0 0 100%%;padding-right:28px;
    -webkit-mask-image:linear-gradient(90deg,#000 calc(100%% - 28px),transparent);
    mask-image:linear-gradient(90deg,#000 calc(100%% - 28px),transparent)}
  .dash-nav a{padding:8px 10px}
  body.has-sidebar{padding-top:%(h2)spx}
  html{scroll-padding-top:calc(%(h2)spx + 12px)}
}
""" % {"h": _NAV_H, "h2": _NAV_H_PHONE}

# Inline SVG icon bodies for the sidebar, keyed by nav href — stroke=
# "currentColor" so each one follows the link's own text color (inactive/
# hover/active) in both themes, with no per-icon color logic. Plain
# primitives (rect/circle/line/polyline), not glyph characters — a font's
# Unicode dingbats render wildly inconsistently across OSes/browsers
# (confirmed live: looked like blurry noise on mobile), where a small
# hand-drawn SVG always renders crisp.
_SIDE_ICONS = {
    "/dashboard": '<rect x="2.5" y="2.5" width="6" height="6" rx="1.3"/>'
                  '<rect x="11.5" y="2.5" width="6" height="6" rx="1.3"/>'
                  '<rect x="2.5" y="11.5" width="6" height="6" rx="1.3"/>'
                  '<rect x="11.5" y="11.5" width="6" height="6" rx="1.3"/>',
    "/devices":   '<rect x="3" y="3" width="14" height="6" rx="1.5"/>'
                  '<rect x="3" y="11" width="14" height="6" rx="1.5"/>'
                  '<circle cx="6.3" cy="6" r=".9" fill="currentColor" stroke="none"/>'
                  '<circle cx="6.3" cy="14" r=".9" fill="currentColor" stroke="none"/>',
    "/logs":      '<polyline points="2.5,11 6,11 8,4.5 12,15.5 14,11 17.5,11"/>',
    "/admin":     '<circle cx="10" cy="6.3" r="3.1"/>'
                  '<path d="M3.7 17c0-3.9 2.9-6.3 6.3-6.3s6.3 2.4 6.3 6.3"/>',
    "/billing":   '<rect x="2.5" y="4.7" width="15" height="10.6" rx="1.7"/>'
                  '<line x1="2.5" y1="8.3" x2="17.5" y2="8.3"/>'
                  '<line x1="5" y1="12.3" x2="9" y2="12.3"/>',
    "/guide":     '<path d="M3 4.3c1.7-.9 3.8-.9 5.2 0v11.2c-1.4-.9-3.5-.9-5.2 0z"/>'
                  '<path d="M17 4.3c-1.7-.9-3.8-.9-5.2 0v11.2c1.4-.9 3.5-.9 5.2 0z"/>',
    "/account":   '<circle cx="10" cy="10" r="7.3"/>'
                  '<circle cx="10" cy="8" r="2.3"/>'
                  '<path d="M4.9 15.8c.9-2.5 2.8-3.8 5.1-3.8s4.2 1.3 5.1 3.8"/>',
    "/superadmin": '<path d="M10 2.7l5.8 2.2v4.5c0 3.9-2.5 6.6-5.8 7.6-'
                   '3.3-1-5.8-3.7-5.8-7.6V4.9z"/>',
}
# A PC screen with a tick: the antivirus agents on PCs. The same picture
# for a company's own page and the platform's page for every company.
_SIDE_ICONS["/antivirus"] = _SIDE_ICONS["/superadmin/antivirus"] = (
    '<rect x="2.5" y="3.5" width="15" height="10" rx="1.5"/>'
    '<line x1="7" y1="16.8" x2="13" y2="16.8"/>'
    '<line x1="10" y1="13.5" x2="10" y2="16.8"/>'
    '<polyline points="7.2,8.6 9.2,10.5 12.9,6.6"/>')

def _dash_icon(href) -> str:
    body = _SIDE_ICONS.get(href)
    if not body:
        return ""
    return (f'<svg class="ic" width="18" height="18" viewBox="0 0 20 20" '
            f'fill="none" stroke="currentColor" stroke-width="1.6" '
            f'stroke-linecap="round" stroke-linejoin="round">{body}</svg>')


# Nav items are grouped visually: Dashboard, then the owner-only fleet-
# management cluster, then a divider before the personal/settings items.
_SIDE_SEP_BEFORE = "/guide"

# Runs before first paint (placed right after <meta charset> in <head>) so a
# saved preference applies with no flash of the wrong theme.
_THEME_INIT_JS = """<script>(function(){try{
var t=localStorage.getItem('mm-theme');
if(t==='light'||t==='dark')document.documentElement.setAttribute('data-theme',t);
}catch(e){}})();</script>"""

# The toggle itself + setting the button's icon on load. Safe to place
# anywhere in the page — onclick resolves mmToggleTheme() at click time.
_THEME_TOGGLE_JS = """<script>
/* On a phone the nav is a row to swipe: start with this page in view. */
(function(){
  var nav=document.querySelector('.dash-nav'),
      on=document.querySelector('.dash-nav a.on');
  if(!on||nav.scrollWidth<=nav.clientWidth) return;
  nav.scrollLeft=on.getBoundingClientRect().left-nav.getBoundingClientRect().left
    -(nav.clientWidth-on.offsetWidth)/2;
})();
function mmThemeIsDark(){
  var t=document.documentElement.getAttribute('data-theme');
  return t?t==='dark':matchMedia('(prefers-color-scheme:dark)').matches;
}
function mmSyncThemeBtn(){
  var b=document.getElementById('mm-theme-btn');
  if(b)b.textContent=mmThemeIsDark()?'\\u2600':'\\u263E';
}
function mmToggleTheme(){
  var next=mmThemeIsDark()?'light':'dark';
  document.documentElement.setAttribute('data-theme',next);
  try{localStorage.setItem('mm-theme',next);}catch(e){}
  mmSyncThemeBtn();
}
mmSyncThemeBtn();
</script>"""


def _theme_toggle_btn() -> str:
    return ('<button type="button" id="mm-theme-btn" class="theme-toggle" '
            'onclick="mmToggleTheme()" aria-label="Toggle dark mode" '
            'title="Toggle light/dark theme">&#9789;</button>')


def _nav_items(user) -> list:
    """The app's nav destinations for this user, in order. Shared by the old
    horizontal top-nav (_nav, below) and the dashboard's sidebar so the two
    never drift apart."""
    if not user:
        return []
    items = [("/dashboard", "Dashboard")]
    # Activity is open to members now, scoped to the routers allocated to
    # them. The page it links to does that narrowing itself; a link nobody
    # can follow would just be a 403 with extra steps.
    if user.get("role") != "owner":
        items.append(("/logs", "Activity"))
    if user.get("role") == "owner":
        items += [("/devices", "Devices"), ("/logs", "Activity"),
                  ("/admin", "Users")]
        if user.get("_show_antivirus"):
            items.append(("/antivirus", "Antivirus"))
        if user.get("_show_billing"):
            items.append(("/billing", "Billing"))
    items += [("/guide", "Guide"), ("/account", "Account")]
    if user.get("is_superadmin"):
        items.append(("/superadmin", "Platform"))
        from . import edr
        if edr.ENABLED:
            items.append(("/superadmin/antivirus", "Antivirus"))
    return items


def _sidebar_nav(user, active) -> str:
    parts = []
    for href, label in _nav_items(user):
        if href == _SIDE_SEP_BEFORE:
            parts.append('<div class="dash-nav-sep"></div>')
        parts.append(
            f'<a class="{"on" if href == active else ""}" href="{href}">'
            f'{_dash_icon(href)}{esc(label)}</a>')
    return f'<nav class="dash-nav">{"".join(parts)}</nav>'


def _who(user) -> str:
    """The account's display/login name — its email, or a legacy username."""
    return (user.get("email") or user.get("username")
            or user.get("login") or "")


def _header(user, active="/dashboard") -> str:
    """The persistent left sidebar: logo, nav, and the account/theme footer.
    Same markup on every authenticated page (via _page) and on the
    dashboard itself, so the chrome never changes when you navigate."""
    from .brand import logo_img
    brand = (f'<a class="dash-logo" href="/dashboard">'
             f'{logo_img(26)}{esc(_BRAND)}</a>')
    if not user:
        return f'<aside class="dash-side">{brand}</aside>'
    org = user.get("org_name", "")
    sub = f'{esc(org)} &middot; {esc(user["role"])}' if org else esc(user["role"])
    foot = (f'<div class="dash-side-foot">'
            f'<div class="dash-who">{esc(_who(user))}<small>{sub}</small></div>'
            f'<div class="dash-side-foot-row">{_theme_toggle_btn()}'
            f'<a class="dash-logout" href="/logout">Log out</a></div>'
            f'</div>')
    return (f'<aside class="dash-side">{brand}{_sidebar_nav(user, active)}'
            f'{foot}</aside>')


_BUSY_JS = """
<script>
/* Pressing anything that talks to a router can take many seconds. With no
   feedback people cannot tell a slow request from one that did nothing, so
   they press again -- which is how a change gets applied twice. Everything
   that submits now says it is busy, in the same way, wherever it lives. */
(function(){
  document.addEventListener('submit', function(ev){
    var f = ev.target;
    if (!f || f.tagName !== 'FORM' || f.dataset.mmBusy) return;
    f.dataset.mmBusy = '1';

    /* Dim and freeze the whole form, so the busy state is obvious even when
       the control that started it is a switch halfway down the page.
       pointer-events, never `disabled`: a disabled control is not submitted,
       and these carry the values being sent. Getting that wrong once turned
       every firewall protection off. */
    f.style.transition = 'opacity .12s';
    f.style.opacity = '0.55';
    f.style.pointerEvents = 'none';

    /* A switch that started this has already said "turning on/off..." next
       to itself. Relabelling a button as well would point at the wrong
       control -- and the button it would pick is Preview, which is not what
       is happening. */
    if (f.dataset.mmToggleBusy) return;

    var btn = ev.submitter
           || f.querySelector('button[type=submit], button:not([type])');
    if (!btn || btn.dataset.mmNoBusy) return;
    var label = (btn.dataset.mmBusyLabel || 'Working…');
    /* The value of a disabled control is NOT submitted, so a button that
       carries name=/value= (which is how several forms here say WHICH action
       was pressed) must keep its name until the browser has serialised the
       form. Hide it and show a stand-in instead. */
    var ghost = document.createElement('button');
    ghost.type = 'button';
    ghost.className = btn.className;
    ghost.disabled = true;
    ghost.textContent = label;
    btn.parentNode.insertBefore(ghost, btn);
    btn.style.display = 'none';
  }, true);
})();
</script>
"""


def _flash(msg: str = "", error: str = "") -> str:
    """The banner shown after an action, at a size that gets noticed.

    It used to be a thin green line of text, which people read straight past
    and then pressed the button again because nothing looked different. A
    result the reader misses is the same as no result.
    """
    out = ""
    if error:
        out += (f'<div class="flash bad" role="alert">'
                f'<span class="flash-i">&#9888;</span>'
                f'<span>{esc(error)}</span></div>')
    if msg:
        out += (f'<div class="flash ok" role="status">'
                f'<span class="flash-i">&#10003;</span>'
                f'<span>{esc(msg)}</span></div>')
    return out


def _favicon() -> str:
    """The icon tags for <head>. Every tab was blank without these."""
    from .brand import favicon_tags
    return favicon_tags()


_SKIP_LINK = '<a class="skip-link" href="#main">Skip to content</a>'
_APP_DESCRIPTION = (f"{_BRAND}: monitor and manage your MikroTik routers from "
                    f"one dashboard.")

_LABEL_THEN_FIELD = re.compile(
    r'<label\b(?![^>]*\bfor=)([^>]*)>'
    r'((?:(?!<label\b|</label>|<input\b|<select\b|<textarea\b).)*)</label>'
    r'(\s*)<(input|select|textarea)\b(?![^>]*type="hidden")([^>]*)>',
    re.S)


# A status colour is usually worked out in Python and written into a style
# attribute. Fixed like that it cannot follow the theme, and these shades are
# too pale to read as text on a white page and too dark on a black one.
_TEXT_COLOURS = {"#dc2626": "danger-text", "#b91c1c": "danger-text",
                 "#d97706": "warning-text", "#b45309": "warning-text",
                 "#f97316": "warning-text", "#16a34a": "success-text",
                 "#64748b": "text-faint"}
_FIXED_COLOUR = re.compile(r'(?<![-\w])color:(%s)(?![0-9a-f])'
                           % "|".join(_TEXT_COLOURS))
_STYLE_ATTR = re.compile(r'\bstyle="[^"]*"')


def _theme_colours(html_text: str) -> str:
    """Status colours in a page's markup, as the theme's readable ones. For
    pages only: an email or a saved invoice has no stylesheet to read them
    from. Style attributes only: a router script shown on the page is the
    customer's text, and must read exactly as it does on the router."""
    def themed(attr):
        return _FIXED_COLOUR.sub(
            lambda m: f"color:var(--{_TEXT_COLOURS[m[1]]})", attr[0])
    return _STYLE_ATTR.sub(themed, html_text)


def _link_labels(html_text: str) -> str:
    """Ties each <label> to the field right after it.

    Forms here are written as a label followed by its field, which looks
    right and means nothing to the browser: the label was not read out with
    the field, and tapping it did nothing. Done here, once, so that it holds
    for every form on every page, and for the next one written. A field that
    sits inside its label is already tied to it and is left alone.
    """
    ids = count(1)

    def link(m):
        attrs, text, gap, tag, field = m.groups()
        given = re.search(r'(?<![\w-])id="([^"]+)"', field)
        fid = given.group(1) if given else f"fld{next(ids)}"
        if not given:
            field = f' id="{fid}"{field}'
        return f'<label for="{fid}"{attrs}>{text}</label>{gap}<{tag}{field}>'
    # Script blocks are skipped: an id put into a JS string would end it.
    parts = re.split(r'(<script\b.*?</script>)', html_text, flags=re.S)
    parts[::2] = [_LABEL_THEN_FIELD.sub(link, p) for p in parts[::2]]
    return "".join(parts)


def _with_main(body: str) -> str:
    """The page's content in <main>, with the nav left outside it."""
    nav, sep, rest = body.partition("</aside>")
    opening = '<main id="main" tabindex="-1">'
    if sep and nav.startswith('<aside class="dash-side">'):
        return f'{nav}{sep}{opening}{rest}</main>'
    return f'{opening}{body}</main>'


def _page(title: str, body: str) -> str:
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<meta name="description" content="{esc(_APP_DESCRIPTION)}">'
            f'{_THEME_INIT_JS}{_favicon()}'
            f'<title>{esc(title)} &middot; {esc(_BRAND)}</title>'
            f'<style>{_THEME_VARS}{_SHELL_CSS}{_PAGE_CSS}</style></head>'
            f'<body class="has-sidebar">{_SKIP_LINK}'
            f'{_theme_colours(_link_labels(_with_main(body)))}'
            f'{_THEME_TOGGLE_JS}{_BUSY_JS}</body></html>')
