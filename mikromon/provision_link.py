"""One-line provisioning command: the router fetches its script once.

The Provision tab used to show the whole script (with a password in it). Now
the page shows one RouterOS line; the script is served once from
/provision/s/<token>.rsc, valid for 30 minutes, and then forgotten.
"""
from __future__ import annotations

import re
import secrets
import time
from html import escape

TTL = 30 * 60  # single use, 30 minutes
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]+")


def new_token(hub, name, script, now=None) -> str:
    now = time.time() if now is None else now
    d = hub.setdefault("prov_scripts", {})
    for tok in [t for t, e in d.items() if float((e or {}).get("expires") or 0) < now]:
        d.pop(tok, None)
    tok = secrets.token_urlsafe(24)
    d[tok] = {"name": name, "script": script, "expires": now + TTL}
    return tok


def take_script(hub, tok, now=None):
    """The script for a token, once. Removed even when expired."""
    now = time.time() if now is None else now
    e = (hub.get("prov_scripts") or {}).pop(tok, None)
    if e and float(e.get("expires") or 0) >= now:
        return e["script"]
    return None


def token_from_path(path):
    prefix = "/provision/s/"
    if not path.startswith(prefix) or not path.endswith(".rsc"):
        return None
    tok = path[len(prefix):-len(".rsc")]
    return tok if tok and _TOKEN_RE.fullmatch(tok) else None


def fetch_url(base, tok) -> str:
    return base.rstrip("/") + "/provision/s/" + tok + ".rsc"


def one_liner(url, insecure=False) -> str:
    return (f'/tool fetch url="{url}" dst-path=mkm.rsc'
            + (" check-certificate=no" if insecure else "")
            + "; :delay 2s; /import file-name=mkm.rsc; /file remove mkm.rsc")


COPY_JS = ("<script>function mkmCopy(b){var i=document.getElementById('mkm-cmd');"
           "function ok(){b.textContent='Copied';setTimeout(function(){"
           "b.textContent='Copy'},2000)}"
           "if(navigator.clipboard&&window.isSecureContext){"
           "navigator.clipboard.writeText(i.value).then(ok)}"
           "else{i.select();document.execCommand('copy');ok()}}</script>")


def copy_block(url, script_html, insecure=False) -> str:
    cmd = escape(one_liner(url, insecure), quote=True)
    return (
        '<p style="margin:0 0 6px"><b>Paste this one line into the router\'s '
        'terminal</b></p>'
        '<div style="display:flex;gap:8px"><input id="mkm-cmd" readonly '
        'value="' + cmd + '" onclick="this.select()" '
        'style="flex:1;font-family:monospace">'
        '<button type="button" class="btn" onclick="mkmCopy(this)">Copy'
        '</button></div>'
        '<p class="muted" style="font-size:12px">The link works once and '
        'expires in 30 minutes. Generate a new script if it runs out.</p>'
        + COPY_JS
        + '<details><summary>Show the full script</summary>'
        + script_html
        + '</details>')
