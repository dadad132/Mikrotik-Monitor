"""Web dashboard + JSON API + Prometheus endpoint, with multi-user auth.

Runs as a separate process from `mikromon run` (they share the metrics DB and
state.json). When an `auth_db` is configured, every page requires a login and
all data is filtered to the devices the logged-in user is allowed to see, so
users never see each other's routers. Admins manage users from /admin.

Endpoints:
  GET  /                 dashboard (scoped to the user's devices)
  GET  /login  POST      login form / authenticate
  GET  /logout           end session
  GET  /admin  POST .../ user management (admins only)
  GET  /api/devices      JSON, scoped
  GET  /api/series?...   JSON time-series (device must be permitted)
  GET  /metrics          Prometheus (admin session, or ?token=/Bearer metrics_token)
  GET  /health           "ok"
  POST /api/v1/edr/alerts  antivirus agent reports (Bearer: the company's agent key)
  /api/v1/...            company REST API (Bearer / X-API-Key: a company API key)
"""
from __future__ import annotations

import hmac
import json
import logging
import math
import errno
import os
import stat
import tempfile
import re
import secrets
import shutil
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

from . import guide_tabs
from . import provision_link as _prov_link
from . import web_telegram as _web_telegram
from . import web_org_telegram as _org_telegram
from .push import nat as _nat
from .auth import AuthStore
from .config import DEFAULT_CHECKS
from .metrics import MetricsStore
from .util import as_bool, human_bps, human_duration
from .web_shared import (
    esc, confirm_attr, _flash, _BRAND, _SAFE_CHECK_SECONDS, _PAGE_CSS,
    _SHELL_CSS, _AI_CSS, _header, _page, parse_multipart_form,
    _THEME_VARS, _THEME_INIT_JS, _THEME_TOGGLE_JS, _SKIP_LINK, _APP_DESCRIPTION,
    _theme_colours,
)
from . import invoice_template as _invoice_tpl
from .web_auth import (
    _first_visit_tip, _welcome_tip, _transfer_box, _incoming_transfers_box,
    _render_offsite_key,
    _render_login_2fa, _render_2fa_setup, _render_recovery_codes,
    _two_factor_why,
    _render_login, _render_signup, _render_account,
    _api_keys_box, _render_new_api_key,
    _render_forgot, _render_forgot_sent, _render_forgot_reset,
    _render_forgot_invalid,
    _render_admin, _render_guide,
    _render_billing, _render_locked, _grace_banner_html,
    _render_invoice,
    _share_box,
    _render_superadmin, _render_region_picker, _parse_regions_text,
)

_CLIENT_SOURCES = ["bridge", "dhcp", "wireless", "arp", "hotspot"]

log = logging.getLogger(__name__)

_PROM_SAFE = re.compile(r"[^a-zA-Z0-9_]")
_COOKIE = "mikromon_session"
_SESSION_TTL = 12 * 3600
# Between the password and the code from the phone: long enough to find the
# phone, short enough that a half-finished sign-in does not linger.
_TWOFA_TTL = 5 * 60
_TWOFA_TRIES = 5
# Wrong two-factor codes, however many times the password is typed again to
# start over: past 10 in the window from one address (an IPv6 /64), codes for
# that login from there are refused until the window has passed; past 30 from
# anywhere, from everywhere. Per address first, so somebody who has the
# password but not the phone cannot lock the owner out of their own account.
# A person needs more than this many seconds to fill in the sign-up form.
_SIGNUP_MIN_SECONDS = 3
_TWOFA_ADDR_MAX = 10
_TWOFA_LOGIN_MAX = 30
_TWOFA_WINDOW = 15 * 60


# ============================ data assembly ================================
def _load_state(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"devices": {}}


def _problems(conditions: dict) -> list:
    out = []
    for key, cond in (conditions or {}).items():
        if cond.get("status") == "problem" or cond.get("level") in ("warn", "crit"):
            out.append({"key": key, "since": cond.get("since"),
                        "level": cond.get("level", "problem"),
                        "title": cond.get("title") or ""})
    return out


# Graded thresholds record a level, not a title, so they are named here.
_PROBLEM_NAMES = {"cpu": "CPU load high", "memory": "Free RAM low",
                  "storage": "Free storage low", "temperature": "Temperature high",
                  "voltage": "Voltage out of range"}


def _problem_label(p: dict) -> str:
    """What a problem is called on the page: its own recorded title, which
    says what and where ("Backup WAN uplink "LTE" is DOWN"), rather than the
    internal key ("wan_link:1") the box used to print."""
    if p.get("title"):
        return p["title"]
    key = str(p.get("key", ""))
    base = key.split(":")[0]
    name = _PROBLEM_NAMES.get(base) or base.replace("_", " ").capitalize()
    level = str(p.get("level") or "")
    return f"{name} ({level})" if level in ("warn", "crit") else name


def _device_view(store, state, name) -> dict:
    latest = store.latest(name)
    dnode = state.get("devices", {}).get(name, {})
    conditions = dnode.get("conditions", {})
    facts = dnode.get("facts", {})
    metrics: dict = {}
    throughput: dict[str, dict] = {}
    for (metric, label), rec in latest.items():
        if metric in ("rx_bps", "tx_bps"):
            throughput.setdefault(label, {})[metric] = rec["value"]
        else:
            metrics[metric] = rec["value"]
    # Offline or not is taken from the DEBOUNCED reachability condition, not
    # from the raw `up` sample.
    #
    # They are not the same thing, and the difference was showing. The engine
    # only calls a device down after `confirmations` consecutive failed probes
    # (2 by default) precisely because a single dropped SYN over a WireGuard
    # tunnel is normal and means nothing. Alerting honoured that; this did
    # not -- it read the last raw probe, so one lost packet turned the
    # dashboard red while no alert fired and the condition still said ok with
    # pending=problem(1). Reported as "it shows offline but the unit is
    # online", and both halves were true.
    #
    # The raw sample is still the fallback for a device whose reachability
    # check is switched off, where no condition is ever written.
    rc = conditions.get("reachability") or {}
    if rc.get("status") in ("problem", "ok"):
        up = 0 if rc.get("status") == "problem" else 1
    else:
        up = metrics.get("up")
        up = 1 if up is None else up
    problems = _problems(conditions)
    keys = {p["key"] for p in problems}
    # The monitor marks a router that was restarted from the dashboard while
    # it holds that router's alerts (engine._hold_planned_restarts), so it
    # reads Restarting rather than Offline. Only while down, and only until
    # the hold ends: a mark left by a monitor stopped mid-restart must not
    # outlive it.
    rs = facts.get("restarting") or {}
    restarting = (rs if not up and float(rs.get("until") or 0) > time.time()
                  else None)
    if not up or "internet_down" in keys:
        wan_health = "down"
    elif "wan_failover" in keys:
        wan_health = "partial"
    else:
        wan_health = "full"
    return {"device": name, "up": int(up), "metrics": metrics,
            "throughput": throughput, "problems": problems,
            "facts": facts, "wan_health": wan_health,
            "restarting": restarting,
            # Kept for the dashboard's suggestion cards, which show each
            # condition's own recorded title rather than re-deriving one.
            "_conditions": conditions}


def safe_location(location, *, external: bool = False) -> str:
    """Where a redirect may send the browser: a page of this site, or -- only
    with `external`, for the payment page whose address Yoco's own API just
    returned -- an https address. Anything else becomes "/".

    Browsers drop tabs and line breaks from a Location and read a backslash
    as a slash, so "/<tab>/evil.example" would be "//evil.example" and a line
    break would start a header of its own: any control character, space or
    backslash is refused outright."""
    location = str(location or "/")
    if any(c <= " " or c in "\x7f\\" for c in location):
        return "/"
    parts = urlparse(location)
    if external:
        return location if parts.scheme == "https" and parts.hostname else "/"
    if (parts.scheme or parts.netloc or not location.startswith("/")
            or location.startswith("//")):
        return "/"
    return location


def _line_shown_offline(d: dict, i: int) -> bool:
    """Whether the WAN Status box shows line `i` of this device as Offline:
    the router is unreachable or has no internet at all, the primary is
    down and a backup is carrying traffic, or a backup is itself down. The
    WAN tab's line test asks the same question, so the two always agree."""
    if not d.get("up") or d.get("wan_health") == "down":
        return True
    if d.get("wan_health") == "partial" and i == 0:
        return True
    keys = {p.get("key") for p in d.get("problems") or []}
    return i > 0 and f"wan_link:{i}" in keys


def _known_devices(store, state) -> list:
    return sorted(set(store.devices()) | set(state.get("devices", {}).keys()))


def _visible_device_names(store, state, ds, org_id=None) -> set:
    """Which devices the dashboard / inventory / device pages may show.

    Web-managed mode (`devices_db` set, so `ds` is given): the devices DB is the
    single source of truth — show EXACTLY what's in the Devices tab, nothing
    more. A device deleted there vanishes immediately, even if stale samples or
    saved state linger (those get swept by the delete itself and by the engine's
    next poll). This is why a removed device no longer haunts the dashboard.

    When `org_id` is given in web-managed mode only that company's devices are
    returned — enforcing per-org isolation at the source.

    YAML mode (no `devices_db`, `ds` is None): fall back to anything that has
    metrics or saved state, since there is no managed inventory to defer to."""
    if ds is not None:
        if org_id is not None:
            return set(ds.names_for_org(org_id))
        return set(ds.names())
    return set(_known_devices(store, state))


def _device_has_data(d) -> bool:
    """True if a device has anything real to show — telemetry, a recorded
    problem (e.g. offline), or inventory facts. Devices with NO data at all
    (added but never successfully polled) are hidden from the dashboard."""
    return bool(d.get("metrics") or d.get("problems") or d.get("facts"))


def _all_devices(store, state, allowed=None) -> list:
    names = _known_devices(store, state)
    if allowed is not None:
        names = [n for n in names if n in allowed]
    return [_device_view(store, state, n) for n in names]


def _near_duplicate_names(names) -> list:
    """Pairs of peer names that differ only by spacing, case or punctuation.

    "ECA Richards Bay" / "ECA Richardsbay" and "Geely Edenvale" / "Mobilis
    Geely Edenvale" are the real examples this was written for. Compares on
    letters and digits only, and also treats one name containing the whole of
    another as a match, since re-provisioning usually adds a prefix rather
    than editing what was there.
    """
    def key(n):
        return "".join(ch for ch in str(n).lower() if ch.isalnum())

    # A containment match only counts when the shorter name is long enough to
    # be distinctive. Without this, "Home" matches "My IT - Home" and "My It"
    # matches both "My IT - Home" and "My IT - Office" -- three false alarms
    # on one real fleet, which is how a warning stops being read.
    _MIN_CONTAINED = 10

    out, seen = [], set()
    items = [(n, key(n)) for n in names]
    for i, (n_a, k_a) in enumerate(items):
        for n_b, k_b in items[i + 1:]:
            if not k_a or not k_b:
                continue
            if k_a == k_b:
                same = True          # same name bar spacing/case/punctuation
            else:
                short, long_ = sorted((k_a, k_b), key=len)
                same = short in long_ and len(short) >= _MIN_CONTAINED
            if same and (n_a, n_b) not in seen:
                seen.add((n_a, n_b))
                out.append((n_a, n_b))
    return out


def _build_wg_diagnostics_lines(devices_db) -> list:
    """Hub/tunnel-level diagnostics for the same downloadable report: what
    hub.json has registered (router peers, Personal VPN peers, VPN
    site-to-site groups), the actual wg-peers.conf/wg-routes.conf file
    contents, and — best-effort, some may need root and will just show a
    permission error if so, which is itself useful information — live
    `wg show`, the reload systemd units' status/logs, and the kernel
    routing table. Never includes a private key: hub.json only ever stores
    public keys, and `wg show` here is never called with the extra
    `private-key`... argument that would print one."""
    import subprocess
    lines = ["", "=" * 70, "WireGuard hub / tunnel diagnostics", "=" * 70,
             "(some checks below need root — a permission error on one just "
             "means this server's mikromon service isn't running as root, "
             "not that anything is actually broken)", ""]
    if not devices_db:
        lines.append("(devices_db not configured — no hub in use)")
        return lines
    hub_file = _hub_path(devices_db)
    hub = _hub_load(hub_file)
    if not hub:
        lines.append(f"(no hub.json at {hub_file}, or it's empty/unreadable "
                     f"— the WireGuard hub may never have been set up)")
        return lines

    lines.append(f"hub.json: {hub_file}")
    lines.append(f"  hub_ip: {hub.get('hub_ip', '?')}   "
                 f"listen_port: {hub.get('listen_port', '?')}   "
                 f"subnet: {hub.get('subnet', _HUB_SUBNET_DEFAULT)}")
    lines.append(f"  hub_pubkey: {hub.get('hub_pubkey') or '(not set)'}")
    peers_path = hub.get("wg_peers") or _WG_PEERS_DEFAULT
    routes_path = hub.get("wg_routes") or _WG_ROUTES_DEFAULT
    lines.append(f"  peers file: {peers_path}")
    lines.append(f"  routes file: {routes_path}")
    lines.append("")

    leases_meta = hub.get("leases_meta") or {}
    # Cross-check the tunnel peers against the routers actually being
    # monitored. A peer with no device behind it is the fingerprint of a
    # router provisioned twice under slightly different names: each run mints
    # a NEW keypair and a NEW tunnel address, the old peer is left registered,
    # and the router only ever holds the LAST private key it was given. If it
    # ends up back on the older config, the hub sits waiting for a handshake
    # signed with a key that no longer exists -- which looks exactly like
    # "the router is offline", from a router you can log into all day.
    #
    # Cost nothing to compute and it was sitting in this report unseen: a
    # dead peer next to a live near-twin, two lines apart, spotted only by
    # eye.
    known_devices = set()
    try:
        # Imported here like everywhere else in this file. It was not, so
        # the NameError below was swallowed and every peer read as orphaned.
        from .devices_store import DevicesStore
        _ds = DevicesStore(devices_db)
        try:
            known_devices = {str(n) for n in _ds.names()}
        finally:
            _ds.close()
    except Exception:  # noqa: BLE001 — diagnostics must never fail to render
        pass

    orphans = sorted(n for n in leases_meta if n not in known_devices)
    twins = _near_duplicate_names(list(leases_meta))

    lines.append(f"Registered router peers ({len(leases_meta)}):")
    for name, m in sorted(leases_meta.items()):
        flag = ""
        if known_devices and name in orphans:
            flag = "   <-- NO monitored device uses this peer"
        lines.append(f"  {name}: ip={m.get('ip', '?')} "
                     f"pubkey={'set' if m.get('pubkey') else 'MISSING'}{flag}")
    if not leases_meta:
        lines.append("  (none)")
    if orphans and known_devices:
        lines.append("")
        lines.append(f"  {len(orphans)} peer(s) above have no monitored "
                     f"device. Usually left behind by a rename or a second")
        lines.append("  provisioning run. Harmless on their own, but see the "
                     "near-duplicate check below.")
    for a_name, b_name in twins:
        lines.append("")
        lines.append(f"  !! \"{a_name}\" and \"{b_name}\" are near-identical "
                     f"names holding SEPARATE tunnel keys.")
        lines.append("     Most likely the same physical router provisioned "
                     "twice. A router keeps only the")
        lines.append("     newest private key, so the other peer can never "
                     "hand-shake and its address will")
        lines.append("     answer on no port at all. If one of these is "
                     "'offline' while you can log into")
        lines.append("     the router fine, compare the router's own "
                     "/interface/wireguard public-key against")
        lines.append("     both entries here -- whichever it does NOT match "
                     "is the stale one.")
    lines.append("")

    roadwarriors = hub.get("roadwarriors") or {}
    lines.append(f"Registered Personal VPN peers ({len(roadwarriors)}):")
    for key, rw in sorted(roadwarriors.items()):
        lines.append(f"  {rw.get('label', key)}: org_id={rw.get('org_id', '?')} "
                     f"ip={rw.get('ip', '?')} "
                     f"pubkey={'set' if rw.get('pubkey') else 'MISSING'}")
    if not roadwarriors:
        lines.append("  (none)")
    lines.append("")

    vpn_groups = hub.get("vpn_groups") or {}
    lines.append(f"VPN site-to-site groups ({len(vpn_groups)}):")
    for main_name, group in sorted(vpn_groups.items()):
        lines.append(f"  {main_name} (main) — subnet {group.get('subnet', '?')}")
        for mname, m in sorted((group.get("members") or {}).items()):
            lines.append(f"    + {mname} (sub-unit) — subnet "
                         f"{m.get('subnet', '?')}")
    if not vpn_groups:
        lines.append("  (none)")
    lines.append("")

    def _try(cmd, timeout=8):
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").rstrip(), (r.stderr or "").rstrip()

    def run(label, cmd, timeout=8, snapshot=""):
        lines.append(f"--- {label}: {' '.join(cmd)} ---")
        try:
            code, out, err = _try(cmd, timeout)
            # `wg show` needs CAP_NET_ADMIN. This service does not run as
            # root, so the one command that answers "is this router reaching
            # the hub at all" was failing on every report -- and without it,
            # a router that cannot handshake looks exactly like one whose
            # link is down, or one that is switched off. sudo cannot help
            # (NoNewPrivileges), so use what root last read.
            if (snapshot and code != 0
                    and "not permitted" in (err + out).lower()):
                from .selfcheck import _status
                text, age = _status(snapshot)
                if text is not None:
                    lines.append(f"(read as root by mikromon-status.timer "
                                 f"{age:.0f}s ago)")
                    lines.append(text.rstrip() or "(no output)")
                    lines.append("")
                    return
            if out:
                lines.append(out)
            if code != 0:
                lines.append(f"(exit code {code}"
                             + (f": {err}" if err else "") + ")")
            elif not out:
                lines.append("(no output)")
        except FileNotFoundError:
            lines.append("(command not found — not installed on this server)")
        except Exception as exc:  # noqa: BLE001
            lines.append(f"(failed: {exc})")
        lines.append("")

    run("live WireGuard peer/handshake state", ["wg", "show", "wg0"],
        snapshot="wg0.txt")
    if any("not permitted" in ln.lower() for ln in lines[-4:]):
        # Say how to fix it, here, rather than leaving the most useful
        # section of the report permanently blank.
        lines.append("  To make the section above work, install the root "
                     "timer that reads it every 30 seconds:")
        lines.append("    sudo bash deploy/install.sh")
        lines.append("  It is the difference between knowing a router never "
                     "handshook and guessing.")
        lines.append("")
    run("reload service + path unit status",
        ["systemctl", "status", "--no-pager",
         "mikromon-wg-reload.service", "mikromon-wg-reload.path"])
    run("reload service recent log",
        ["journalctl", "-u", "mikromon-wg-reload.service", "-n", "40",
         "--no-pager"])
    run("kernel routing table", ["ip", "route", "show"])

    for label, path in (("peers file contents", peers_path),
                        ("routes file contents", routes_path)):
        lines.append(f"--- {label}: {path} ---")
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read().rstrip()
            lines.append(content if content else "(empty)")
        except Exception as exc:  # noqa: BLE001
            lines.append(f"(could not read: {exc})")
        lines.append("")

    return lines


def _build_vpn_router_diagnostics_lines(devices_db, defaults) -> list:
    """Live, per-router VPN diagnostics: for every device currently in a VPN
    group, what routes/firewall rule mikromon's own push logic WOULD push
    right now (recomputed the exact same way _push_vpn_routes_to does),
    side by side with what's actually on the router, read live over the
    API. This is the direct way to tell "the grouping bookkeeping says
    connected" from "the router genuinely has the route and firewall rule"
    — the two can drift apart if a router was offline when it should have
    been pushed to, or a push-logic change (like the forward-chain firewall
    rule) was never re-applied to an already-grouped pair. Bounded per
    router (a quick reachability probe first, same as _push_vpn_routes_to)
    so one offline router can't hang the whole report."""
    from .config import build_device
    from .device import DeviceError
    from .push import PushError, rw_device
    from .push.api import PushApi
    from .push.features import (_VPN_ROUTE_TAG, _VPN_FW_TAG, _HUB_TAG,
                                _HUB_PEERS)

    lines = ["", "=" * 70, "VPN site-to-site: per-router live state",
             "=" * 70, ""]
    if not devices_db:
        lines.append("(devices_db not configured — no VPN groups possible)")
        return lines
    hub = _hub_load(_hub_path(devices_db))
    groups = hub.get("vpn_groups") or {}
    if not groups:
        lines.append("(no VPN groups registered)")
        return lines
    names = []
    for main_name, group in groups.items():
        if main_name not in names:
            names.append(main_name)
        for member_name in (group.get("members") or {}):
            if member_name not in names:
                names.append(member_name)

    from .devices_store import DevicesStore
    try:
        ds = DevicesStore(devices_db)
    except Exception as exc:  # noqa: BLE001
        lines.append(f"(could not open devices.db: {exc})")
        return lines

    try:
        for name in names:
            lines.append(f"--- {name} ---")
            flat: dict = {}
            _prep_vpn_group(name, flat, devices_db)
            expected_subnets = flat.get("_vpn_other_subnets") or []
            hub_ip = flat.get("_vpn_hub_ip") or ""
            in_group = bool(flat.get("_vpn_in_group"))
            lines.append(f"  expects a route to each of: "
                        f"{', '.join(expected_subnets) or '(none)'} "
                        f"via {hub_ip or '?'}")
            raw = ds.raw(name)
            if raw is None:
                lines.append("  (not in devices.db — skipped)")
                lines.append("")
                continue
            cfg = build_device(raw, defaults)
            dev = rw_device(cfg)
            try:
                if not dev.reachable(timeout=4.0, attempts=1):
                    lines.append("  UNREACHABLE from this server right now "
                                 "— can't check its live routes/firewall.")
                    lines.append("")
                    continue
                api = PushApi(dev)
                try:
                    api.connect()
                    routes = api.fetch(("ip", "route"))
                    fw = api.fetch(("ip", "firewall", "filter"))
                    peers = api.fetch(_HUB_PEERS)
                except (DeviceError, PushError) as exc:
                    lines.append(f"  could not connect: {exc}")
                    lines.append("")
                    continue
            finally:
                dev.close()
            actual_routes = {r.get("dst-address"): r.get("gateway")
                             for r in routes
                             if str(r.get("comment", "")) == _VPN_ROUTE_TAG}
            lines.append("  actual mikromon-tagged routes on the router: "
                        + (", ".join(f"{k} via {v}"
                                     for k, v in sorted(actual_routes.items()))
                           or "(none)"))
            missing = [s for s in expected_subnets if s not in actual_routes]
            extra = [s for s in actual_routes if s not in expected_subnets]
            if missing:
                lines.append(f"  MISSING route(s): {', '.join(missing)} — "
                             f"click \"Refresh routes & firewall rule now\" "
                             f"on this router's VPN tab.")
            if extra:
                lines.append(f"  stale/extra route(s) that should have been "
                             f"removed: {', '.join(extra)}")
            if not missing and not extra and expected_subnets:
                lines.append("  routes: OK, match exactly.")
            fw_tags = {str(r.get("comment", "")) for r in fw
                      if str(r.get("comment", "")).startswith(_VPN_FW_TAG)
                      and str(r.get("disabled", "")).lower() != "true"}
            if in_group:
                if len(fw_tags) >= 2:
                    lines.append("  forward-chain firewall rule: present.")
                else:
                    lines.append("  forward-chain firewall rule: MISSING "
                                 "(or disabled) — this alone would cause "
                                 "exactly a stuck/timed-out ping across the "
                                 "VPN even with the route above correct. "
                                 "Click \"Refresh routes & firewall rule "
                                 "now\" on this router's VPN tab.")
                hub_peer = next(
                    (p for p in peers
                     if str(p.get("comment", "")).startswith(_HUB_TAG)), None)
                hub_subnet = flat.get("_vpn_hub_subnet") or "10.10.0.0/16"
                if hub_peer is None:
                    lines.append("  hub peer: not found (router isn't "
                                 "provisioned for the tunnel at all).")
                else:
                    allowed = str(hub_peer.get("allowed-address", "")).strip()
                    allowed_set = {a.strip() for a in allowed.split(",")
                                  if a.strip()}
                    want_set = {hub_subnet} | set(expected_subnets)
                    if allowed_set == want_set:
                        lines.append("  hub peer allowed-address: OK, "
                                     "includes every other site's subnet.")
                    else:
                        missing_allow = want_set - allowed_set
                        lines.append(
                            f"  hub peer allowed-address: {allowed or '(empty)'}"
                            f" — MISSING {', '.join(sorted(missing_allow)) or '(nothing missing, but has extra entries)'}. "
                            f"This is the #1 cause of an immediate \"host "
                            f"unreachable\" on an otherwise-correct route: "
                            f"WireGuard silently drops any reply/traffic "
                            f"sourced from a subnet not listed here. Click "
                            f"\"Refresh routes & firewall rule now\" on this "
                            f"router's VPN tab.")
            lines.append("")
    finally:
        ds.close()
    return lines


def _build_nextdns_diagnostics_lines(auth, devices_db, defaults) -> list:
    """Live NextDNS diagnostics: the platform API key's configured/not
    state, then for every device with NextDNS enabled, its assigned
    profile id side by side with the router's actual live /ip/dns
    use-doh-server value (read over the API) — the direct way to tell
    "mikromon thinks it's enabled" from "the router genuinely has it".
    Bounded per router (a quick reachability probe first) so one offline
    router can't hang the whole report."""
    from .config import build_device
    from .device import DeviceError
    from .push import PushError, rw_device
    from .push.api import PushApi
    from .push.features import (_DNSFORCE_TAG, _ND_TAG, _doh_supported,
                                _ros_version)

    lines = ["", "=" * 70, "NextDNS: per-router live state", "=" * 70, ""]
    nextdns_cfg = auth.get_nextdns() if auth else {}
    lines.append(f"platform API key: "
                f"{'configured' if nextdns_cfg.get('api_key') else 'NOT configured'}")
    lines.append(f"template profile to clone: "
                f"{nextdns_cfg.get('template_profile') or '(none)'}")
    if not devices_db:
        lines.append("(devices_db not configured — no routers to check)")
        return lines

    from .devices_store import DevicesStore
    try:
        ds = DevicesStore(devices_db)
    except Exception as exc:  # noqa: BLE001
        lines.append(f"(could not open devices.db: {exc})")
        return lines

    try:
        names = [n for n in ds.names() if (ds.raw(n) or {}).get("nextdns_enabled")]
        if not names:
            lines.append("(no routers have NextDNS enabled)")
            return lines
        for name in names:
            raw = ds.raw(name)
            profile_id = raw.get("nextdns_profile_id", "")
            lines.append(f"--- {name} ---")
            lines.append(f"  mikromon's own record: enabled=True "
                        f"profile_id={profile_id or '(none — inconsistent state)'}")
            cfg = build_device(raw, defaults)
            legacy = [p for p in cfg.nextdns_all_profile_ids()
                      if p != profile_id]
            if legacy:
                lines.append(f"  leftover per-uplink profiles from the "
                             f"retired multi-profile scheme: "
                             f"{', '.join(legacy)} — press \"Re-apply to this "
                             f"router\" on the DNS tab to delete them.")
            dev = rw_device(cfg)
            try:
                if not dev.reachable(timeout=4.0, attempts=1):
                    lines.append("  UNREACHABLE from this server right now "
                                 "— can't check its live DNS settings.")
                    lines.append("")
                    continue
                api = PushApi(dev)
                try:
                    api.connect()
                    major, minor, ver_str = _ros_version(api)
                    dns = api.fetch(("ip", "dns"))
                    switcher = [r for r in api.fetch(("system", "script"))
                                if str(r.get("comment", "")).startswith(_ND_TAG)]
                    switch_sched = [r for r in api.fetch(("system", "scheduler"))
                                    if str(r.get("comment", "")).startswith(_ND_TAG)]
                    # Everything above only proves the ROUTER resolves through
                    # NextDNS. Whether its CLIENTS do is decided by these three,
                    # and none of them were in this report before — which is
                    # why "NextDNS says this device is not using NextDNS" kept
                    # coming back with no way to tell what to look at.
                    forced = [r for r in api.fetch(("ip", "firewall", "nat"))
                              if str(r.get("comment", "")).startswith(_DNSFORCE_TAG)]
                    dhcp_nets = api.fetch(("ip", "dhcp-server", "network"))
                    try:
                        from .push.features import nextdns_doh_evidence
                        doh_seen, cache_n = nextdns_doh_evidence(api)
                    except (DeviceError, PushError):
                        doh_seen, cache_n = False, None
                    # If DoH turns out not to be running, the clock is the
                    # first thing to look at: DoH is HTTPS, TLS refuses a
                    # certificate that is not valid "now", and a router whose
                    # clock is wrong fails every DoH connection silently while
                    # plain DNS through `servers` carries on working — which
                    # is precisely the shape of the problem being chased.
                    clock = (api.fetch(("system", "clock")) or [{}])[0]
                    ntp = (api.fetch(("system", "ntp", "client")) or [{}])[0]
                except (DeviceError, PushError) as exc:
                    lines.append(f"  could not connect: {exc}")
                    lines.append("")
                    continue
            finally:
                dev.close()
            lines.append(f"  RouterOS: {ver_str}")
            if not _doh_supported(major, minor):
                lines.append("  DNS-over-HTTPS: NOT SUPPORTED — needs "
                             "RouterOS 7.1+. This is why the router's DNS "
                             "was never actually changed even though the "
                             "profile exists in NextDNS.")
                lines.append("")
                continue
            row = dns[0] if dns else {}
            live = str(row.get("use-doh-server", ""))
            expected = f"https://dns.nextdns.io/{profile_id}" if profile_id else ""
            lines.append(f"  live use-doh-server on the router: {live or '(empty)'}")
            if live == expected and expected:
                lines.append("  status: OK, matches the assigned profile.")
            else:
                lines.append(f"  status: MISMATCH — expected "
                             f"{expected or '(empty)'}. Press \"Re-apply to "
                             f"this router\" on the DNS tab to push it again.")
            if switcher or switch_sched:
                # Left over from the retired per-uplink scheme. Harmful, not
                # merely untidy: it rewrites use-doh-server every minute.
                lines.append("  RETIRED per-uplink DoH switcher still on this "
                             "router — it rewrites use-doh-server every "
                             "minute and will fight the setting above. Press "
                             "\"Re-apply to this router\" to remove it.")
            # Prerequisites confirmed live to each independently break
            # "NextDNS says enabled but isn't actually used", even with
            # use-doh-server itself matching above:
            #   - verify-doh-cert=yes without the DoH server's full CA
            #     chain manually imported into /certificate first (per
            #     MikroTik's own docs — NextDNS needs FOUR certificates for
            #     this) silently fails the DoH connection entirely, with NO
            #     fallback once DoH is configured. mikromon pushes "no" for
            #     exactly this reason (see nextdns_cloud_ops) — "yes" here
            #     now means this router still has a STALE config from
            #     before that fix and needs re-enabling.
            #   - an empty `servers` list leaves DoH with nothing to
            #     resolve dns.nextdns.io's OWN hostname with.
            #   - allow-remote-requests=false means only the router's own
            #     queries ever use it — every LAN client falls back to its
            #     own/ISP DNS, which is what NextDNS's setup-page checker
            #     reports as "this device is not using NextDNS".
            verify = str(row.get("verify-doh-cert", "")) or "(not set)"
            servers = str(row.get("servers", "")).strip() or "(empty)"
            remote = str(row.get("allow-remote-requests", "")) or "(not set)"
            verify_flag = (" — STALE: re-enable to push verify-doh-cert=no "
                          "(this needs a manually-imported CA chain to work "
                          "as \"yes\", which nothing here ever set up)"
                          if verify.lower() in ("yes", "true") else "")
            lines.append(f"  verify-doh-cert: {verify}{verify_flag}")
            lines.append(f"  servers (bootstrap resolver, needed to look up "
                         f"dns.nextdns.io itself): {servers}")
            lines.append(f"  allow-remote-requests (must be true/yes for LAN "
                         f"clients, not just the router itself, to use this): "
                         f"{remote}")

            # ---- do this router's CLIENTS actually reach NextDNS? ---------
            lines.append("  --- client side (the router itself can be perfect "
                         "and clients still bypass it) ---")
            enabled_forced = [r for r in forced
                              if str(r.get("disabled", "false")).lower()
                              not in ("true", "yes")]
            protos = sorted(str(r.get("protocol", "?")) for r in enabled_forced)
            if not forced:
                lines.append("  force-client-DNS NAT redirect: MISSING — any "
                             "client with its own resolver (handed out by "
                             "DHCP, or set by hand) talks straight past this "
                             "router and never touches NextDNS. Re-enable "
                             "NextDNS on the DNS tab to put the rules back.")
            elif not enabled_forced:
                lines.append(f"  force-client-DNS NAT redirect: present but "
                             f"DISABLED ({len(forced)} rule(s)) — same effect "
                             f"as missing. Enable them on the router, or "
                             f"re-enable NextDNS on the DNS tab.")
            else:
                lines.append(f"  force-client-DNS NAT redirect: present and "
                             f"enabled ({', '.join(protos)} port 53)")
            # A DHCP-served resolver that is not the router means every client
            # ASKS somewhere else first; the redirect above is then the only
            # thing dragging it back, and nothing at all catches DoH/DoT.
            served = []
            for net in dhcp_nets:
                addr = str(net.get("address", "?"))
                dns_srv = str(net.get("dns-server", "") or "").strip()
                served.append(f"{addr} -> {dns_srv or '(none set)'}")
            if served:
                lines.append("  DHCP hands clients these DNS servers:")
                for entry in served:
                    lines.append(f"      {entry}")
                offsite = [e for e in served
                           if e.split("-> ")[-1] not in ("(none set)",)
                           and not e.split("-> ")[-1].startswith(("10.", "192.168.",
                                                                  "172."))]
                if offsite:
                    lines.append("      ^ at least one points at a PUBLIC "
                                 "resolver, not this router. Clients obey it "
                                 "unless the NAT redirect above catches them, "
                                 "and nothing catches a client using "
                                 "DNS-over-HTTPS/TLS on its own.")
            else:
                lines.append("  DHCP server networks: none configured on this "
                             "router (clients get their DNS some other way).")
            if cache_n is not None:
                lines.append(f"  router's own DNS cache: {cache_n} entries "
                             + ("— the resolver is answering queries."
                                if cache_n > 0 else
                                "— EMPTY. Nothing has resolved through this "
                                "router at all: either no client is asking "
                                "it, or DoH itself is failing."))
                # The single most decisive line in this whole report.
                if doh_seen:
                    lines.append("  has the router looked up dns.nextdns.io? "
                                 "YES — it only ever does that in order to "
                                 "send a DNS-over-HTTPS query, so it is "
                                 "genuinely talking to NextDNS.")
                elif cache_n > 20:
                    lines.append(
                        f"  has the router looked up dns.nextdns.io? NO, and "
                        f"the cache holds {cache_n} other names. RouterOS "
                        f"must resolve that hostname through the ordinary "
                        f"`servers` before it can send a single DoH query, so "
                        f"this proves DoH is NOT being used despite "
                        f"use-doh-server being set — all {cache_n} answers "
                        f"came from the bootstrap resolver "
                        f"({str(row.get('servers', '')) or 'unset'}) instead. "
                        f"This is a router-side fault, not a client one.")
                else:
                    lines.append("  has the router looked up dns.nextdns.io? "
                                 "no, but the cache is too small to conclude "
                                 "anything from that yet.")
                rdate = str(clock.get("date", "") or "?")
                rtime = str(clock.get("time", "") or "?")
                ntp_on = str(ntp.get("enabled", "") or "not set")
                ntp_status = str(ntp.get("status", "") or "")
                lines.append(f"  router clock: {rdate} {rtime} "
                             f"(NTP enabled={ntp_on}"
                             + (f", status={ntp_status}" if ntp_status else "")
                             + ") — DoH is HTTPS, and TLS rejects a "
                               "certificate that is not valid at the router's "
                               "own idea of 'now'. A clock that is out fails "
                               "every DoH connection silently while plain DNS "
                               "keeps working. Compare this against the "
                               "report's own timestamp at the top.")
            lines.append("  NOTE: my.nextdns.io's \"this device is not using "
                         "NextDNS\" banner tests the MACHINE RUNNING THE "
                         "BROWSER, not this router. A PC with Secure DNS on "
                         "in Chrome/Edge, or Windows 11 DoH, resolves over "
                         "port 443 and bypasses everything above. Check the "
                         "profile's Logs tab instead: queries appearing there "
                         "prove the router IS using NextDNS.")
            lines.append("")
    finally:
        ds.close()
    return lines


# Management ports a healthy RouterOS box answers on. Which of these respond
# is what separates the three very different things "UNREACHABLE" can mean.
_REACH_PORTS = [(8728, "API"), (8729, "API-SSL"), (8291, "Winbox"),
                (22, "SSH"), (80, "WebFig"), (443, "WebFig HTTPS")]


def _why_unreachable(host: str, api_port: int, timeout: float = 2.0) -> list:
    """Work out WHY a device is unreachable, rather than only that it is.

    "Device UNREACHABLE" on its own means one thing: a TCP connection to the
    router's API port did not open. That covers three situations with nothing
    in common except the symptom —

      * the router is off, or its WireGuard tunnel to this hub is down, so
        nothing at that address answers at all;
      * the router is perfectly fine and reachable, but the API service
        specifically is disabled or address-restricted;
      * the address in mikromon is simply not this router any more.

    Confirmed live: a customer logged into the router from its own LAN while
    the dashboard called it offline, and there was no way to tell from here
    which of those it was. Knocking on the other management ports settles it,
    and needs no privileges — the reachability probe already opens exactly
    this kind of connection.
    """
    import socket as _socket

    ports = [(api_port, "API (configured)")] + [
        (p, lbl) for p, lbl in _REACH_PORTS if p != api_port]
    answered, refused, silent = [], [], []
    for port, label in ports:
        try:
            with _socket.create_connection((host, port), timeout=timeout):
                answered.append(f"{label}:{port}")
        except ConnectionRefusedError:
            # Something IS there and actively said no — the host is up and
            # routable, this port just is not listening.
            refused.append(f"{label}:{port}")
        except OSError:
            silent.append(f"{label}:{port}")

    out = []
    if answered:
        out.append("  ports answering: " + ", ".join(answered))
    if refused:
        out.append("  ports refusing (host IS up and routable): "
                   + ", ".join(refused))
    if silent:
        out.append("  ports silent (no reply at all): " + ", ".join(silent))

    api_answered = any(lbl.startswith("API (configured)") for lbl in answered)
    if api_answered:
        # Measured the API port open and then said it was shut. Whatever is
        # wrong is past the TCP layer -- the login, or a session that opens
        # and then stalls -- and neither is a connectivity problem.
        out.append("  VERDICT: the configured API port ANSWERED, so this is "
                   "not a connectivity problem at all — not the tunnel, not "
                   "the router being off, and not the API being closed. "
                   "Whatever is failing is past the TCP layer: the login is "
                   "being rejected, or the session opens and then stalls. "
                   "Check the router's own log for 'login failure ... via "
                   "api', and re-run Provision to reset the credentials on "
                   "both sides at once.")
    elif answered or refused:
        out.append("  VERDICT: the router IS reachable over the tunnel — "
                   "something answered. So this is NOT a tunnel or power "
                   "problem: the API port specifically is not accepting "
                   "connections. Check /ip service on the router (is `api` "
                   "disabled, on a different port, or restricted to an "
                   "address range that excludes this hub?), and that the "
                   "API port in mikromon matches.")
    else:
        out.append("  VERDICT: nothing at this address answers on any "
                   "management port. The router is either off, or its "
                   "WireGuard tunnel to this hub is down. Being able to log "
                   "into it from its own LAN does NOT rule the tunnel out — "
                   "that is a different path. Check the router's own "
                   "/interface/wireguard peer: last handshake, and that its "
                   "endpoint still points at this hub.")
    return out


def _build_diagnostics_report(auth, devices_db, state_file, metrics_db,
                              defaults) -> str:
    """Plain-text dump of every device's live monitoring state, across every
    company — see _serve_superadmin_diagnostics_download's docstring for why
    this exists. Reads state.json/metrics.db directly rather than through
    _device_view so it can show the RAW condition fields (pending/pending_n/
    severity/since) that matter for debugging, not just the filtered
    "problems" list a dashboard would show. Also includes hub/tunnel-level
    WireGuard diagnostics (_build_wg_diagnostics_lines), for every router in
    a VPN group a live expected-vs-actual comparison of its routes/firewall
    rule (_build_vpn_router_diagnostics_lines), and for every router with
    NextDNS enabled a live expected-vs-actual comparison of its DNS
    settings (_build_nextdns_diagnostics_lines) — everything needed to
    debug "can't reach a device", "VPN routing isn't working", and
    "NextDNS doesn't seem to be doing anything" in one downloadable file,
    without needing SSH access."""
    lines = [f"mikromon diagnostics — {time.strftime('%Y-%m-%d %H:%M:%S %Z')}",
             "=" * 70, ""]
    lines.extend(_build_wg_diagnostics_lines(devices_db))
    lines.extend(_build_vpn_router_diagnostics_lines(devices_db, defaults))
    lines.extend(_build_nextdns_diagnostics_lines(auth, devices_db, defaults))
    state = _load_state(state_file)
    devices_state = state.get("devices", {})

    mstore = None
    if metrics_db:
        try:
            mstore = MetricsStore(metrics_db)
        except Exception as exc:  # noqa: BLE001
            lines.append(f"(could not open metrics.db: {exc})")

    ds = None
    if devices_db:
        try:
            from .devices_store import DevicesStore
            ds = DevicesStore(devices_db)
        except Exception as exc:  # noqa: BLE001
            lines.append(f"(could not open devices.db: {exc})")

    orgs = auth.list_orgs_summary() if auth else []
    seen: set = set()

    # Two device entries pointing at the same physical router is silently
    # confusing in a way nothing here used to surface: each gets its own
    # tunnel IP, its own WireGuard key and its own generated login, so
    # provisioning one of them rewrites the credentials the OTHER one is
    # still polling with -- and that entry then fails to log in forever, for
    # no reason visible on its own page. Serial number is the reliable
    # giveaway; identity is a softer hint (two routers can share a name).
    def _duplicate_router_lines() -> list:
        by_serial: dict = {}
        by_identity: dict = {}
        for dev_name, node in devices_state.items():
            f = (node or {}).get("facts", {})
            serial = str(f.get("serial", "") or "").strip()
            ident = str(f.get("identity", "") or "").strip().lower()
            if serial:
                by_serial.setdefault(serial, []).append(dev_name)
            if ident:
                by_identity.setdefault(ident, []).append(dev_name)
        out = []
        # Two companies on one router on purpose: one rides on the other's
        # connection (hub "joined"), each with its own login. Not a mistake.
        try:
            joined = (_hub_load(_hub_path(devices_db)).get("joined") or {}
                      if devices_db else {})
        except Exception:  # noqa: BLE001 - a report must still render
            joined = {}
        for serial, names in sorted(by_serial.items()):
            if len(names) > 1:
                owners = {joined.get(n, n) for n in names}
                if len(owners) == 1:
                    out.append(f"  shared on purpose, serial {serial}: "
                               + ", ".join(sorted(names))
                               + f" (riding on {owners.pop()}'s connection)")
                    continue
                out.append(f"  SAME SERIAL {serial}: " + ", ".join(sorted(names)))
        for ident, names in sorted(by_identity.items()):
            if len(names) > 1 and not any(
                    set(names) <= set(v) for v in by_serial.values()
                    if len(v) > 1):
                out.append(f"  same identity \"{ident}\": "
                           + ", ".join(sorted(names)))
        if not out:
            return []
        return (["", "=" * 70,
                 "Possible duplicate devices (one router, two entries)",
                 "=" * 70, ""] + out
                + ["",
                   "  Each entry has its own tunnel IP, WireGuard key and",
                   "  generated login. Provisioning one of them resets the",
                   "  router's password, which then no longer matches the",
                   "  other entry — that entry fails to log in from then on.",
                   "  Delete whichever is the stale one on the Devices page.",
                   ""])

    lines.extend(_duplicate_router_lines())

    def _dump_device(name: str, org_label: str) -> None:
        seen.add(name)
        lines.append(f"=== {name} ({org_label}) ===")
        cfg = None
        if ds is not None:
            try:
                raw = ds.raw(name)
                if raw is not None:
                    from .config import build_device
                    cfg = build_device(raw, defaults)
            except Exception as exc:  # noqa: BLE001
                lines.append(f"  (could not load config: {exc})")
        if cfg is not None:
            lines.append(f"  host: {cfg.host}")
            enabled = [k for k in DEFAULT_CHECKS if cfg.check_enabled(k)]
            disabled = [k for k in DEFAULT_CHECKS if not cfg.check_enabled(k)]
            lines.append(f"  checks enabled : {', '.join(enabled) or '(none)'}")
            lines.append(f"  checks disabled: {', '.join(disabled) or '(none)'}")

        dnode = devices_state.get(name)
        if dnode is None:
            lines.append("  NO STATE ENTRY — this device has never been "
                         "successfully polled by the engine (or its name "
                         "doesn't match what the engine writes).")
            lines.append("")
            return

        facts = dnode.get("facts", {})
        updated = facts.get("updated")
        age = f"{time.time() - updated:.0f}s ago" if updated else "never"
        lines.append(f"  facts.updated: "
                     f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(updated)) if updated else '?'} "
                     f"({age})")
        lines.append(f"  model: {facts.get('model', '?')}  "
                     f"RouterOS: {facts.get('version', '?')}")

        if mstore is not None:
            try:
                latest = mstore.latest(name)
                up = latest.get(("up", ""))
                if up:
                    up_ts = time.strftime('%Y-%m-%d %H:%M:%S',
                                          time.localtime(up["ts"]))
                    lines.append(f"  latest 'up' sample: {up['value']} "
                                f"at {up_ts} ({time.time() - up['ts']:.0f}s ago)")
                else:
                    lines.append("  latest 'up' sample: none recorded")
            except Exception as exc:  # noqa: BLE001
                lines.append(f"  (could not read metrics: {exc})")

        conditions = dnode.get("conditions", {})
        reach_bad = conditions.get("reachability", {}).get("status") == "problem"
        auth_bad = conditions.get("api_error", {}).get("status") == "problem"
        if (reach_bad or auth_bad) and cfg is not None and cfg.host:
            lines.append("  --- why is this device not being polled? "
                         "(live probe) ---")
            if auth_bad and not reach_bad:
                # A DIFFERENT failure from unreachable, and the one most
                # easily misread as it: the tunnel is up and the API port is
                # open, the router is simply refusing the login. Confirmed
                # live from the router's own log --
                #   "login failure for user <x> from 10.10.0.1 via api"
                # -- while the dashboard showed the unit as a problem with no
                # hint that credentials were the cause.
                lines.append(f"  reachability is OK but the API is returning "
                             f"an error, which means the router ANSWERED and "
                             f"then rejected mikromon.")
                lines.append(f"  stored login for this device: "
                             f"{cfg.username or '(none set)'}"
                             + (" (separate push user: " + cfg.push_username
                                + ")" if cfg.push_username else ""))
                lines.append("  VERDICT: this is an AUTHENTICATION failure, "
                             "not a connectivity one. The password mikromon "
                             "has for this device no longer matches the "
                             "router. Check the router's own log for "
                             "'login failure for user ... via api'. Re-run "
                             "Provision from this device's page to reset the "
                             "login on the router AND store the new one here "
                             "in the same step — pasting an older saved "
                             "script sets a password this dashboard no "
                             "longer has.")
            try:
                lines.extend(_why_unreachable(cfg.host, cfg.api_port))
            except Exception as exc:  # noqa: BLE001 — never break the report
                lines.append(f"  (probe failed: {exc})")
            # A router that transmits while the hub never answers is either
            # using a key the hub does not know, or its packets are not
            # arriving at all. Those want opposite fixes and look identical
            # from here. The hub's half of the comparison is known, so print
            # it next to the command that produces the router's half.
            _hubd = {}
            try:
                _hubd = _hub_load(_hub_path(devices_db)) if devices_db else {}
            except Exception:  # noqa: BLE001
                _hubd = {}
            _meta = ((_hubd.get("leases_meta") or {}).get(name)) or {}
            hub_ip = _hubd.get("hub_ip", "")
            hub_port = str(_hubd.get("listen_port", "") or "51820")
            _want_key = _meta.get("pubkey") or ""
            if _want_key:
                lines.append("  --- tunnel key this hub expects from this "
                             "router ---")
                lines.append(f"  {_want_key}")
                lines.append("  On the router:  /interface/wireguard/print "
                             "detail where name=mikromon")
                lines.append("  If its public-key does NOT match the line "
                             "above, the hub is discarding every packet this")
                lines.append("  router sends and will never answer — which "
                             "looks exactly like a dead link. Fix it without")
                lines.append("  re-provisioning (no new keys, no site "
                             "visit):")
                lines.append(f"      python tools/set_router_key.py "
                             f"\"{name}\" <the router's public-key>")
                lines.append("  If it DOES match, the keys are fine and the "
                             "packets are not getting through: check the")
                lines.append("  site's firewall for outbound UDP to "
                             f"{hub_ip or 'this hub'}:"
                             f"{hub_port or '51820'}.")
        if not conditions:
            lines.append("  conditions: (empty — nothing has ever been "
                         "tracked for this device)")
        else:
            lines.append("  conditions:")
            for key in sorted(conditions):
                cond = conditions[key]
                since = cond.get("since")
                since_str = (time.strftime('%Y-%m-%d %H:%M:%S',
                                           time.localtime(since))
                            if since else "?")
                lines.append(
                    f"    {key}: status={cond.get('status', '?')} "
                    f"level={cond.get('level', '-')} "
                    f"pending={cond.get('pending', '-')}"
                    f"({cond.get('pending_n', 0)}) "
                    f"since={since_str} "
                    f"title={cond.get('title', '') !r}")
        lines.append("")

    try:
        if orgs and ds is not None:
            for org in orgs:
                for name in ds.names_for_org(org["id"]):
                    _dump_device(name, org["name"])
            # Anything with state but no matching devices-db row/org
            # (orphaned or YAML-mode) — still worth showing, not silently
            # dropped from the report.
            for name in sorted(devices_state):
                if name not in seen:
                    _dump_device(name, "no matching org/device record")
        else:
            for name in sorted(devices_state):
                _dump_device(name, "YAML mode — no per-org devices DB")
    finally:
        if ds is not None:
            ds.close()
        if mstore is not None:
            mstore.close()

    return "\n".join(lines)


# ============================ rendering ====================================
def _throughput_chart(rx_pts, tx_pts, width=284) -> str:
    """SVG throughput chart: RX (blue) + TX (orange) lines, time axis, peak marker,
    and hover tooltip showing exact values at the cursor position."""
    all_vals = [v for _, v in rx_pts + tx_pts]
    if not all_vals:
        return ""
    plot_h = 52
    pad_t, pad_b = 14, 22
    total_h = plot_h + pad_t + pad_b
    now_t = time.time()
    win = 3600.0
    since_t = now_t - win
    hi = max(all_vals) or 1.0
    cid = f"tc{id(rx_pts) & 0xFFFFFFFF:08x}"  # unique per chart on the page

    def xp(ts):
        return max(0.0, min(float(width), (ts - since_t) / win * width))

    def yp(v):
        return pad_t + plot_h - v / hi * plot_h

    def polyline(pts, color):
        visible = [(ts, v) for ts, v in pts if since_t - 120 <= ts <= now_t + 60]
        if len(visible) < 2:
            return ""
        coords = " ".join(f"{xp(ts):.1f},{yp(v):.1f}" for ts, v in visible)
        return (f'<polyline fill="none" stroke="{color}" stroke-width="1.5" '
                f'stroke-linejoin="round" stroke-linecap="round" points="{coords}"/>')

    # grid lines at 25 / 50 / 75 %
    grid = "".join(
        f'<line x1="0" y1="{yp(hi * f):.1f}" x2="{width}" y2="{yp(hi * f):.1f}" '
        f'stroke="#f1f5f9" style="stroke:var(--border)" stroke-width="1"/>'
        for f in (0.25, 0.5, 0.75, 1.0))

    # static peak marker (RX only)
    peak_html = ""
    if rx_pts:
        peak_ts, peak_v = max(rx_pts, key=lambda p: p[1])
        if peak_v > 0 and since_t <= peak_ts <= now_t:
            px, py = xp(peak_ts), yp(peak_v)
            t_s = time.localtime(peak_ts)
            t_lbl = f"{t_s.tm_hour:02d}:{t_s.tm_min:02d}"
            v_lbl = human_bps(peak_v)
            if px >= width / 2:
                anch, label_x = "end", min(px - 4, float(width) - 2)
            else:
                anch, label_x = "start", max(px + 4, 2.0)
            peak_html = (
                f'<line x1="{px:.1f}" y1="{pad_t}" x2="{px:.1f}" y2="{pad_t + plot_h}" '
                f'stroke="#2563eb" stroke-width="0.8" stroke-dasharray="3,2" opacity="0.45"/>'
                f'<circle cx="{px:.1f}" cy="{py:.1f}" r="3" fill="#2563eb"/>'
                f'<text x="{label_x:.1f}" y="{pad_t - 3}" text-anchor="{anch}" '
                f'font-size="9" fill="#2563eb" font-family="system-ui,sans-serif">'
                f'{t_lbl} {v_lbl}</text>')

    # x-axis
    axis = (f'<line x1="0" y1="{pad_t + plot_h + 1}" x2="{width}" '
            f'y2="{pad_t + plot_h + 1}" stroke="#e2e8f0" style="stroke:var(--border)" stroke-width="1"/>')
    for mins_ago, lbl in [(60, "-1h"), (45, "-45m"), (30, "-30m"), (15, "-15m"), (0, "now")]:
        lx = xp(now_t - mins_ago * 60)
        anch = "start" if mins_ago == 60 else ("end" if mins_ago == 0 else "middle")
        axis += (
            f'<line x1="{lx:.1f}" y1="{pad_t + plot_h}" x2="{lx:.1f}" '
            f'y2="{pad_t + plot_h + 3}" stroke="#cbd5e1" stroke-width="1"/>'
            f'<text x="{lx:.1f}" y="{pad_t + plot_h + 14}" text-anchor="{anch}" '
            f'font-size="9" fill="#94a3b8" font-family="system-ui,sans-serif">{lbl}</text>')

    # ── hover: crosshair + tooltip ────────────────────────────────────────────
    crosshair = (
        f'<line id="{cid}h" x1="0" y1="{pad_t}" x2="0" y2="{pad_t + plot_h}" '
        f'stroke="#64748b" stroke-width="0.8" stroke-dasharray="3,2" '
        f'opacity="0" pointer-events="none"/>')
    # dots on each line at the hover position
    dot_rx = (f'<circle id="{cid}dr" cx="0" cy="0" r="3.5" fill="#2563eb" '
              f'opacity="0" pointer-events="none"/>')
    dot_tx = (f'<circle id="{cid}dt" cx="0" cy="0" r="3.5" fill="#f97316" '
              f'opacity="0" pointer-events="none"/>')
    # tooltip box: time + DL + UL
    tooltip = (
        f'<g id="{cid}tip" opacity="0" pointer-events="none">'
        f'<rect id="{cid}bg" x="0" y="0" width="116" height="46" rx="5" '
        f'fill="#1e293b" opacity="0.9"/>'
        f'<text id="{cid}tt" x="8" y="13" font-size="9" fill="#94a3b8" '
        f'font-family="system-ui,sans-serif"></text>'
        f'<text id="{cid}tdl" x="8" y="28" font-size="10.5" fill="#60a5fa" '
        f'font-weight="600" font-family="system-ui,sans-serif"></text>'
        f'<text id="{cid}tul" x="8" y="42" font-size="10.5" fill="#fb923c" '
        f'font-weight="600" font-family="system-ui,sans-serif"></text>'
        f'</g>')
    # overlay captures mouse events (fill="none" + pointer-events="all" is
    # more reliable than fill="transparent" across browsers)
    overlay = (
        f'<rect id="{cid}ov" x="0" y="{pad_t}" width="{width}" height="{plot_h}" '
        f'fill="none" pointer-events="all" cursor="crosshair"/>')

    rx_json = json.dumps([[ts, v] for ts, v in rx_pts])
    tx_json = json.dumps([[ts, v] for ts, v in tx_pts])

    # Script goes AFTER </svg> so it runs in normal HTML context, not SVG
    # foreign-content mode where script execution is unreliable.
    script = (
        f'<script type="text/javascript">(function(){{'
        f'var C="{cid}",W={width},PT={pad_t},PH={plot_h},'
        f'ST={since_t:.3f},HI={hi:.6f};'
        f'var RX={rx_json},TX={tx_json};'
        f'function xp(ts){{return Math.max(0,Math.min(W,(ts-ST)/3600*W));}}'
        f'function yp(v){{return PT+PH-v/HI*PH;}}'
        f'function near(data,ts){{'
        f'var b=null,bd=1e18;'
        f'for(var i=0;i<data.length;i++){{'
        f'var dd=Math.abs(data[i][0]-ts);if(dd<bd){{bd=dd;b=data[i];}}}}'
        f'return b;}}'
        f'function hbps(v){{'
        f'if(v>=1e9)return (v/1e9).toFixed(2)+" Gbit/s";'
        f'if(v>=1e6)return (v/1e6).toFixed(2)+" Mbit/s";'
        f'if(v>=1e3)return (v/1e3).toFixed(0)+" Kbit/s";'
        f'return v.toFixed(0)+" bit/s";}}'
        f'var ov=document.getElementById(C+"ov");'
        f'if(!ov)return;'
        f'var xh=document.getElementById(C+"h"),'
        f'elDR=document.getElementById(C+"dr"),'
        f'elDT=document.getElementById(C+"dt"),'
        f'tip=document.getElementById(C+"tip"),'
        f'bg=document.getElementById(C+"bg"),'
        f'elTT=document.getElementById(C+"tt"),'
        f'elDL=document.getElementById(C+"tdl"),'
        f'elUL=document.getElementById(C+"tul");'
        f'function show(){{'
        f'xh.setAttribute("opacity","1");'
        f'tip.setAttribute("opacity","1");}}'
        f'function hide(){{'
        f'xh.setAttribute("opacity","0");'
        f'elDR.setAttribute("opacity","0");'
        f'elDT.setAttribute("opacity","0");'
        f'tip.setAttribute("opacity","0");}}'
        f'ov.addEventListener("mousemove",function(e){{'
        # Use r.width (actual rendered px) to convert mouse→SVG units, so the
        # chart works correctly whether the SVG is scaled by CSS or not.
        f'var r=ov.getBoundingClientRect();'
        f'if(!r.width)return;'
        f'var mx=(e.clientX-r.left)/r.width*W;'  # SVG units
        f'var ts=ST+mx/W*3600;'
        f'var p0=near(RX,ts),p1=near(TX,ts);'
        # Snap crosshair to nearest data point so the line, dots, time and
        # values all move together — avoids the "stuck" look between samples.
        f'var snapTs=ts;'
        f'if(p0&&p1){{snapTs=Math.abs(p0[0]-ts)<=Math.abs(p1[0]-ts)?p0[0]:p1[0];}}'
        f'else if(p0){{snapTs=p0[0];}}'
        f'else if(p1){{snapTs=p1[0];}}'
        f'var sx=xp(snapTs);'
        f'xh.setAttribute("x1",sx);xh.setAttribute("x2",sx);'
        f'if(p0){{elDR.setAttribute("cx",xp(p0[0]));elDR.setAttribute("cy",yp(p0[1]));elDR.setAttribute("opacity","1");}}'
        f'if(p1){{elDT.setAttribute("cx",xp(p1[0]));elDT.setAttribute("cy",yp(p1[1]));elDT.setAttribute("opacity","1");}}'
        f'var dd=new Date(snapTs*1000),'
        f'hh=dd.getHours().toString().padStart(2,"0"),'
        f'mn=dd.getMinutes().toString().padStart(2,"0");'
        f'elTT.textContent=hh+":"+mn;'
        f'elDL.textContent="↓ "+(p0?hbps(p0[1]):"—");'
        f'elUL.textContent="↑ "+(p1?hbps(p1[1]):"—");'
        f'var tx2=sx+8,ty2=PT;'
        f'if(tx2+120>W)tx2=sx-122;'
        f'bg.setAttribute("x",tx2);bg.setAttribute("y",ty2);'
        f'elTT.setAttribute("x",tx2+8);elTT.setAttribute("y",ty2+13);'
        f'elDL.setAttribute("x",tx2+8);elDL.setAttribute("y",ty2+28);'
        f'elUL.setAttribute("x",tx2+8);elUL.setAttribute("y",ty2+42);'
        f'show();'
        f'}});'
        f'ov.addEventListener("mouseleave",hide);'
        f'}})();</script>')

    return (
        f'<svg id="{cid}" viewBox="0 0 {width} {total_h}" '
        f'width="{width}" height="{total_h}" style="display:block;overflow:visible">'
        + grid + axis
        + polyline(rx_pts, "#2563eb") + polyline(tx_pts, "#f97316")
        + peak_html
        + crosshair + dot_rx + dot_tx + tooltip + overlay
        + '</svg>'   # ← SVG closes here; script is in HTML context below
        + script
    )


# _PAGE_CSS, _nav, _who, _header, _page — imported from web_shared

# Conditions that mean an uplink this site pays for is not carrying
# traffic. Deliberately only these: the point of the middle state is to be
# rare enough that seeing it means something.
_PARTIAL_KEYS = ("wan_failover", "wan_link:")


def _severity(d) -> str:
    """The headline device status: crit (Offline), warn (Partial) or ok.

    Offline means the router itself cannot be reached. Partial means it CAN,
    but one of its WAN uplinks is down -- running on backup, or a backup line
    that has failed. Everything else stays Healthy.

    This was two-valued for a long time, on the reasoning that most warnings
    are the router behaving correctly (failing over IS the feature working)
    and an amber badge for that is a suggestion to go look rather than a
    verdict. That still holds for CPU, temperature and the rest, which is why
    they do not appear here.

    A lost uplink is different in kind. The site is paying for two lines and
    running on one, with no redundancy left, and nothing about the row said
    so -- it read "Healthy" next to a silent alert count. That is the case
    the middle state exists for.
    """
    if not d["up"]:
        return "crit"
    for p in d.get("problems") or []:
        key = str(p.get("key", ""))
        if any(key == k or key.startswith(k) for k in _PARTIAL_KEYS):
            return "warn"
    return "ok"


# How recent a config change must be to be blamed for a router going offline.
_CHANGE_BLAME_MINUTES = 10
# How many OTHER routers must be down at the same time to call it a wider outage.
_AREA_OUTAGE_MIN = 2


def _diagnose(up, internet_down, mins_since_change, others_down):
    """Best-effort verdict for WHY a device looks unhealthy, so the owner can
    tell a self-inflicted change from an ISP/area problem. Returns
    (kind, message) or None when there's nothing to flag.

      * "change"   — went down right after a config push (likely the push)
      * "internet" — router is up but its own WAN/uplink is down (ISP)
      * "area"     — several routers down at once (wider/regional outage)
      * "offline"  — down, but nothing points to a cause
    """
    if up and not internet_down:
        return None
    if not up:
        if others_down >= _AREA_OUTAGE_MIN:
            return ("area",
                    f"{others_down} other routers are offline at the same time — "
                    "this looks like a wider network or ISP outage in the area, "
                    "not a change you made. Wait for the upstream to recover.")
        if mins_since_change is not None \
                and mins_since_change <= _CHANGE_BLAME_MINUTES:
            return ("change",
                    f"This router went unreachable about {mins_since_change} min "
                    "after a configuration change was pushed to it — that change "
                    "is the most likely cause. If Safe mode was on, the router "
                    "puts its previous settings back by itself within about two "
                    "minutes; otherwise restore the latest backup from "
                    "Maintenance → Backups.")
        return ("offline",
                "The router isn't responding and nothing points to a recent "
                "change or a wider outage — most likely its power, the device "
                "itself, or its internet uplink being down.")
    return ("internet",
            "The router itself is reachable, but its internet / WAN link is down "
            "— that's an upstream (ISP) problem, not a configuration change.")


def _diagnosis_box(diag) -> str:
    if not diag:
        return ""
    kind, msg = diag
    color = {"change": "#dc2626", "internet": "#0369a1", "area": "#7c3aed",
             "offline": "#b45309"}.get(kind, "#475569")
    return (f'<div class="box" style="border-left:4px solid {color}">'
            f'<h2>What\'s likely wrong</h2><p>{esc(msg)}</p></div>')


def _wan_unhealthy(d) -> bool:
    keys = {p["key"] for p in d["problems"]}
    return (not d["up"]) or any("wan" in k or "internet" in k for k in keys)


# Round-trip from THIS SERVER to a router, over the tunnel. Past this it is
# worth saying out loud: a WireGuard hop inside one country lands well under
# it, so a router sitting above this is either genuinely far away or its link
# is struggling, and either way the routers under it are not comparable.
_LATENCY_WARN_MS = 250


def _fleet_summary(devs) -> dict:
    """At-a-glance dashboard counters derived from the live device views."""
    total = len(devs)
    online = sum(1 for d in devs if d["up"])
    alerts = sum(len(d["problems"]) for d in devs)
    # Averaged over ONLINE routers only. An unreachable one has no latency to
    # contribute -- folding in a zero would quietly pull the fleet average
    # down at exactly the moment something is wrong.
    lat = [d["metrics"]["latency_ms"] for d in devs
           if d["up"] and d.get("metrics", {}).get("latency_ms") is not None]
    slow = sorted(d["device"] for d in devs
                  if d["up"]
                  and (d.get("metrics", {}).get("latency_ms") or 0)
                  >= _LATENCY_WARN_MS)
    down = sorted(d["device"] for d in devs if not d["up"])
    return {"total": total, "online": online, "offline": total - online,
            "alerts": alerts,
            "latency_avg": round(sum(lat) / len(lat), 1) if lat else None,
            "latency_worst": round(max(lat), 1) if lat else None,
            "slow": slow, "down": down}


def _fleet_status_strip(summary) -> str:
    """The line across the top of the dashboard: how far away the fleet feels,
    and whether anything is at risk right now.

    Deliberately says something in the healthy case too. A strip that only
    appears when there is bad news is a strip nobody learns to read, and its
    silence is ambiguous -- "all clear" and "not measuring" look identical."""
    avg = summary.get("latency_avg")
    if avg is None:
        lat = ('<span class="fs-lat fs-muted">latency: no readings yet</span>')
    else:
        worst = summary.get("latency_worst")
        cls = "warn" if avg >= _LATENCY_WARN_MS else ""
        lat = (f'<span class="fs-lat {cls}" title="Average round trip from '
               f'this server to each online router, over the tunnel. '
               f'Slowest right now: {worst:g} ms.">'
               f'<b>{avg:g} ms</b> avg latency</span>')

    risks = []
    if summary.get("down"):
        names = summary["down"]
        risks.append(("crit", f"{len(names)} offline: "
                      + ", ".join(esc(n) for n in names[:3])
                      + ("…" if len(names) > 3 else "")))
    if summary.get("slow"):
        names = summary["slow"]
        risks.append(("warn", f"{len(names)} slow (&ge;{_LATENCY_WARN_MS} ms): "
                      + ", ".join(esc(n) for n in names[:3])
                      + ("…" if len(names) > 3 else "")))
    if risks:
        level = "crit" if any(r[0] == "crit" for r in risks) else "warn"
        body = " &middot; ".join(t for _l, t in risks)
        risk = (f'<span class="fs-risk {level}">'
                f'<span class="fs-dot"></span>{body}</span>')
    else:
        risk = ('<span class="fs-risk ok"><span class="fs-dot"></span>'
                'No units at risk</span>')
    return f'<div class="fleet-strip">{lat}{risk}</div>'


def _stat_chip(num, lbl, cls="", onclick="") -> str:
    """One dashboard counter. With `onclick` it becomes a real button — used
    by Suggestions, whose number is only useful if you can open what it is
    counting."""
    if onclick:
        return (f'<button type="button" class="chip {cls} chip-btn" '
                f'onclick="{onclick}" aria-expanded="false" id="sgChip">'
                f'<div class="chip-num">{num}</div>'
                f'<div class="chip-lbl">{esc(lbl)} &#9662;</div></button>')
    return (f'<div class="chip {cls}"><div class="chip-num">{num}</div>'
            f'<div class="chip-lbl">{esc(lbl)}</div></div>')


# ----- SVG charts (pure-stdlib, no JS libraries) ---------------------------
def _donut(title, segments, size=128) -> str:
    """A donut chart. `segments` = list of (label, value, color)."""
    total = sum(v for _, v, _ in segments)
    r, sw = size / 2 - 12, 13
    cx = cy = size / 2
    circ = 2 * math.pi * r
    arcs, offset = [], 0.0
    track = (f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
             f'stroke="var(--border)" stroke-width="{sw}"/>')
    for _label, val, color in segments:
        if val <= 0:
            continue
        dash = (val / total) * circ if total else 0
        arcs.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" '
            f'stroke-width="{sw}" stroke-dasharray="{dash:.2f} {circ - dash:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" '
            f'transform="rotate(-90 {cx} {cy})"/>')
        offset += dash
    center = (f'<text x="{cx}" y="{cy - 2}" text-anchor="middle" '
              f'font-size="26" font-weight="700" fill="var(--text)">{total}</text>'
              f'<text x="{cx}" y="{cy + 16}" text-anchor="middle" font-size="10" '
              f'fill="var(--text-muted)">total</text>')
    legend = "".join(
        f'<div class="lg"><span class="sw" style="background:{color}"></span>'
        f'{esc(lbl)} <b>{val}</b></div>' for lbl, val, color in segments)
    return (f'<div class="chart"><div class="ct">{esc(title)}</div>'
            f'<svg width="{size}" height="{size}" viewBox="0 0 {size} {size}">'
            f'{track}{"".join(arcs)}{center}</svg>'
            f'<div class="legend">{legend}</div></div>')


def _gauge(label, pct, unit="%", good_high=False) -> str:
    """A horizontal gauge bar, colored by how alarming the value is."""
    pct = max(0, min(100, pct))
    bad = (pct < 20) if good_high else (pct > 85)
    warn = (pct < 40) if good_high else (pct > 65)
    color = "#dc2626" if bad else ("#d97706" if warn else "#16a34a")
    return (f'<div class="gauge"><div class="gl">{esc(label)}'
            f'<span>{pct:.0f}{unit}</span></div>'
            f'<div class="gbar"><i style="width:{pct:.0f}%;background:{color}"></i>'
            f'</div></div>')


def _render_noc_charts(devs) -> str:
    # Just Status (up/down) and Failover (WAN uplink health) — a separate
    # "Health" donut used to sit between these, split Normal/Warning/Error,
    # but severity is two-valued now (see _severity), which made it an
    # exact duplicate of this Status chart.
    online = sum(1 for d in devs if d["up"])
    status = [("Online", online, "#16a34a"), ("Offline", len(devs) - online, "#dc2626")]
    wan = {"full": 0, "partial": 0, "down": 0}
    for d in devs:
        wan[d["wan_health"]] += 1
    failover = [("Full WAN", wan["full"], "#16a34a"),
                ("On backup", wan["partial"], "#d97706"),
                ("No WAN", wan["down"], "#dc2626")]
    return (f'<div class="charts">{_donut("Status", status)}'
            f'{_donut("Failover", failover)}</div>')


_DASH_STATUS_BADGE = {"ok": ("ok", "Healthy"),
                      "warn": ("warn", "Partial"),
                      "crit": ("crit", "Offline")}


def _status_badge(d) -> tuple:
    """(css class, label, tooltip) for a router's headline status. A router
    restarted from the dashboard reads Restarting, in amber, while it comes
    back -- it is offline because somebody restarted it, not broken."""
    if d.get("restarting"):
        rs = d["restarting"]
        until = time.strftime("%H:%M", time.localtime(float(rs["until"])))
        return ("warn", "Restarting",
                f'{rs.get("what") or "Restarted from the dashboard"}. Offline '
                f'alerts are held until {until}.')
    cls, label = _DASH_STATUS_BADGE[_severity(d)]
    return cls, label, ""


def _dash_device_rows(devs) -> str:
    rows = []
    for d in devs:
        sev = _severity(d)
        cls, label, tip = _status_badge(d)
        tip_attr = f' title="{esc(tip)}"' if tip else ""
        n_alerts = len(d["problems"])
        link = f'/device?name={quote(d["device"])}'
        # Amber whenever there is anything to read, red only when the router
        # is down. Grey-on-grey made a real count look like a column heading.
        # Clicking lands on that router's own Active Problems, which is the
        # question anyone asks next -- "three what, on which one?"
        abadge = "crit" if cls == "crit" else "warn"
        alert_html = (
            f'<a class="alert-badge {abadge}" href="{link}#alerts" '
            f'title="See the {n_alerts} open alert'
            f'{"" if n_alerts == 1 else "s"} for this router">'
            f'&#9650; {n_alerts}</a>'
            if n_alerts else '<span class="muted">&mdash;</span>')
        rows.append(
            f'<tr data-name="{esc(d["device"].lower())}" data-sev="{sev}">'
            f'<td class="dt-name"><a href="{link}"><span class="dt-ic">'
            f'&#9638;</span>{esc(d["device"])}</a></td>'
            f'<td><span class="badge {cls}"{tip_attr}>{label}</span></td>'
            f'<td>{alert_html}</td>'
            f'<td class="dt-view"><a href="{link}">View &rarr;</a></td>'
            f'</tr>')
    return "".join(rows)


_DASH_CSS = """
*{box-sizing:border-box}
body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:var(--bg);
  color:var(--text)}
a{color:var(--accent);text-decoration:none}
.muted{color:var(--text-faint);font-size:12px}
/* The first-visit welcome card. Its classes live in the shared page
   stylesheet, which this page does not load, so it drew as bare text with
   browser-default buttons. Scoped under .tipcard so nothing else here picks
   them up. */
.tipcard{background:var(--accent-soft);border:1px solid var(--border);
  border-left:4px solid var(--accent);border-radius:10px;padding:18px 20px;
  margin:0 0 18px;box-shadow:var(--shadow)}
.tipcard .tiphead{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.tipcard .tiphead h2{font-size:17px;color:var(--text)}
.tipcard .tipbadge{font-size:10.5px;font-weight:700;text-transform:uppercase;
  letter-spacing:.09em;color:#fff;background:var(--accent-fill);padding:3px 8px;
  border-radius:20px}
.tipcard .gsteps{counter-reset:gstep;list-style:none;padding:0;font-size:14px;
  color:var(--text)}
.tipcard .gsteps li{position:relative;padding-left:34px;margin-bottom:9px;
  line-height:1.55}
.tipcard .gsteps li::before{counter-increment:gstep;content:counter(gstep);
  position:absolute;left:0;top:1px;width:23px;height:23px;border-radius:50%;
  background:var(--accent-fill);color:#fff;font-size:12px;font-weight:700;
  display:flex;align-items:center;justify-content:center}
.tipcard .actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.tipcard .btn{background:var(--accent-fill);color:#fff;border:0;padding:8px 15px;
  border-radius:7px;cursor:pointer;font:inherit;font-weight:600}
.tipcard .btn:hover{background:var(--accent-fill-hover)}
.tipcard .btn.ghost{background:var(--surface);color:var(--text);
  border:1px solid var(--border)}
.tipcard .btn.ghost:hover{background:var(--surface-2)}
/* ── main column (the sidebar itself is _SHELL_CSS, shared with every
   other page via _header/_page) ─────────────────── */
.dash-main{padding:22px 28px 40px}
.dash-topbar{display:flex;align-items:center;justify-content:space-between;
  gap:16px;margin-bottom:18px;flex-wrap:wrap}
.dash-topbar h1{font-size:21px;margin:0;color:var(--text);flex-shrink:0}
/* The fleet strip fills the gap between the title and the search box. It is
   allowed to shrink and hide its overflow rather than push the search off the
   row -- on a narrow window the search box is the more useful of the two. */
.fleet-strip{display:flex;align-items:center;gap:16px;flex:1;min-width:0;
  overflow:hidden;font-size:13px;color:var(--text-muted);white-space:nowrap}
.fleet-strip b{color:var(--text);font-weight:600}
.fs-lat.warn b{color:var(--warn,#b45309)}
.fs-lat.fs-muted{color:var(--text-faint)}
.fs-risk{display:inline-flex;align-items:center;gap:7px;overflow:hidden;
  text-overflow:ellipsis}
.fs-dot{width:8px;height:8px;border-radius:50%;flex-shrink:0;
  background:var(--text-faint)}
.fs-risk.ok .fs-dot{background:#16a34a}
.fs-risk.warn{color:var(--warning-text)}
.fs-risk.warn .fs-dot{background:#d97706}
.fs-risk.crit{color:var(--danger-text)}
.fs-risk.crit .fs-dot{background:#dc2626}
@media(max-width:900px){.fleet-strip{display:none}}
.dash-top-right{display:flex;align-items:center;gap:10px}
.dash-search{font:inherit;padding:8px 12px;border:1px solid var(--border);
  border-radius:9px;background:var(--surface);color:var(--text);width:220px}
.dash-search:focus{outline:2px solid var(--accent-soft);border-color:var(--accent)}
/* ── stat chips ──────────────────────────────────── */
.dash-chips{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:18px}
/* Content centred top to bottom: the chips stretch to the tallest one in the
   row, and the Suggestions chip (a button, which centres by itself) sat lower
   than the plain counters beside it. */
.chip{background:var(--surface);border:1px solid var(--border);
  border-radius:12px;padding:14px 22px;box-shadow:var(--shadow);min-width:110px;
  display:flex;flex-direction:column;justify-content:center}
.chip-num{font-size:26px;font-weight:800;color:var(--text);line-height:1}
.chip-lbl{font-size:11px;color:var(--text-faint);text-transform:uppercase;
  letter-spacing:.05em;margin-top:6px;font-weight:600}
.chip.info .chip-num{color:var(--accent)}
.chip.red .chip-num{color:var(--danger-text)}
/* The two wider blocks beside the counters. They carry a pair of values and
   a caption rather than one big number, so they get their own sizing instead
   of stretching the counter chips out of shape. */
.chip-wide{flex:2;min-width:190px}
.chip-link{text-decoration:none;display:block}
.chip-link:hover{border-color:var(--accent)}
.chip-pair{display:flex;gap:14px;align-items:baseline;font-size:17px;
  font-weight:700;color:var(--text);line-height:1.1;margin-top:2px}
.chip-dn{color:var(--accent)}
.chip-up{color:var(--success-text)}
.chip-sub{font-size:11px;color:var(--text-faint);margin-top:4px;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chip-sub a{color:var(--accent);text-decoration:none}
.chip-sub a:hover{text-decoration:underline}
/* ── donut chart cards ───────────────────────────── */
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));
  gap:14px;margin-bottom:18px}
.chart{background:var(--surface);border:1px solid var(--border);
  border-radius:12px;padding:16px;box-shadow:var(--shadow);
  display:flex;flex-direction:column;align-items:center}
.chart .ct{font-size:11px;font-weight:700;color:var(--text-faint);
  text-transform:uppercase;letter-spacing:.06em;margin-bottom:6px;
  align-self:flex-start}
.legend{margin-top:10px;width:100%}
.lg{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--text-muted);
  margin:3px 0}
.sw{width:9px;height:9px;border-radius:2px;display:inline-block;flex-shrink:0}
.lg b{margin-left:auto;color:var(--text)}
/* ── device table card ───────────────────────────── */
.dash-card{background:var(--surface);border:1px solid var(--border);
  border-radius:12px;box-shadow:var(--shadow);overflow:hidden}
.dash-card-head{display:flex;align-items:center;justify-content:space-between;
  padding:16px 18px;gap:12px;flex-wrap:wrap}
.dash-card-head h2{font-size:15px;margin:0;color:var(--text)}
/* Suggestion cards: the Suggestions count, expanded into things you can act
   on. One row per item, with the fix a click away on the right. */
.sg-list{display:flex;flex-direction:column;gap:8px}
.sg-row{display:flex;align-items:center;gap:12px;padding:10px 12px;
  border-radius:8px;border:1px solid var(--border);background:var(--surface-2)}
.sg-row.sg-crit{border-color:#fecaca;background:rgba(220,38,38,0.06)}
.sg-main{flex:1;min-width:0}
.sg-top{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:13px;
  color:var(--text)}
.sg-dot{width:8px;height:8px;border-radius:50%;background:#d97706;
  flex-shrink:0}
.sg-row.sg-crit .sg-dot{background:#dc2626}
.sg-dev{font-size:12px;color:var(--accent);text-decoration:none}
.sg-dev:hover{text-decoration:underline}
.sg-age{font-size:11px;color:var(--text-faint)}
.sg-detail{font-size:12px;color:var(--text-muted);margin-top:2px;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sg-why{font-size:11px;color:var(--text-faint);margin-top:2px}
.sg-act{flex-shrink:0;text-decoration:none;font-size:12px;padding:6px 12px}
.chip-btn{cursor:pointer;font:inherit;text-align:left}
.chip-btn:hover{border-color:var(--accent)}
.sg-panel{margin-bottom:14px}
.sg-filters{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px}
.sg-filter{cursor:pointer;font:inherit;font-size:12px;padding:4px 10px;
  border-radius:999px;border:1px solid var(--border);
  background:var(--surface);color:var(--text-muted)}
.sg-filter:hover{color:var(--text)}
.sg-filter.on{background:var(--accent-soft);color:var(--accent);
  border-color:var(--accent)}
.sg-ig{margin-left:6px}
.sg-ignored{margin-top:12px;font-size:12px;color:var(--text-muted)}
.sg-ignored summary{cursor:pointer}
.sg-igrow{display:flex;align-items:center;justify-content:space-between;
  gap:10px;padding:6px 0;border-top:1px solid var(--border)}
@media(max-width:700px){
  .sg-row{flex-direction:column;align-items:stretch}
  .sg-act{text-align:center}
  .sg-detail{white-space:normal}
}
.dash-filters{display:flex;gap:6px}
.fchip{background:var(--surface-2);border:1px solid var(--border);
  color:var(--text-muted);padding:6px 13px;border-radius:999px;font-size:12px;
  cursor:pointer;font-weight:600}
.fchip:hover{color:var(--text)}
.fchip.on{background:var(--accent-fill);border-color:var(--accent);color:#fff}
.dash-table-wrap{overflow-x:auto}
.dash-table{width:100%;border-collapse:collapse;font-size:13px}
.dash-table th{font-size:11px;text-transform:uppercase;letter-spacing:.04em;
  color:var(--text-faint);text-align:left;padding:9px 18px;
  border-bottom:1px solid var(--border);border-top:1px solid var(--border)}
.dash-table td{padding:11px 18px;border-bottom:1px solid var(--border);
  vertical-align:middle}
.dash-table tr:last-child td{border-bottom:0}
.dt-name a{display:flex;align-items:center;gap:9px;color:var(--text);
  font-weight:600}
.dt-name a:hover{color:var(--accent)}
.dt-ic{color:var(--text-faint);font-size:12px}
.dt-view{text-align:right}
.dt-view a{font-size:12px;color:var(--text-faint);font-weight:600}
.dt-view a:hover{color:var(--accent)}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;
  font-weight:700}
.badge.ok{background:var(--success-bg);color:var(--success-text)}
.badge.warn{background:var(--warning-bg);color:var(--warning-text)}
.badge.crit{background:var(--danger-bg);color:var(--danger-text)}
.alert-badge{font-size:11px;font-weight:700;padding:5px 9px;border-radius:999px}
.alert-badge.ok{background:var(--surface-2);color:var(--text-faint)}
.alert-badge.crit{background:var(--danger-bg);color:var(--danger-text)}
.alert-badge.warn{background:rgba(217,119,6,.14);color:var(--warning-text)}
a.alert-badge{text-decoration:none;display:inline-block}
a.alert-badge:hover{filter:brightness(.94)}
@media(max-width:820px){
  .dash-main{padding:16px 16px 28px}
  .dash-topbar{gap:10px}
  .dash-search{width:auto;flex:1;min-width:0}
  /* Two to a row: five squeezed onto one line cut their own labels off. */
  .dash-chips{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));
    gap:10px}
  .chip{padding:12px 16px;min-width:0}
  .chip-wide{grid-column:1 / -1;min-width:0}
}
"""

_DASH_JS = """
<script>
// Suggestions: the chip counts them, clicking it opens them. Kept shut on
// load -- a list this long is scrolled past when it is always there, and read
// when you asked for it. The open/shut choice is remembered for the session
// so the ten-second auto-refresh does not keep closing it under you.
function mmSgToggle(force){
  var p=document.getElementById('sgPanel'), c=document.getElementById('sgChip');
  if(!p) return;
  var open = (force===undefined) ? p.hasAttribute('hidden') : !!force;
  if(open){ p.removeAttribute('hidden'); } else { p.setAttribute('hidden',''); }
  if(c) c.setAttribute('aria-expanded', open?'true':'false');
  try{ sessionStorage.setItem('mmSgOpen', open?'1':'0'); }catch(e){}
}
// Filter to one router's suggestions. Done here rather than by reloading so
// picking a device is instant and nothing else on the page is disturbed.
function mmSgFilter(btn){
  var want=btn.getAttribute('data-sgdev')||'';
  var i,b=document.querySelectorAll('.sg-filter');
  for(i=0;i<b.length;i++) b[i].classList.toggle('on', b[i]===btn);
  var r=document.querySelectorAll('[data-sgrow]');
  for(i=0;i<r.length;i++){
    var mine=(r[i].getAttribute('data-sgrow')===want);
    r[i].style.display=(!want||mine)?'':'none';
  }
  try{ sessionStorage.setItem('mmSgDev', want); }catch(e){}
}
(function(){
  try{
    if(sessionStorage.getItem('mmSgOpen')==='1') mmSgToggle(true);
    var d=sessionStorage.getItem('mmSgDev');
    if(d){
      var b=document.querySelector('.sg-filter[data-sgdev="'+d+'"]');
      if(b) mmSgFilter(b);
    }
  }catch(e){}
})();
var mmQ=document.getElementById('q');
function mmApplyFilter(){
  var t=(mmQ&&mmQ.value||'').toLowerCase();
  var f=document.body.getAttribute('data-filter')||'all';
  var n=0;
  document.querySelectorAll('.dash-table tbody tr').forEach(function(r){
    var nm=r.getAttribute('data-name'), sv=r.getAttribute('data-sev');
    var show=!t||nm.indexOf(t)>=0;
    if(show&&f==='problems') show=sv!=='ok';
    if(show&&f==='offline') show=sv==='crit';
    r.style.display=show?'':'none'; if(show)n++;
  });
  var e=document.getElementById('dash-empty'); if(e)e.style.display=n?'none':'';
}
function mmSetFilter(f){
  document.body.setAttribute('data-filter',f);
  try{sessionStorage.setItem('mm-flt',f);}catch(e){}
  document.querySelectorAll('.fchip').forEach(function(b){
    b.classList.toggle('on',b.getAttribute('data-f')===f);});
  mmApplyFilter();
}
if(mmQ){
  try{mmQ.value=sessionStorage.getItem('mm-q')||'';}catch(e){}
  mmQ.addEventListener('input',function(){
    try{sessionStorage.setItem('mm-q',mmQ.value);}catch(e){}
    mmApplyFilter();
  });
}
var mmSaved='all'; try{mmSaved=sessionStorage.getItem('mm-flt')||'all';}catch(e){}
mmSetFilter(mmSaved);
/* Keeps the page current. This was a <meta refresh>: a reload every 10
   seconds whatever was going on, which wiped the search box in mid-word, and
   which left a screen on the wall on the browser's error page for good if
   the server was away for a moment. So not while someone is typing or
   selecting text, not in a hidden tab, and only if the server answers. A
   cursor left in the search box only holds it off for 30 seconds: a screen
   on the wall must not go quietly out of date. */
(function(){
  var touched=0;
  function note(){touched=Date.now();}
  document.addEventListener('input',note);
  document.addEventListener('selectionchange',note);
  function busy(){
    if(Date.now()-touched>30000) return false;
    var a=document.activeElement;
    return !!(a&&/^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName))
      ||!!String(window.getSelection());
  }
  setInterval(function(){
    if(document.hidden||busy()) return;
    fetch('/health',{cache:'no-store'}).then(function(r){
      if(r.ok&&!busy()) location.reload();
    }).catch(function(){});
  },10000);
})();
</script>"""


# What each kind of suggestion actually means and where it gets fixed. Keyed
# by the condition key's prefix, longest match first, so "wan_link:2" is
# matched by "wan_link" and not by a bare fallback.
#
# The count alone was never actionable: "8 Suggestions" tells you there is
# work without telling you what, on which router, or where to go. Every entry
# here names the fix and links straight to the tab that performs it.
_SUGGESTION_META = [
    ("update", "RouterOS update available", "update",
     "Review update",
     "A newer RouterOS has been published for this board. Worth reading the "
     "changelog and planning a window - this is never applied for you."),
    ("router_user_gone", "Our monitoring login was DELETED", "provision",
     "Re-provision",
     "The account this dashboard uses is gone from the router, so monitoring "
     "and remote changes have both stopped. If nobody removed it "
     "deliberately, treat it as a compromise."),
    ("router_user", "A new login was created on the router", "security",
     "Review logins",
     "An account appeared that was not there at the previous check. If you "
     "did not create it, someone with access has given themselves a way "
     "back in that survives a password change."),
]


def _suggestion_meta(key: str):
    """(label, tab, action, why) for a condition key, longest prefix first."""
    for prefix, label, tab, action, why in sorted(
            _SUGGESTION_META, key=lambda m: -len(m[0])):
        if key.split(":")[0] == prefix or key.startswith(prefix):
            return label, tab, action, why
    return key.replace("_", " ").capitalize(), "", "Open device", ""


def _suggestion_items(devs, ignored_by_device=None, events=None) -> list:
    """Things that need somebody to DECIDE, newest first.

    Deliberately not "every live condition". That is what the alert count in
    each row already shows, and duplicating it here produced a number -- "14
    Suggestions" -- that named nothing and led nowhere. A router running hot
    is a state to watch; a new account appearing on it is a question.

    `events` is recent alert-log rows (newest first). Account changes are
    point-in-time events rather than conditions, so they cannot be read off
    the device the way a WAN state can.
    """
    ignored_by_device = ignored_by_device or {}
    items = []
    for d in devs:
        name = d["device"]
        skip = set(ignored_by_device.get(name) or ())
        facts = d.get("facts") or {}
        if facts.get("update_available") is True and "update" not in skip:
            label, tab, action, why = _suggestion_meta("update")
            items.append({
                "device": name, "key": "update", "label": label, "why": why,
                "tab": tab, "action": action,
                "since": facts.get("updated"), "crit": False,
                "detail": f"Currently on {facts.get('version', '?')}.",
            })

    # Account changes, from the alert log. Only the most recent per
    # device+key: the same login being reported every poll would be the very
    # noise this list is being narrowed to escape.
    seen: set = set()
    for row in (events or []):
        key = str(row.get("key", ""))
        if not (key.startswith("router_user:")
                or key.startswith("router_user_gone:")):
            continue
        if row.get("recovery"):
            continue
        name = str(row.get("device", ""))
        if (name, key) in seen or key in set(ignored_by_device.get(name) or ()):
            continue
        seen.add((name, key))
        label, tab, action, why = _suggestion_meta(key)
        items.append({
            "device": name, "key": key, "label": label, "why": why,
            "tab": tab, "action": action, "since": row.get("ts"),
            "crit": key.startswith("router_user_gone:"),
            "detail": str(row.get("title") or "").strip(),
        })

    # Losing our own login first, then newest: an update published last month
    # should not sit above an account created ten minutes ago.
    items.sort(key=lambda it: (not it["crit"],
                               -(it.get("since") or 0)))
    return items


def _suggestion_panel(devs, csrf="", ignored_by_device=None,
                      items=None, events=None) -> str:
    """The Suggestions list, collapsed behind the chip that counts it.

    Shown only when asked for. Open on every page load it is a wall of text
    that gets scrolled past; behind its own count it is a list you chose to
    look at. Filtering is per device and done in the browser, so picking a
    router is instant and does not lose the rest of the page.
    """
    # Taken from the caller when it has already worked them out, so the count
    # on the chip and the rows behind it come from ONE list rather than two
    # that could drift.
    if items is None:
        items = _suggestion_items(devs, ignored_by_device, events)
    ignored_by_device = ignored_by_device or {}
    n_ignored = sum(len(v or ()) for v in ignored_by_device.values())

    if not items:
        body = ('<p class="muted" style="margin:0">Nothing needs attention '
                'right now.</p>')
    else:
        names = sorted({it["device"] for it in items}, key=str.lower)
        chips = ('<button type="button" class="sg-filter on" '
                 'data-sgdev="" onclick="mmSgFilter(this)">'
                 f'All ({len(items)})</button>')
        for nm in names:
            cnt = sum(1 for it in items if it["device"] == nm)
            chips += (f'<button type="button" class="sg-filter" '
                      f'data-sgdev="{esc(nm)}" onclick="mmSgFilter(this)">'
                      f'{esc(nm)} ({cnt})</button>')
        rows = ""
        for it in items:
            q = quote(it["device"])
            href = f"/device?name={q}" + (f"&tab={it['tab']}" if it["tab"] else "")
            age = (f' &middot; {esc(human_duration(time.time() - it["since"]))}'
                   if it.get("since") else "")
            tone = "sg-crit" if it["crit"] else "sg-warn"
            detail = (f'<div class="sg-detail">{esc(it["detail"])}</div>'
                      if it["detail"] else "")
            ignore = ""
            if csrf:
                ignore = (
                    f'<form method="POST" action="/dashboard/suggestion" '
                    f'class="inline sg-ig">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    f'<input type="hidden" name="device" value="{esc(it["device"])}">'
                    f'<input type="hidden" name="key" value="{esc(it["key"])}">'
                    f'<input type="hidden" name="action" value="ignore">'
                    f'<button class="btn ghost sg-act" type="submit" '
                    f'title="Stop offering this suggestion for this router. '
                    f'It keeps being monitored and still alerts.">Ignore'
                    f'</button></form>')
            rows += (
                f'<div class="sg-row {tone}" data-sgrow="{esc(it["device"])}">'
                f'<div class="sg-main">'
                f'<div class="sg-top"><span class="sg-dot"></span>'
                f'<b>{esc(it["label"])}</b>'
                f'<a class="sg-dev" href="/device?name={q}">'
                f'{esc(it["device"])}</a>'
                f'<span class="sg-age">{age}</span></div>'
                f'{detail}'
                f'<div class="sg-why">{esc(it["why"])}</div></div>'
                f'<a class="btn ghost sg-act" href="{href}">'
                f'{esc(it["action"])}</a>{ignore}</div>')
        body = (f'<div class="sg-filters">{chips}</div>'
                f'<div class="sg-list">{rows}</div>')

    if n_ignored and csrf:
        ig_rows = ""
        for nm in sorted(ignored_by_device, key=str.lower):
            for key in sorted(ignored_by_device[nm] or ()):
                label, _t, _a, _w = _suggestion_meta(key)
                ig_rows += (
                    f'<div class="sg-igrow"><span>{esc(label)} '
                    f'<span class="muted">({esc(key)})</span> — '
                    f'{esc(nm)}</span>'
                    f'<form method="POST" action="/dashboard/suggestion" '
                    f'class="inline">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    f'<input type="hidden" name="device" value="{esc(nm)}">'
                    f'<input type="hidden" name="key" value="{esc(key)}">'
                    f'<input type="hidden" name="action" value="restore">'
                    f'<button class="btn ghost sg-act" type="submit">Restore'
                    f'</button></form></div>')
        body += (f'<details class="sg-ignored"><summary>{n_ignored} ignored '
                 f'suggestion(s)</summary>{ig_rows}</details>')

    return f'<div class="dash-card sg-panel" id="sgPanel" hidden>{body}</div>'


def _live_throughput(d) -> tuple:
    """(rx_bps, tx_bps) a device is currently pushing across the interfaces
    WanTrafficCheck is actually sampling.

    Filtered by facts["wan_traffic_interfaces"] for the same reason the
    per-device sparklines are: d["throughput"] keeps the last value ever seen
    for a label, so an interface that was renamed or removed would otherwise
    keep contributing its final reading to the fleet total forever. A missing
    fact (engine has not re-polled since that was added) falls back to
    counting everything, which is better than counting nothing.
    """
    live = (d.get("facts") or {}).get("wan_traffic_interfaces")
    items = (d.get("throughput") or {})
    if live is not None:
        items = {k: v for k, v in items.items() if k in live}
    rx = sum(float(v.get("rx_bps") or 0) for v in items.values())
    tx = sum(float(v.get("tx_bps") or 0) for v in items.values())
    return rx, tx


def _fleet_traffic_chip(devs) -> str:
    """What the whole fleet is moving right now, and which site is busiest.

    Only ONLINE devices count. An unreachable router's last reading is
    whatever it was managing before it went, and carrying that into a live
    total would show traffic for a site that is not passing any."""
    rows = [(d["device"], *_live_throughput(d)) for d in devs if d["up"]]
    rx = sum(r for _n, r, _t in rows)
    tx = sum(t for _n, _r, t in rows)
    if not rows or (rx <= 0 and tx <= 0):
        return ('<div class="chip chip-wide"><div class="chip-lbl">Fleet '
                'traffic</div><div class="chip-sub">No throughput samples '
                'yet</div></div>')
    busiest = max(rows, key=lambda r: r[1] + r[2])
    return (f'<div class="chip chip-wide"><div class="chip-lbl">Fleet traffic'
            f'</div>'
            f'<div class="chip-pair">'
            f'<span class="chip-dn">&#8595; {esc(human_bps(rx))}</span>'
            f'<span class="chip-up">&#8593; {esc(human_bps(tx))}</span></div>'
            f'<div class="chip-sub">busiest: '
            f'<a href="/device?name={quote(busiest[0])}">'
            f'{esc(busiest[0])}</a></div></div>')


def _version_key(ver: str):
    """Sortable form of a RouterOS version. The string carries a channel too
    ("7.20.8 (long-term)"), so only the leading numeric part is compared, and
    anything unparseable sorts newest so it is never named as the oldest."""
    nums = re.match(r"\s*(\d+(?:\.\d+)*)", str(ver or ""))
    if not nums:
        return (9999,)
    return tuple(int(x) for x in nums.group(1).split("."))


def _firmware_chip(devs) -> str:
    """How many routers have a RouterOS update waiting, and the oldest version
    in the fleet.

    Both are collected on every poll and, until now, only ever appeared as a
    column on the Devices page -- so nothing on the dashboard ever prompted
    anyone to go and look."""
    known = [d for d in devs if (d.get("facts") or {}).get("version")]
    pending = [d["device"] for d in devs
               if (d.get("facts") or {}).get("update_available") is True]
    if not known:
        return ('<div class="chip chip-wide"><div class="chip-lbl">Firmware'
                '</div><div class="chip-sub">No versions recorded yet</div>'
                '</div>')
    oldest = min(known, key=lambda d: _version_key(d["facts"]["version"]))
    if pending:
        head = (f'<div class="chip-num" style="color:var(--accent)">'
                f'{len(pending)}</div>'
                f'<div class="chip-lbl">Update'
                f'{"s" if len(pending) != 1 else ""} available</div>')
    else:
        head = ('<div class="chip-lbl">Firmware</div>'
                '<div class="chip-pair"><span>All up to date</span></div>')
    return (f'<a class="chip chip-wide chip-link" href="/devices">{head}'
            f'<div class="chip-sub">oldest: '
            f'{esc(str(oldest["facts"]["version"]).split(" ")[0])} '
            f'({esc(oldest["device"])})</div></a>')


def _render_dashboard(store, state, user=None, allowed=None, csrf="",
                      ignored=None, seen_tips=None, events=None,
                      incidents=None) -> str:
    devs = sorted((d for d in _all_devices(store, state, allowed)
                   if _device_has_data(d)),
                  # Offline first, then Partial, then the rest: the order
                  # somebody scans the list in. .get keeps a severity this
                  # does not know about from raising instead of rendering.
                  key=lambda d: ({"crit": 0, "warn": 1, "ok": 2}
                                 .get(_severity(d), 2), d["device"].lower()))
    summary = _fleet_summary(devs)
    # Shown once, to somebody who has just signed in for the first
    # time. Below the fleet, not above it: the routers are what they
    # came for, and an explainer that pushes the product off the
    # screen reads as an obstacle rather than help.
    welcome = _welcome_tip(user or {}, csrf, seen_tips)
    # Counted from the same list the panel renders, with the ignored ones
    # already removed. summary["alerts"] is the raw condition total and
    # counts things this dashboard has been told not to show -- a chip
    # reading 10 above a list of 8 just looks broken, and makes ignoring
    # something feel like it did not work.
    sugg = _suggestion_items(devs, ignored, events=events)
    chips = (_stat_chip(summary["total"], "Devices")
            + _stat_chip(len(sugg), "Suggestions",
                        "info" if sugg else "",
                        onclick="mmSgToggle()")
            + _stat_chip(summary["offline"], "Offline",
                        "red" if summary["offline"] else "")
            + _fleet_traffic_chip(devs)
            + _firmware_chip(devs))
    strip = _fleet_status_strip(summary) if devs else ""
    cards = _suggestion_panel(devs, csrf=csrf, ignored_by_device=ignored,
                              items=sugg, events=events) if devs else ""
    charts = _render_noc_charts(devs) if devs else ""
    # Sites running on their backup line, from the AI monitor's incidents.
    # Above everything else on purpose, and there until the main line is
    # back: the reminder this page gives is the one people actually see.
    from .web_ai import backup_banner
    backup_html = backup_banner(incidents or [], {d["device"] for d in devs},
                                state)
    rows = _dash_device_rows(devs)
    empty_msg = ("No devices to show." if not devs
                else "No devices match this filter.")
    table = (
        f'<div class="dash-card">'
        f'<div class="dash-card-head"><h2>Devices</h2>'
        f'<div class="dash-filters">'
        f'<button class="fchip on" data-f="all" '
        f'onclick="mmSetFilter(\'all\')">All</button>'
        f'<button class="fchip" data-f="problems" '
        f'onclick="mmSetFilter(\'problems\')">Problems</button>'
        f'<button class="fchip" data-f="offline" '
        f'onclick="mmSetFilter(\'offline\')">Offline</button>'
        f'</div></div>'
        f'<div class="dash-table-wrap"><table class="dash-table">'
        f'<thead><tr><th>Name</th><th>Status</th><th>Alerts</th><th><span class="sr-only">Actions</span></th></tr>'
        f'</thead><tbody>{rows}</tbody></table></div>'
        f'<p id="dash-empty" class="muted" '
        f'style="padding:0 18px 16px;{"" if devs else "display:"}'
        f'{"none" if devs else "block"}">{esc(empty_msg)}</p>'
        f'</div>')
    brand = esc(_BRAND)
    from .brand import favicon_tags as _favicon_tags
    return _theme_colours(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="{esc(_APP_DESCRIPTION)}">
{_THEME_INIT_JS}{_favicon_tags()}
<noscript><meta http-equiv="refresh" content="10"></noscript>
<title>Dashboard &middot; {brand}</title>
<style>{_THEME_VARS}{_SHELL_CSS}{_DASH_CSS}{_AI_CSS}</style></head>
<body class="has-sidebar">
{_SKIP_LINK}
{_header(user, "/dashboard")}
<main id="main" class="dash-main" tabindex="-1">
<div class="dash-topbar"><h1>Dashboard</h1>
{strip}
<div class="dash-top-right">
<input id="q" class="dash-search" aria-label="Search devices" placeholder="Search devices…">
</div></div>
<div class="dash-chips">{chips}</div>
{backup_html}
{welcome}
{cards}
{charts}
{table}
</main>
{_THEME_TOGGLE_JS}
{_DASH_JS}
</body></html>""")


# Flat tabs on the device bar.
_DEVICE_TABS = ["Overview", "Provision", "Routes", "WAN", "Wi-Fi",
                "Guest Wi-Fi", "Security", "DNS", "Queues",
                "Port forwarding", "NAT", "VPN", "Scripts"]
_MAINT_ITEMS = [("Update", "update"), ("Backups", "backups"),
                ("Departments", "departments"),
                ("Extra WireGuard", "wgextra"),
                ("Restrict access", "harden"), ("Remote access", "remote"),
                ("Temp Access", "tempaccess"), ("Share", "share")]
# label -> url slug (all tabs are wired to the engine now)
_LIVE_TABS = {"Overview": "", "Provision": "provision",
              "Routes": "routes", "WAN": "wan",
              "Wi-Fi": "capsman", "Guest Wi-Fi": "guest-wifi",
              "Security": "security", "Restrict access": "harden",
              "DNS": "nextdns",
              "Queues": "qos", "QoS": "qos", "Port forwarding": "portfwd",
              "NAT": "nat",
              "Interfaces": "interfaces", "Remote access": "remote",
              "VPN": "tunnel", "Scripts": "scripts",
              "Update": "update", "Backups": "backups",
              "Departments": "departments",
              "Extra WireGuard": "wgextra",
              "Temp Access": "tempaccess", "Share": "share"}
# tabs that WRITE to the router (admins only); Overview is read-only
# Instant toggles are wrong where the act is not a small reversible change:
#   update  -- installing RouterOS reboots the router, and a flick of a
#              switch must never take a site offline for two minutes.
#   scripts -- the payload is free text nobody has checked, so the preview
#              IS the review.
#   remote  -- creating a login is a one-way act with a password shown once.
#   wgextra -- a new tunnel and its routes are read as a plan before they go.
_INSTANT_TOGGLE_OFF = {"update", "scripts", "remote", "wgextra"}

_ADMIN_TABS = {"provision", "routes", "wan", "capsman", "guest-wifi",
               "security", "harden", "nextdns", "qos", "portfwd", "nat",
               "remote", "tunnel", "scripts", "update", "backups",
               "tempaccess", "interfaces", "share", "wgextra"}


def _help_dot(anchor: str, what: str = "") -> str:
    """The small "?" that replaces a paragraph of grey explanation.

    Sits beside a box heading rather than under it, so the explanation costs
    a click for whoever needs it and no vertical space for everyone else.
    Same shape and same destination as the one on the tab bar, so the two
    read as one affordance rather than two.
    """
    label = what or "this"
    return (f'<a class="helpdot" href="/guide#tab-{esc(anchor)}" '
            f'title="How do I use {esc(label)}?" '
            f'aria-label="Help for {esc(label)}">?</a>')


def _device_tabbar(name, active, is_admin=True, csrf="") -> str:
    q = quote(name)
    out = []
    for t in _DEVICE_TABS:
        slug = _LIVE_TABS.get(t)
        live = slug is not None and not (slug in _ADMIN_TABS and not is_admin)
        if live:
            href = f"/device?name={q}" + (f"&tab={slug}" if slug else "")
            cls = "on" if (slug or "overview") == active else ""
            out.append(f'<a class="{cls}" href="{href}">{esc(t)}</a>')
        else:
            out.append(f'<a class="soon">{esc(t)}</a>')
    if is_admin:
        out.append(_maintenance_menu(name, active, csrf))
    # Replaces the grey paragraph that used to sit under every tab bar. Help
    # is now something you reach for when stuck, rather than a wall of text
    # everyone reads past on every visit -- and it lands on THIS tab's
    # section of the guide, not the top of a long page.
    out.append(_tab_help_link(active))
    return f'<div class="tabs">{"".join(out)}</div>'


def _tab_help_link(active: str) -> str:
    """The "?" that deep-links a tab to its own part of the guide."""
    slug = active or "overview"
    anchor = slug if slug in guide_tabs.BY_SLUG else "tabs"
    title = guide_tabs.BY_SLUG.get(slug, {}).get("title", "this tab")
    return (f'<a class="helpbtn" href="/guide#tab-{esc(anchor)}" '
            f'title="How do I use {esc(title)}?" '
            f'aria-label="Help for {esc(title)}">?</a>')


def _maintenance_menu(name, active, csrf) -> str:
    q = quote(name)
    on = active in {slug for _l, slug in _MAINT_ITEMS}
    items = "".join(
        f'<a class="{"on" if slug == active else ""}" '
        f'href="/device?name={q}&tab={slug}">{esc(label)}</a>'
        for label, slug in _MAINT_ITEMS)
    reboot = (
        f'<form method="POST" action="/device/reboot" onsubmit="'
        f'{confirm_attr(f"Reboot {name} now? It will go offline for ~1–2 minutes.")}">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="hidden" name="device" value="{esc(name)}">'
        f'<button type="submit" class="reboot">Reboot</button></form>'
    ) if csrf else ""
    return (f'<div class="tabdrop"><a class="dropbtn{" on" if on else ""}">'
            f'Maintenance</a><div class="tabmenu">{items}{reboot}</div></div>')


def _update_cell(f) -> tuple:
    """(text, colour, footnote) for the RouterOS update state.

    Four states, and they must not look alike. Up to date, an update
    waiting, never successfully asked, and asked-and-refused are different
    facts about a router, and the old blank column collapsed the last three
    into the first.
    """
    checked = f.get("update_checked") or 0
    when = (time.strftime("%d %b %H:%M", time.localtime(checked))
            if checked else "")
    if f.get("update_check_ok") is False:
        why = str(f.get("update_check_error") or "").strip()
        tail = f": {why}" if why else ""
        # Blame the login only when the router said so. A dropped or timed-
        # out connection is not a rights problem, and saying it was sent
        # people to fix a login that was fine.
        low = why.lower()
        rights = any(w in low for w in ("permission", "not allowed",
                                         "policy", "denied"))
        hint = (" The stored monitoring login lacks the rights to run it."
                if rights else "")
        return ("Check refused", "#b45309",
                f"The router would not run the update check{tail}.{hint} "
                + (f"Last tried {when}; " if when else "")
                + ("tried again within the hour." if when
                   else "Retried within the hour."))
    if f.get("update_available") is True:
        latest = str(f.get("update_latest") or "").strip()
        return (f"{latest} available" if latest else "Update available",
                "#b45309", f"Checked {when}." if when else "")
    if f.get("update_available") is False:
        return ("Up to date", "#15803d", f"Checked {when}." if when else "")
    if checked:
        return ("Waiting for the router", "",
                f"Asked {when}; the router had not answered yet when this "
                f"was last polled. RouterOS reports the result a minute or "
                f"two after the check.")
    return ("Not checked yet", "",
            "Each router is asked once a night, on the first poll after "
            "midnight.")


def _facts_strip(f) -> str:
    items = [("Model", f.get("model", "—")), ("RouterOS", f.get("version", "—")),
             ("Identity", f.get("identity", "—")), ("Serial", f.get("serial", "—")),
             ("Host / IP", f.get("host", "—")), ("Uptime", f.get("uptime", "—"))]
    cells = "".join(f'<div class="fact"><div class="k">{esc(k)}</div>'
                    f'<div class="val">{esc(str(v))}</div></div>' for k, v in items)
    text, colour, note = _update_cell(f)
    style = f' style="color:{colour}"' if colour else ""
    cells += (f'<div class="fact" title="{esc(note)}">'
              f'<div class="k">Update</div>'
              f'<div class="val"{style}>{esc(text)}</div></div>')
    return (f'<div class="box"><div class="factgrid">{cells}</div>'
            f'<p class="muted" style="font-size:11px;margin:8px 0 0">'
            f'{esc(note)}</p></div>')


def _render_inventory(store, state, user, allowed) -> str:
    devs = sorted(_all_devices(store, state, allowed),
                  key=lambda d: d["device"].lower())
    rows = []
    for d in devs:
        f = d["facts"]
        sev = _severity(d)
        dot = {"ok": "#16a34a", "warn": "#d97706",
               "crit": "#dc2626"}.get(sev, "#dc2626")
        ver = f.get("version", "—")
        old = ver[:1] in ("5", "6")
        ver_html = (esc(ver) + (
            f' <a class="up" href="/device?name={quote(d["device"])}&tab=update">'
            f'upgrade</a>' if old else ""))
        wl = f.get("wan_links") or []
        links = ", ".join(esc(x) for x in wl) if wl else '<span class="muted">—</span>'
        link = f'/device?name={quote(d["device"])}'
        rows.append(
            f'<tr><td><span class="dot" style="background:{dot}"></span> '
            f'<a href="{link}"><b>{esc(d["device"])}</b></a></td>'
            f'<td>{esc(f.get("model", "—"))}</td><td>{ver_html}</td>'
            f'<td class="muted">{esc(f.get("serial", "—"))}</td>'
            f'<td class="muted">{esc(f.get("host", "—"))}</td>'
            f'<td>{links}</td>'
            f'<td><span class="badge {sev}">{"online" if d["up"] else "offline"}'
            f'</span></td></tr>')
    body = "".join(rows) or ('<tr><td colspan="7" class="muted">No devices to '
                             'show yet.</td></tr>')
    inner = (
        f'<div class="wrap" style="max-width:1100px"><h1>Device inventory</h1>'
        f'<div class="box">'
        f'<input id="iq" aria-label="Search devices" '
        f'placeholder="Search by name, model, version, serial…" '
        f'style="width:100%;margin-bottom:12px" '
        f'onkeyup="invFilter()"><table id="invt">'
        f'<tr><th>Name</th><th>Model</th><th>RouterOS</th><th>Serial</th>'
        f'<th>Host / IP</th><th>WAN uplinks</th><th>Status</th></tr>{body}'
        f'</table></div></div>'
        '<script>function invFilter(){var t=document.getElementById("iq")'
        '.value.toLowerCase();document.querySelectorAll("#invt tr").forEach('
        'function(r,i){if(i===0)return;r.style.display='
        'r.textContent.toLowerCase().indexOf(t)>=0?"":"none";});}</script>')
    return _page("Inventory", _header(user, "/inventory") + inner)


def _safemode_notice(entry, now=None) -> str:
    """A box on the router's page while Safe mode is checking a change, or
    for a day after it had to undo one. Nothing once a change is kept: a
    good change needs no ceremony."""
    if not entry:
        return ""
    now = now if now is not None else time.time()
    state = entry.get("state", "")
    when = time.strftime("%H:%M", time.localtime(entry.get("armed_at") or now))
    feature = _feature_titles().get(entry.get("feature", ""),
                                    entry.get("feature", "a tab"))
    who = entry.get("user") or "someone"
    if state in ("waiting", "confirming", "unconfirmed"):
        from .push.safemode import describe
        d = describe(entry, now)
        return (f'<div class="box" style="border-left:4px solid var(--warning)">'
                f'<h2>Safe mode is checking a change</h2>'
                f'<p style="margin:0">{esc(feature)} change at {esc(when)}: '
                f'{esc(d["headline"].lower())}. {esc(d["detail"])}</p></div>')
    if (state in ("reverted", "lost")
            and now - (entry.get("finished") or now) < 24 * 3600):
        head = ("Safe mode put this router back to its previous settings"
                if state == "reverted" else
                "This router has not come back after a change")
        body = (f"The {feature} change {who} made at {when} cut it off from "
                f"the dashboard, so it restored the backup taken just before "
                f"({entry.get('backup', '')}). That change is not on the "
                f"router any more." if state == "reverted" else
                entry.get("detail", ""))
        return (f'<div class="box" style="border-left:4px solid var(--danger)">'
                f'<h2>{esc(head)}</h2><p style="margin:0">{esc(body)}</p></div>')
    return ""


def _render_device(store, state, name, user, csrf="",
                   last_change=None, others_down=0, access_html="",
                   can_manage=None, notice_html="", ai_html="",
                   incident_open=False) -> str:
    d = _device_view(store, state, name)
    f = d["facts"]
    sev = _severity(d)
    badge = _status_badge(d)
    restart_html = (
        f'<div class="box" style="border-left:4px solid #d97706">'
        f'<b>Restarting.</b> {esc(badge[2])} If it is not back by then, the '
        f'offline alert goes out.</div>' if d.get("restarting") else "")
    m = d["metrics"]
    q = quote(name)

    if can_manage is None:
        can_manage = AuthStore.is_admin(user or {})
    tabbar = _device_tabbar(name, "overview", can_manage, csrf)

    # ── speedometer gauge (220° arc, 0% at lower-left, 100% at lower-right) ──
    def gauge_card(label, val_str, pct, color):
        p = max(0.0, min(0.999, pct))
        cx, cy = 56, 60      # SVG circle centre
        r, sw = 42, 11       # radius, track stroke width

        # Angles in standard math convention (CCW from east, y-up).
        # Arc spans 220° symmetrically: starts at 200° (lower-left ≈ 7:40 on a
        # clock), sweeps CW over the top (90°), ends at 340° (lower-right ≈ 4:20).
        # 50% lands exactly at 90° = the top.  CW = decreasing standard angle.
        a_start = math.radians(200)
        a_end   = math.radians(340)
        span    = math.radians(220)

        def pt(a):
            return cx + r * math.cos(a), cy - r * math.sin(a)

        sx, sy = pt(a_start)
        ex, ey = pt(a_end)

        # Background track: one large CW arc (220° > 180° → large-arc=1, sweep=1)
        bg_d = f"M {sx:.2f} {sy:.2f} A {r} {r} 0 1 1 {ex:.2f} {ey:.2f}"

        # Rounded end-cap discs so the butt-capped track has tidy terminations
        dot = sw // 2
        caps = (f'<circle cx="{sx:.2f}" cy="{sy:.2f}" r="{dot}" style="fill:var(--border)"/>'
                f'<circle cx="{ex:.2f}" cy="{ey:.2f}" r="{dot}" style="fill:var(--border)"/>')

        # Fill arc: CW from start, spanning p × 220°
        fg = ""
        if p > 0:
            a_tip = a_start - p * span          # CW = decreasing angle
            tx, ty = pt(a_tip)
            large = 1 if p * span > math.pi else 0   # > 180° needs large-arc=1
            fg = (f'<path d="M {sx:.2f} {sy:.2f} '
                  f'A {r} {r} 0 {large} 1 {tx:.2f} {ty:.2f}" '
                  f'stroke="{color}" stroke-width="{sw}" fill="none" '
                  f'stroke-linecap="round"/>')

        # ViewBox: full width, just tall enough to show arc bottom + a sliver
        vb_w = cx * 2                        # 112
        vb_h = int(sy + dot + 6)             # ≈ 85

        return (
            f'<div class="box" style="padding:16px 12px 14px;text-align:center">'
            f'<div style="font-size:10px;font-weight:700;text-transform:uppercase;'
            f'letter-spacing:.08em;color:var(--text-faint);margin-bottom:8px">{label}</div>'
            f'<svg viewBox="0 0 {vb_w} {vb_h}" width="{vb_w}" height="{vb_h}" '
            f'style="display:block;margin:0 auto">'
            f'<path d="{bg_d}" style="stroke:var(--border)" stroke-width="{sw}" fill="none" '
            f'stroke-linecap="butt"/>'
            f'{caps}'
            f'{fg}'
            # Value sits at the arc centre — like a speedometer readout
            f'<text x="{cx}" y="{cy}" text-anchor="middle" '
            f'dominant-baseline="middle" font-size="20" font-weight="700" '
            f'fill="{color}" font-family="system-ui,sans-serif">{val_str}</text>'
            f'</svg></div>'
        )

    # ── top facts bar ──────────────────────────────────────────────────────────
    fi = []
    if f.get("uptime"):   fi.append(("Uptime",       f["uptime"]))
    if f.get("model"):    fi.append(("Model",         f["model"]))
    if f.get("serial"):   fi.append(("Serial",        f["serial"]))
    if f.get("host"):     fi.append(("Management IP", f["host"]))
    if f.get("version"):  fi.append(("RouterOS",      f["version"]))
    if "temp_c" in m:     fi.append(("Temperature",   f'{m["temp_c"]:.0f}°C'))
    fact_cells = "".join(
        f'<div style="flex:1;min-width:130px;padding:11px 16px;'
        f'border-right:1px solid var(--border)">'
        f'<div style="font-size:10px;color:var(--text-faint);text-transform:uppercase;'
        f'letter-spacing:.06em;margin-bottom:3px">{esc(k)}</div>'
        f'<div style="font-size:13px;font-weight:600;color:var(--text)">{esc(v)}</div>'
        f'</div>'
        for k, v in fi)
    facts_bar = (f'<div style="display:flex;flex-wrap:wrap;background:var(--surface);'
                 f'border-radius:10px;box-shadow:var(--shadow);'
                 f'margin-bottom:16px;overflow:hidden">{fact_cells}</div>')

    # ── left column: gauges ────────────────────────────────────────────────────
    left_col = ""
    if "cpu" in m:
        cpu = m["cpu"]
        cc = "#dc2626" if cpu > 80 else "#f97316"
        left_col += gauge_card("CPU Usage", f"{cpu:.0f}%", cpu / 100, cc)
    if "mem_free_pct" in m:
        mu = 100 - m["mem_free_pct"]
        mc = "#dc2626" if mu > 85 else "#3b82f6"
        left_col += gauge_card("Memory", f"{mu:.0f}%", mu / 100, mc)
    if f.get("disk_used_pct") is not None:
        du = f["disk_used_pct"]
        dc = "#dc2626" if du > 85 else "#8b5cf6"
        left_col += gauge_card("Disk", f"{du:.0f}%", du / 100, dc)
    if "temp_c" in m:
        t = m["temp_c"]
        tc = "#dc2626" if t > 70 else "#f97316" if t > 50 else "#16a34a"
        left_col += (f'<div class="box" style="padding:18px 14px;text-align:center">'
                     f'<div style="font-size:11px;font-weight:600;text-transform:uppercase;'
                     f'letter-spacing:.06em;color:var(--text-faint);margin-bottom:12px">'
                     f'Temperature</div>'
                     f'<div style="font-size:38px;font-weight:700;color:{tc};'
                     f'padding:8px 0">{t:.0f}°C</div></div>')
    if "client_count" in m:
        left_col += (f'<div class="box" style="padding:18px 14px;text-align:center">'
                     f'<div style="font-size:11px;font-weight:600;text-transform:uppercase;'
                     f'letter-spacing:.06em;color:var(--text-faint);margin-bottom:12px">'
                     f'Connected</div>'
                     f'<div style="font-size:38px;font-weight:700;color:var(--accent);'
                     f'padding:8px 0">{m["client_count"]:.0f}</div>'
                     f'<div style="font-size:12px;color:var(--text-faint);margin-top:4px">'
                     f'devices</div></div>')
    if not left_col:
        left_col = '<div class="box"><p class="muted">No telemetry yet.</p></div>'

    # ── center: WAN status bar ─────────────────────────────────────────────────
    wl = f.get("wan_links") or []
    # Per-backup-link health (idx>=1) tracked independently by the wan_link:N
    # check — without this, a backup could be individually down (stopped
    # DHCP client, dead PPPoE session, ...) while the OVERALL picture still
    # looks "full" (primary is fine), and this box would otherwise just
    # assume every backup is "Online" purely from the aggregate state.
    problem_keys = {p["key"] for p in d["problems"]}
    wan_rows = ""
    for i, wname in enumerate(wl):
        router_down = not d["up"]
        health = d["wan_health"]
        link_down = i > 0 and f"wan_link:{i}" in problem_keys
        if router_down or health == "down":
            # Router offline or full outage
            dot_c = "#dc2626"; tone = "bad"
            slabel = "Offline"; sub = ""; glow = ""
        elif health == "partial" and i == 0:
            # Primary has failed — it is offline, not "in failover"
            dot_c = "#dc2626"; tone = "bad"
            slabel = "Offline"; sub = ""; glow = ""
        elif health == "partial" and i > 0 and link_down:
            # Another backup, itself confirmed down — not the one actually
            # carrying traffic during this failover, whichever that is.
            dot_c = "#dc2626"; tone = "bad"
            slabel = "Offline"; sub = ""; glow = ""
        elif health == "partial" and i > 0:
            # This backup is actively routing because primary is down
            dot_c = "#16a34a"; tone = "ok"
            slabel = "Failover"; sub = ""; glow = "box-shadow:0 0 0 4px rgba(22,163,74,0.18);"
        elif health == "full" and i == 0:
            # Primary is up and routing
            dot_c = "#16a34a"; tone = "ok"
            slabel = "Online"; sub = ""; glow = "box-shadow:0 0 0 4px rgba(22,163,74,0.18);"
        elif health == "full" and i > 0 and link_down:
            # Backup link is itself confirmed down (stopped/unreachable) —
            # standing by is not possible if it's dead.
            dot_c = "#dc2626"; tone = "bad"
            slabel = "Offline"; sub = ""; glow = ""
        else:
            # health == "full" and i > 0: backup link is up but not routing
            dot_c = "#4ade80"; tone = "ok"
            slabel = "Online"; sub = "Inactive"; glow = ""
        priority = "Primary" if i == 0 else f"Backup {i}"
        sub_html = (f'<span style="font-size:10px;color:var(--text-faint);'
                    f'margin-left:4px">({sub})</span>') if sub else ""
        if tone == "bad" and d["up"]:
            # Offline while the router answers: the line can be tested.
            sub_html += (f' <a href="/device?name={q}&amp;tab=wan#wan-test" '
                         f'style="font-size:11px;margin-left:6px">Test it</a>')
        wan_rows += (
            f'<div class="wst {tone}">'
            f'<span style="width:10px;height:10px;border-radius:50%;'
            f'background:{dot_c};flex-shrink:0;{glow}"></span>'
            f'<span class="wst-nm">{esc(wname)}</span>'
            f'<span class="wst-pr">{priority}</span>'
            f'<span class="wst-tag">[{slabel}]</span>'
            f'{sub_html}'
            f'</div>')
    if wan_rows:
        center_wan = (f'<div class="box"><h2 style="margin-bottom:12px">WAN Status</h2>'
                      f'<div style="display:flex;flex-direction:column;gap:6px">'
                      f'{wan_rows}</div></div>')
    else:
        center_wan = (
            f'<div class="box"><h2>WAN Status</h2>'
            f'<p class="muted">No WAN uplinks configured. Go to the '
            f'<a href="/device?name={q}&amp;tab=wan">WAN tab</a> and add your ISP lines '
            f'(interface name, e.g. <code>ether1</code> or <code>pppoe-out1</code>) '
            f'to see live status here.</p></div>')

    # ── center: throughput sparklines ──────────────────────────────────────────
    # d["throughput"] holds the ALL-TIME latest sample per label ever recorded
    # for this device (metrics.latest() has no time filter) — so a WAN link
    # that was renamed or removed from the WAN uplinks editor would otherwise
    # keep showing its last-ever reading here forever, with a peak computed
    # from an empty last-hour window (0 or near-0) sitting right next to a
    # frozen, much larger "current" number. Restrict to interfaces
    # WanTrafficCheck is CURRENTLY sampling under (cached in facts each poll)
    # so stale/renamed links disappear instead of showing stale, inconsistent
    # numbers. Missing fact (engine hasn't re-polled since this was added
    # yet) falls back to showing everything rather than hiding data.
    live_wan_ifaces = f.get("wan_traffic_interfaces")
    throughput_items = (
        d["throughput"] if live_wan_ifaces is None else
        {k: v for k, v in d["throughput"].items() if k in live_wan_ifaces})
    spark_rows = ""
    _since = time.time() - 3600
    for iface, t in sorted(throughput_items.items()):
        rx_pts = store.series(name, "rx_bps", label=iface, since=_since)
        tx_pts = store.series(name, "tx_bps", label=iface, since=_since)
        sp = _throughput_chart(rx_pts, tx_pts)
        # find peak across the same series we just fetched
        peak_rx = max((v for _, v in rx_pts), default=0)
        spark_rows += (
            f'<div style="margin-bottom:14px;padding-bottom:14px;'
            f'border-bottom:1px solid var(--border)">'
            f'<div style="display:flex;justify-content:space-between;'
            f'align-items:center;margin-bottom:6px">'
            f'<b style="font-size:13px;color:var(--text)">{esc(iface)}</b>'
            f'<span style="font-size:12px">'
            f'<span style="color:var(--accent)">&darr;&nbsp;{human_bps(t.get("rx_bps", 0))}</span>'
            f'&nbsp;&nbsp;'
            f'<span style="color:var(--warning-text)">&uarr;&nbsp;{human_bps(t.get("tx_bps", 0))}</span>'
            f'&nbsp;&nbsp;'
            f'<span style="color:var(--text-faint)">peak&nbsp;{human_bps(peak_rx)}</span>'
            f'</span></div>'
            f'{sp}</div>')
    center_throughput = (
        f'<div class="box"><h2 style="margin-bottom:14px">Network Throughput '
        f'<span style="font-size:12px;color:var(--text-faint);font-weight:400">'
        f'(last hour)</span></h2>'
        f'{spark_rows or "<p class=muted>No throughput data yet.</p>"}'
        f'</div>')

    # ── right: online availability (24 h bar chart) ────────────────────────────
    avail_box = ""
    now_t = time.time()
    hourly = store.up_hourly(name, now_t - 86400, now_t) if store else []
    if hourly:
        # Uptime across the polls that were actually taken. An hour with no
        # rows is NOT a down hour -- `up` is recorded as 0 on every failed
        # poll, so no rows means nothing asked, which is this server having
        # stopped rather than the router.
        total_polls = sum(cnt for _, _, cnt in hourly)
        up_polls = sum(cnt * avg for _, avg, cnt in hourly)
        avail = (up_polls / total_polls * 100) if total_polls else 100.0
        acol = "#16a34a" if avail >= 99 else "#d97706" if avail >= 90 else "#dc2626"
        # Fill 24 hourly buckets: index 0 = 24h ago, index 23 = current hour
        buckets: list = [None] * 24
        for h_ago, avg_val, _cnt in hourly:
            idx = 23 - int(h_ago)
            if 0 <= idx < 24:
                buckets[idx] = avg_val
        # The current hour is only partly elapsed, and the oldest is only
        # partly inside the window, so neither is a gap worth reporting.
        gaps = sum(1 for b in buckets[1:23] if b is None)

        def _bar(i, b):
            when = 23 - i
            ago = "this hour" if when == 0 else f"{when}h ago"
            if b is None:
                colour, tip = "var(--border)", f"{ago}: not measured"
            elif b >= 0.9:
                colour, tip = "#16a34a", f"{ago}: up"
            elif b < 0.1:
                colour, tip = "#dc2626", f"{ago}: down"
            else:
                colour, tip = "#f97316", f"{ago}: up {b * 100:.0f}% of polls"
            return (f'<div title="{esc(tip)}" style="flex:1;height:28px;'
                    f'background:{colour};border-radius:2px;'
                    f'min-width:2px"></div>')

        bars_h = "".join(_bar(i, b) for i, b in enumerate(buckets))

        # The grey blocks used to sit there unexplained beside "100.0%
        # uptime" -- the bar saying there was a hole and the number saying
        # there was not. Only one of them could be right.
        gap_note = ("" if not gaps else
                    f'<p class="muted" style="font-size:12px;margin:8px 0 0">'
                    f'<span style="display:inline-block;width:9px;height:9px;'
                    f'background:var(--border);border-radius:2px;'
                    f'vertical-align:middle"></span> '
                    f'{gaps} hour{"" if gaps == 1 else "s"} not measured, so '
                    f'the figure above covers the other '
                    f'{24 - gaps}. Grey is missing data, not downtime &mdash; '
                    f'nothing asked during those hours. If every router shows '
                    f'the same gap, it was this server that stopped, not the '
                    f'sites.</p>')

        avail_box = (
            f'<div class="box"><h2 style="margin-bottom:12px">Online Availability</h2>'
            f'<div style="display:flex;gap:2px;margin-bottom:8px">{bars_h}</div>'
            f'<div style="display:flex;justify-content:space-between;'
            f'font-size:12px;color:var(--text-faint)">'
            f'<span>24h ago</span>'
            f'<span style="font-weight:700;color:{acol}">{avail:.1f}% uptime'
            f'{"" if not gaps else " of what was measured"}</span>'
            f'<span>now</span></div>{gap_note}</div>')

    # ── right: active problems ─────────────────────────────────────────────────
    _lc = {"warn": "#d97706", "crit": "#dc2626"}
    if d["problems"]:
        def _since(p):
            if not p.get("since"):
                return ""
            return (f'<div style="font-size:11.5px;color:var(--text-faint);'
                    f'margin-top:2px">since '
                    f'{time.strftime("%d %b %H:%M", time.localtime(p["since"]))}'
                    f' ({esc(human_duration(time.time() - p["since"]))})</div>')
        phtml = "".join(
            f'<div style="padding:8px 10px;margin:4px 0;border-radius:6px;'
            f'border-left:3px solid {_lc.get(str(p["level"]), "#dc2626")};'
            f'background:{_lc.get(str(p["level"]), "#dc2626")}15">'
            f'<span style="font-weight:600;font-size:13px;'
            f'color:{_lc.get(str(p["level"]), "#dc2626")}">'
            f'{esc(_problem_label(p))}</span>{_since(p)}</div>'
            for p in d["problems"])
    else:
        phtml = ('<p style="color:var(--success-text);font-weight:600;padding:4px 0">'
                 'No active problems</p>')
    # id="alerts" is what the dashboard's alert count links to.
    probs_box = (f'<div class="box" id="alerts"><h2 style="margin-bottom:12px">'
                 f'Active Problems</h2>{phtml}</div>')

    # ── right: diagnosis ───────────────────────────────────────────────────────
    internet_down = any(p["key"] in ("internet_down", "wan_failover")
                        for p in d["problems"])
    mins = (max(0, int((time.time() - last_change) / 60)) if last_change else None)
    # While the AI monitor has an incident open it says all of this and more
    # (with the router's evidence and anything found online), so the older
    # one-line guess would only repeat it less well.
    diag_html = ("" if incident_open else
                 _diagnosis_box(_diagnose(d["up"], internet_down, mins,
                                          others_down)))

    iface_card = (f'<div class="box"><h2>Interfaces</h2>'
                  f'<p class="muted">Port list, VLANs, bridges and IP addresses.</p>'
                  f'<a class="btn ghost" href="/device?name={q}&tab=interfaces">'
                  f'View interfaces</a></div>')

    # ── assemble ───────────────────────────────────────────────────────────────
    inner = (
        f'<div class="wrap" style="max-width:1300px">'
        f'<h1 style="display:flex;align-items:center;gap:12px">{esc(name)}'
        f'<span class="badge {badge[0]}">{badge[1]}</span></h1>'
        f'{tabbar}{facts_bar}{restart_html}{notice_html}'
        # During an outage "what happened" is the first thing anybody opening
        # this page wants, so it spans the page; otherwise it is a footnote
        # in the side column.
        f'{ai_html if incident_open else ""}'
        f'<div class="ovgrid">'
        f'<div class="ovcol">{left_col}</div>'
        f'<div class="ovcol">{center_wan}{center_throughput}</div>'
        f'<div class="ovcol">'
        f'{"" if incident_open else ai_html}{avail_box}{access_html}'
        f'{probs_box}{diag_html or ""}{iface_card}</div>'
        f'</div>'
        f'<p style="margin-top:16px"><a href="/dashboard">&larr; dashboard</a></p>'
        f'</div>')
    return _page(name, _header(user, "/dashboard") + inner)


def _port_is_listening(port: int, timeout: float = 1.0) -> bool:
    """Whether something on THIS machine accepts connections on `port`.

    The hub proxies remote access, so the listener is local and this is a
    loopback connect -- fast, and truthful in a way the grant record is not.
    A grant is a row in a JSON file; it says what was asked for, never what
    happened.
    """
    import socket as _sock
    for family, addr in ((_sock.AF_INET, "127.0.0.1"),
                         (_sock.AF_INET6, "::1")):
        try:
            with _sock.socket(family, _sock.SOCK_STREAM) as sk:
                sk.settimeout(timeout)
                if sk.connect_ex((addr, int(port))) == 0:
                    return True
        except OSError:
            continue
    return False


def _host_is_unroutable(host: str) -> bool:
    """Can a browser somewhere else reach this address at all?

    Private, loopback and link-local addresses are reachable only from
    inside the server's own network. A hostname is assumed routable -- it is
    whoever set it up who decides what it resolves to.
    """
    h = (host or "").strip().strip("[]").split("%")[0]
    if not h or h == "localhost":
        return True
    import ipaddress
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_unspecified)


_HOST_NOT_PUBLIC = (
    "That address is not on the public internet. Enter the router's public "
    "IP address or hostname -- or leave it blank and set the router up with "
    "the provisioning script, which connects it over the secure tunnel.")
_HOST_NOT_YOURS = (
    "That address is inside the secure tunnel and belongs to another router. "
    "Leave it blank and set this router up with the provisioning script: it "
    "is given its own tunnel address.")


def _device_host_problem(host, names, current_host, hub, resolve=None,
                         server_ips=()) -> str:
    """Why a company may not point a device at `host`; "" if it may.

    The server connects to whatever a device's host says, logs in to it and
    shows on the page how that went. Pointed at the server itself, its own
    network, or another company's router inside the tunnel, that is a way
    to reach -- and try passwords against -- what only the server can see.
    So a company's router is on a public address that is not the server's
    own (`server_ips`: reaching itself that way skips its firewall), or in
    the tunnel at the address leased to that very router. `names` are the
    names the device already had -- none for a new one, which is given its
    tunnel address by provisioning, never by typing one in: a lease left
    behind by a deleted router must not go to whoever reuses its name. The
    address it already has is never refused, so editing a device always
    works. A hostname is checked by what it resolves to now; one that does
    not resolve is let through, as there is nothing there to reach.
    """
    import ipaddress
    import socket as _socket
    h = (host or "").strip().strip("[]").split("%")[0]
    if not h or h == (current_host or "").strip():
        return ""
    if h.lower() == "localhost" or h.lower().endswith(".localhost"):
        return _HOST_NOT_PUBLIC
    try:
        subnet = ipaddress.ip_network(
            (hub or {}).get("subnet") or _HUB_SUBNET_DEFAULT, strict=False)
    except ValueError:
        subnet = ipaddress.ip_network(_HUB_SUBNET_DEFAULT)
    try:
        addrs = {ipaddress.ip_address(h)}
    except ValueError:
        try:
            addrs = {ipaddress.ip_address(i[4][0].split("%")[0])
                     for i in (resolve or _socket.getaddrinfo)(h, None)}
        except (OSError, ValueError, UnicodeError):
            return ""
    leases = (hub or {}).get("leases") or {}
    meta = (hub or {}).get("leases_meta") or {}
    own = {leases.get(n) for n in names} | {(meta.get(n) or {}).get("ip")
                                            for n in names}
    server = {s for s in server_ips if s}
    for ip in addrs:
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if ip.version == 6 and (ip.sixtofour or ip.teredo
                                or ip in ipaddress.ip_network("64:ff9b::/96")):
            return _HOST_NOT_PUBLIC     # an IPv4 address wrapped in IPv6
        if ip.version == 4 and ip in subnet:
            if str(ip) not in own:
                return _HOST_NOT_YOURS
        elif not ip.is_global or ip.is_multicast or str(ip) in server:
            return _HOST_NOT_PUBLIC
    return ""


def _server_own_ips(hub) -> set:
    """This server's own addresses, as a device's host would name them: the
    hub's public address, the one it reaches the internet from, and what
    its own name resolves to."""
    import socket as _socket
    ips = {(hub or {}).get("hub_ip") or "", _detect_server_ip()}
    try:
        ips.update(_socket.gethostbyname_ex(_socket.gethostname())[2])
    except OSError:
        pass
    return {i for i in ips if i}


def _strip_port(host: str) -> str:
    """"example.com:8080" -> "example.com"; "[::1]:80" -> "::1"."""
    h = (host or "").strip()
    if h.startswith("["):
        return h.split("]")[0].lstrip("[")
    return h.split(":")[0] if h.count(":") == 1 else h


def _access_link_host(access_cfg, request_host: str) -> str:
    """The address a remote-access link should point at.

    The configured host wins whenever it can actually be reached. It is only
    overridden when it demonstrably cannot -- a private address on a NATed
    server -- and the browser is already talking to us on one that can.
    """
    cfg = str((access_cfg or {}).get("hub_host", "") or "").strip()
    req = _strip_port(request_host)
    if req and _host_is_unroutable(cfg) and not _host_is_unroutable(req):
        return req
    return cfg


def _webfig_link_state(access_cfg, resolved_host: str = "") -> tuple:
    """(host_for_links, note) for WebFig, decided from what is really served.

    Asked here, when the link is drawn, rather than left for the browser to
    discover. A certificate the browser refuses plus HSTS is a link that
    cannot be opened at all, and finding that out from Chrome tells somebody
    about the certificate and nothing about the port or the way past it.
    """
    cfg = access_cfg or {}
    host = (resolved_host or "").strip() or str(
        cfg.get("hub_host", "") or "").strip()
    if not host:
        return "", ""
    try:
        from .access import hsts_is_set, link_host, resolve_cert
        _c, _k, source = resolve_cert(host, cfg.get("tls_cert", ""),
                                      cfg.get("tls_key", ""))
        use, why = link_host(host, source, hsts_is_set(), host)
        if source == "letsencrypt":
            return use, ""
        if why:
            return use, why
        return use, (
            "the certificate on the WebFig port is self-signed, so the "
            "browser warns before it opens. Click through once and it is "
            "remembered. A real certificate for this host removes it.")
    except Exception:  # noqa: BLE001 - a link is worth more than this note
        log.exception("could not work out the WebFig link state")
        return host, ""


# The reload timer runs once a minute; the file watcher usually beats it.
_ACCESS_APPLY_GRACE = 75


def _access_not_open(label, grant, status, close_html, staff=False,
                     now=None) -> str:
    """Why a granted port is not open yet, from what the hub's reload unit
    last recorded (access-status.json) -- not the same two shell commands
    for every cause. Customers are told it is the hub's fault and to tell
    support; the platform admin also gets nginx's words and the fix."""
    now = time.time() if now is None else now
    status = status or {}
    port = grant["port"]
    opened = float(grant.get("opened") or grant.get("created") or 0)
    ran = float(status.get("ran") or 0)

    def hhmm(ts):
        return time.strftime("%H:%M:%S", time.localtime(ts))

    if ran < opened and now - opened < _ACCESS_APPLY_GRACE:
        return (f'<div class="linkrow" style="display:block" '
                f'data-access-pending="1"><b>{label}</b> '
                f'<span class="muted">opening &mdash; the hub is setting up '
                f'port {port}. This takes up to a minute; the page checks '
                f'again by itself.</span> &nbsp;{close_html}</div>')
    fix, detail = "", ""
    if ran < opened and not ran:
        why = ("the hub has never recorded applying remote access: the "
               "service that opens the ports is not running, or this server "
               "was updated without re-running the installer.")
        fix = "sudo bash deploy/install.sh"
    elif ran < opened:
        why = (f"the service that opens the ports last ran at {hhmm(ran)}, "
               f"before this was opened. Its file watcher and once-a-minute "
               f"timer have stopped.")
        fix = ("sudo systemctl enable --now easymikrotik-access-reload.path "
               "easymikrotik-access-reload.timer")
    elif status.get("error"):
        why = f"the hub tried at {hhmm(ran)} and failed: {status['error']}."
        detail = status.get("detail") or ""
        fix = ("sudo nginx -t && sudo systemctl start "
               "easymikrotik-access-reload.service")
    else:
        why = (f"the hub opened it at {hhmm(ran)}, but nothing is listening "
               f"on port {port} now: nginx has stopped or restarted since.")
        fix = "sudo systemctl status nginx --no-pager"
    if not staff:
        return (f'<div class="linkrow" style="display:block">'
                f'<b>{label}</b> <span style="color:#b91c1c">&#9888; could '
                f'not be opened</span><br><span class="muted">This is a fault '
                f'on our server, not on your router. Please let support '
                f'know; Close and try again later.</span> &nbsp;{close_html}'
                f'</div>')
    return (f'<div class="linkrow" style="display:block">'
            f'<b>{label}</b> <span style="color:#b91c1c">&#9888; the hub is '
            f'not listening on port {port}</span><br>'
            f'<span class="muted">{esc(why[0].upper() + why[1:])}</span>'
            + (f'<pre style="white-space:pre-wrap;font-size:11px;margin:6px 0;'
               f'max-height:140px;overflow:auto">{esc(detail[-800:])}</pre>'
               if detail else "")
            + f'<span class="muted">On the server: <code>{esc(fix)}</code>'
            f'</span> &nbsp;{close_html}</div>')


def _access_box(name, csrf, hub_host, tunnel_ip, creds, grants,
                link_host_override="", cert_note="", status=None,
                staff=False) -> str:
    """On-demand remote access through the hub. `grants` maps kind -> active
    grant dict (or None). Each kind shows either an Open button or the live
    connection details + a countdown + Close while a grant is active."""
    if not csrf:
        return ""
    q = esc(name)
    if not hub_host:
        return ""
    if not tunnel_ip:
        return ('<div class="box"><h2>Remote access</h2>'
                '<p class="muted">This device has no hub tunnel yet. Provision it '
                '(Maintenance &rarr; Provision) so it dials home, then you can '
                'open WebFig / Winbox here.</p></div>')
    u, pw = esc(creds.get("user", "")), esc(creds.get("pwd", ""))

    def close_btn(kind):
        return (f'<form method="POST" action="/device/access" '
                f'style="display:inline">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="device" value="{q}">'
                f'<input type="hidden" name="kind" value="{kind}">'
                f'<input type="hidden" name="action" value="close">'
                f'<button class="btn ghost" type="submit">Close</button>'
                f'</form>')

    def row(kind, label, how):
        g = grants.get(kind)
        if g:
            port = g["port"]
            exp = int(g["expires"])
            # A grant is a row in a file: it records what was asked for, not
            # what happened. Between here and a working link sit nginx, a
            # systemd path unit, a rendered server block and a certificate --
            # and when any of them is missing the browser just says
            # ERR_CONNECTION_REFUSED with nothing to point at.
            if not _port_is_listening(port):
                return _access_not_open(label, g, status, close_btn(kind),
                                        staff=staff)
            if kind == "webfig":
                _lh = link_host_override or hub_host
                target = (f'<a href="https://{esc(_lh)}:{port}" '
                          f'target="_blank" rel="noopener">'
                          f'https://{esc(_lh)}:{port}</a>')
                if cert_note:
                    target += (f'<br><span class="muted" '
                               f'style="font-size:11px;color:var(--warning-text)">'
                               f'{esc(cert_note)}</span>')
            else:
                target = (f'<code>{esc(hub_host)}:{port}</code> '
                          f'<span class="muted">(enter in the Winbox client)</span>')
            close = close_btn(kind)
            return (f'<div class="linkrow" style="display:block">'
                    f'<b>{label}</b> &nbsp;{target} &nbsp;'
                    f'<span class="muted" data-expires="{exp}">'
                    f'expires in …</span> &nbsp;{close}<br>'
                    f'<span class="muted">{how} &middot; sign in with '
                    f'<b>{u}</b> / <b>{pw}</b></span></div>')
        return (f'<div class="linkrow" style="display:block">'
                f'<form method="POST" action="/device/access" '
                f'style="display:inline">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="device" value="{q}">'
                f'<input type="hidden" name="kind" value="{kind}">'
                f'<input type="hidden" name="action" value="open">'
                f'<button class="btn" type="submit">Open {label}</button></form> '
                f'<span class="muted">{how}</span></div>')

    return (f'<div class="box"><h2>Remote access <span class="muted" '
            f'style="font-weight:400;font-size:13px">(through the hub — no public '
            f'IP on the router)</span></h2>'
            f'{row("webfig", "WebFig", "Browser management over HTTPS")}'
            f'{row("winbox", "Winbox", "Desktop Winbox client (raw TCP)")}'
            f'<p class="muted" style="margin:10px 0 0">Access opens for a few '
            f'minutes then closes itself, so the router is never left exposed.</p>'
            f'{_ACCESS_JS}</div>')


_ACCESS_JS = """
<script>
 // Live "expires in mm:ss" countdown for any open access grant.
 function mmTickAccess(){
   document.querySelectorAll('[data-expires]').forEach(function(el){
     var left=Math.max(0, (+el.getAttribute('data-expires'))*1000 - Date.now());
     var s=Math.floor(left/1000), m=Math.floor(s/60);
     el.textContent = left ? ('expires in '+m+':'+('0'+(s%60)).slice(-2))
                           : 'expired — refresh';
   });
 }
 mmTickAccess(); setInterval(mmTickAccess, 1000);
 // A port the hub is still opening: look again shortly, rather than leave
 // an "opening" note on screen that never changes.
 if (document.querySelector('[data-access-pending]'))
   setTimeout(function(){ location.reload(); }, 6000);
</script>"""


def _device_forget_box(name, csrf) -> str:
    """Admin-only: remove this device from the dashboard entirely — deletes it
    from the devices DB (if managed) and purges its metrics + saved state, so a
    stale/orphan device that's stuck on the dashboard can be cleared from here."""
    if not csrf:
        return ""
    q = esc(name)
    return (f'<div class="box" style="border-left:4px solid #dc2626">'
            f'<h2>Remove from dashboard</h2>'
            f'<p class="muted">Deletes <b>{q}</b> from the device list and purges '
            f'its metrics history and saved state.</p>'
            f'<p class="muted">Before deleting, mikromon will attempt to connect '
            f'to the router and <b>remove the WireGuard hub tunnel and monitoring '
            f'user</b> so it stops dialling home. This requires the push/admin '
            f'credentials to be set on the Devices page.</p>'
            f'<form method="POST" action="/device/forget" onsubmit="'
            f'{confirm_attr(f"Remove {name} from the dashboard and decommission its router config?")}">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="device" value="{q}">'
            f'<div class="actions"><button class="btn red" type="submit">'
            f'Decommission &amp; remove</button></div></form></div>')


def _render_offboard_page(name, result, back_url, user) -> str:
    """Summary page shown after a device is deleted, describing what was cleaned
    up on the router (or why cleanup could not run)."""
    q = esc(name)
    steps = result.get("steps", [])
    conn_err = result.get("error")
    _icon = {"ok": "✓", "warn": "⚠", "error": "✗", "fixed": "✓"}
    _col = {"ok": "#16a34a", "warn": "#d97706", "error": "#dc2626",
            "fixed": "#16a34a"}
    if conn_err:
        router_box = (
            f'<div class="box" style="border-left:4px solid #d97706;margin-top:16px">'
            f'<b style="color:var(--warning-text)">Router could not be reached</b>'
            f'<p class="muted" style="margin-top:6px">{esc(conn_err)}</p>'
            f'<p class="muted">The device has been removed from the dashboard. '
            f'You will need to manually log in to the router and:<br>'
            f'&nbsp;• Remove the <code>mikromon</code> WireGuard interface<br>'
            f'&nbsp;• Delete the <code>{esc(result.get("username","mkmonitor"))}'
            f'</code> user</p></div>')
    elif steps:
        rows = "".join(
            f'<div style="padding:3px 0;color:{_col.get(s["level"],"#374151")}">'
            f'<b>{_icon.get(s["level"], "·")}</b>&nbsp;{esc(s["msg"])}</div>'
            for s in steps)
        has_err = any(s["level"] == "error" for s in steps)
        border = "#dc2626" if has_err else "#16a34a"
        router_box = (
            f'<div class="box" style="border-left:4px solid {border};margin-top:16px">'
            f'<b>Router cleanup</b>'
            f'<div style="margin-top:8px;font-size:14px">{rows}</div>'
            + ('<p class="muted" style="margin-top:8px">Some steps failed — '
               'check the router manually if the tunnel or user persists.</p>'
               if has_err else "")
            + '</div>')
    else:
        router_box = ""
    body = (
        f'<div class="wrap">'
        f'<h1 style="margin-bottom:6px">{q} removed</h1>'
        f'<p class="muted">Removed from the dashboard and its metrics history '
        f'cleared.</p>'
        f'{router_box}'
        f'<div class="actions" style="margin-top:20px">'
        f'<a class="btn" href="{esc(back_url)}">Done</a>'
        f'</div></div>')
    return _page(f"{q} · Removed", _header(user, "/dashboard") + body)


_PWALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
# Special characters that are safe inside a RouterOS double-quoted string and
# paste cleanly into a terminal script. Deliberately EXCLUDES " \ $ (string
# terminator, escape char, and RouterOS variable-expansion trigger) plus spaces.
_PW_SPECIALS = "!#%*+-=?@^_.:~"


def _gen_password(n=20) -> str:
    """A strong password (letters, digits and script-safe specials) that pastes
    cleanly into a RouterOS terminal script. Ambiguous characters (0/O/1/l) are
    omitted; the result always contains lower, upper, a digit and a special."""
    pool = _PWALPHABET + _PW_SPECIALS
    while True:
        pw = "".join(secrets.choice(pool) for _ in range(n))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw)
                and any(c in _PW_SPECIALS for c in pw)):
            return pw


def _user_slug(s) -> str:
    out = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(s or "").strip()).strip("-")
    return out[:32] or "mikromon"


# --- hub (WireGuard server) settings + per-device peer registry -------------
# The dashboard runs ON the Ubuntu server, so it can auto-detect the server's
# own IP, generate each device's WireGuard keypair, and write the device's peer
# into a peers file that the hub's wg0 reads (set up by deploy/install.sh). That
# way the provisioning script is filled with the SERVER's real details and the
# hub already accepts the peer — no manual entry, no mismatch.
_HUB_SUBNET_DEFAULT = "10.10.0.0/16"
_WG_PEERS_DEFAULT = "/etc/wireguard/wg-peers.conf"
_WG_ROUTES_DEFAULT = "/etc/wireguard/wg-routes.conf"
_WG_PORT_DEFAULT = "51820"


def _detect_server_ip() -> str:
    import socket as _socket
    try:
        s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:  # noqa: BLE001
        return ""


def _hub_path(devices_db) -> str:
    d = (os.path.dirname(devices_db) if devices_db else "") or "."
    return os.path.join(d, "hub.json")


def _access_grants_path(devices_db) -> str:
    d = (os.path.dirname(devices_db) if devices_db else "") or "."
    return os.path.join(d, "access-grants.json")


def _hub_tunnel_ip(hub) -> str:
    """The hub's own address inside the tunnel (the .1 of the WG subnet) — what
    a router pings to prove it still has management connectivity."""
    subnet = (hub or {}).get("subnet", _HUB_SUBNET_DEFAULT)
    base = subnet.split("/")[0].rsplit(".", 1)[0]
    return f"{base}.1"


def _device_tunnel_ip(name, devices_db) -> str:
    """The device's tunnel IP (10.10.0.x) — from its saved host if that's
    already a tunnel address, else from the hub lease table in hub.json."""
    hub = _hub_load(_hub_path(devices_db))
    meta = (hub.get("leases_meta") or {}).get(name) or {}
    if meta.get("ip"):
        return meta["ip"]
    lease = (hub.get("leases") or {}).get(name)
    if lease:
        return lease
    return ""


def _atomic_write(path, text: str) -> None:
    """Replace a file's contents without any reader seeing it half-written.

    The hub's peers and routes files are watched by a systemd .path unit that
    reloads WireGuard the moment they change. The obvious open(path, "w")
    truncates first and writes after, so the watcher fires on an empty file
    and `wg syncconf` applies whatever it managed to read -- dropping every
    peer it did not see, while the file on disk ends up perfectly correct.

    Preferred path is a temp file renamed into place, which cannot be
    observed half-done. The temp file goes in the target's OWN directory:
    os.replace is only atomic within one filesystem, and /tmp to
    /etc/wireguard would cross a mount boundary on a real hub.
    """
    d = os.path.dirname(os.path.abspath(path)) or "."
    try:
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".mikromon-", suffix=".tmp")
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise
        # The directory is not writable by this service -- install.sh sets
        # /etc/wireguard to 750 root:<service user>, which grants read and
        # traverse but not create. Nothing can be renamed into place there.
        _inplace_write(path, text)
        return
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            # The rename is atomic, but a crash between rename and writeback
            # could still leave the new name pointing at unwritten blocks.
            os.fsync(f.fileno())
        # Renaming drops whatever mode/owner the real file had, so carry it
        # across -- otherwise the peers file becomes 0600 owned by the
        # service user and the next reload cannot read it.
        try:
            st = os.stat(path)
            os.chmod(tmp, stat.S_IMODE(st.st_mode))
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except (AttributeError, PermissionError, OSError):
                pass        # not root, or not a platform with chown
        except FileNotFoundError:
            pass            # first write; the default mode is fine
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _inplace_write(path, text: str) -> None:
    """Overwrite a file's contents without ever emptying it.

    Used only where the directory forbids creating the temp file a rename
    needs. Deliberately NOT open(path, "w"): that truncates before writing
    anything, and a watcher firing on the empty file is precisely what turned
    a peer-file update into a fleet-wide outage.

    Opening "r+" and truncating AFTER the write means the file is never
    zero-length. A reader that catches it mid-write sees a complete peer list
    that is merely a few bytes stale -- which wg syncconf applies harmlessly
    -- instead of an empty one, which it applies by removing every peer.
    """
    raw = text.encode("utf-8")
    # O_BINARY matters on Windows, where os.open defaults to text mode and
    # rewrites each newline as a carriage-return pair. The file on disk is
    # then LONGER than the buffer, so truncating to the buffer's length cuts
    # the tail off and leaves the last peer block short. Caught by the test
    # that shrinks the file repeatedly.
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o640)
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        written = 0
        while written < len(raw):
            written += os.write(fd, raw[written:])
        os.ftruncate(fd, len(raw))
        os.fsync(fd)
    finally:
        os.close(fd)
    # Expected, not a fault: /etc/wireguard stays closed to this service on
    # purpose (group write there would let it replace wg0.conf, which root
    # runs). It used to log "Run: sudo chmod 770" here, which is that hole.
    log.debug("wrote %s in place (its directory is read-only to this "
              "service by design)", path)


def _wg_snapshot(iface: str = "wg0") -> tuple:
    """(dump text, "") as root last read it, or ("", why there is none).

    Written every 30 seconds by mikromon-status.service, with the hub's
    private key blanked out of the first line.
    """
    from .selfcheck import STATUS_MAX_AGE, _status
    dump, age = _status(f"{iface}.dump")
    if dump is not None and age <= STATUS_MAX_AGE:
        return dump, ""
    failed, fage = _status(f"{iface}.err")
    if failed is not None and fage <= STATUS_MAX_AGE:
        return "", failed.strip() or f"{iface} cannot be read"
    if dump is not None or failed is not None:
        stale = age if dump is not None else fage
        return "", (f"the last reading is {stale / 60:.0f} minutes old -- "
                    f"mikromon-status.timer has stopped")
    return "", ("this service runs without root; install the root reader "
                "with: sudo bash deploy/install.sh")


def _wg_dump(iface: str = "wg0") -> tuple:
    """(peers, error) from `wg show <iface> dump`.

    peers maps public key -> {"endpoint", "allowed", "handshake", "rx", "tx"}.
    Needs CAP_NET_ADMIN, which this service does not have -- and it runs
    with NoNewPrivileges, so sudo cannot give it that either. On the server
    the answer comes from the root-run status snapshot (_wg_snapshot);
    without one this returns an error rather than pretending the fleet is
    fine.
    """
    import subprocess
    try:
        r = subprocess.run(["wg", "show", iface, "dump"],
                           capture_output=True, text=True, timeout=8)
    except FileNotFoundError:
        return {}, "wireguard-tools is not installed on this server"
    except Exception as exc:  # noqa: BLE001
        return {}, str(exc)
    if r.returncode == 0:
        out = r.stdout
    else:
        out, err = _wg_snapshot(iface)
        if err:
            return {}, err

    peers = {}
    for i, line in enumerate(out.splitlines()):
        # The first line describes the interface itself, not a peer.
        if i == 0:
            continue
        f = line.split("\t")
        if len(f) < 8:
            continue
        try:
            hs = int(f[4] or 0)
        except ValueError:
            hs = 0
        try:
            rx, tx = int(f[5] or 0), int(f[6] or 0)
        except ValueError:
            rx = tx = 0
        peers[f[0]] = {"endpoint": f[2], "allowed": f[3],
                       "handshake": hs, "rx": rx, "tx": tx}
    return peers, ""


def _tunnel_health_rows(hub, peers_path):
    """One row per registered router: intended -> written -> loaded -> heard.

    Returns (rows, wg_error). Each row is a dict the renderer turns into a
    line; the verdict is computed here because it is the whole point, and
    reading three columns to work it out by eye is what we have been doing
    by hand all week.
    """
    import time as _t
    leases = _hub_wg_leases(hub)
    try:
        with open(peers_path, encoding="utf-8") as fh:
            written = fh.read()
    except OSError:
        written = ""
    live, wg_err = _wg_dump()
    now = _t.time()
    rows = []
    for name, lease in sorted(leases.items()):
        pub = (lease or {}).get("pubkey") or ""
        ip = (lease or {}).get("ip") or ""
        in_file = bool(pub) and pub in written
        p = live.get(pub) if pub else None
        age = (now - p["handshake"]) if (p and p.get("handshake")) else None
        if not pub or not ip:
            verdict, ok = "no key registered — never provisioned", False
        elif not in_file:
            verdict, ok = ("missing from the peers file — press Reload hub "
                           "peers", False)
        elif wg_err:
            verdict, ok = "cannot read the running state", False
        elif p is None:
            verdict, ok = ("IN THE FILE BUT NOT LOADED — the hub never "
                           "applied it, so every packet from this router is "
                           "discarded", False)
        elif age is None:
            # The endpoint separates the two causes, and it is the one
            # signal that cannot lie: WireGuard fills it in from any packet
            # that DECRYPTS with this peer's key. Blank means nothing has
            # ever arrived that belongs to this router. Present, with no
            # handshake, means packets arrive and are rejected.
            #
            # Working that out by hand cost days on one site.
            ep = (p.get("endpoint") or "").strip()
            if ep and ep != "(none)":
                verdict, ok = (f"packets ARRIVE from {ep} but are rejected — "
                               f"the router is using a different key than "
                               f"the one registered here", False)
            else:
                verdict, ok = ("nothing has EVER arrived from this router — "
                               "its config and key here are fine, so the "
                               "site's link is not letting the tunnel out "
                               "(UDP blocked upstream, or the router is "
                               "off)", False)
        elif age > 300:
            verdict, ok = (f"last handshake {int(age // 60)} min ago — the "
                           f"tunnel has stopped", False)
        else:
            verdict, ok = (f"up, handshake {int(age)}s ago", True)
        rows.append({"name": name, "ip": ip, "pubkey": pub,
                     "in_file": in_file, "loaded": p is not None,
                     "age": age, "rx": (p or {}).get("rx", 0),
                     "verdict": verdict, "ok": ok})
    return rows, wg_err


# What config.example.yaml ships. The self-check only needs to know
# roughly where the retention window is, to spot data far outside it.
_RETENTION_DAYS_DEFAULT = 30


def _billing_status():
    """What the renewal timer last did, or None when it is not running."""
    try:
        from .billing_runner import status
        return status()
    except Exception:  # noqa: BLE001
        return None


def _card_ready(auth) -> bool:
    """Can the link on an invoice actually take a payment?"""
    try:
        from .billing_runner import card_ready
        return card_ready(auth)
    except Exception:  # noqa: BLE001
        return False


def _billing_lists(billing, auth):
    """(upcoming, outstanding) for the panel. Never breaks the page."""
    try:
        from .billing_runner import outstanding, upcoming
        return upcoming(billing, auth), outstanding(billing, auth)
    except Exception:  # noqa: BLE001
        log.exception("could not read the billing lists")
        return [], []


def _usable_public_host(host: str) -> str:
    """The host part of a URL a customer could actually open, or "".

    Rejects the addresses that work only from here: localhost, a bare IP
    (which a browser will warn about and a certificate will not match), and
    anything without a dot in it. An invoice goes to somebody who is not on
    this network, so a link built from one of those is worse than no link --
    it looks like a way to pay and is not.
    """
    host = (host or "").strip()
    if host.count(":") == 1:
        host = host.rsplit(":", 1)[0]          # a :port -- IPv6 has more
    host = host.strip("[]").lower()
    if not host or "." not in host:
        return ""
    if host in ("localhost", "127.0.0.1", "::1"):
        return ""
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return ""                              # a bare IP is not a pay link
    except ValueError:
        pass
    return host


def _public_base(auth=None) -> str:
    """Where a customer reaches this server, for links on an invoice.

    Read from settings rather than guessed, because an invoice goes to
    somebody who is not here and a link built from an internal address is a
    link that quietly does nothing.
    """
    try:
        return str((auth.get_setting("public_base_url") or "")).strip() \
            if auth else ""
    except Exception:  # noqa: BLE001
        return ""


def _learn_public_base(auth, host: str, https: bool) -> str:
    """Record where customers reach this server, from a request that did.

    Only when nothing is set: an address entered on purpose always wins, and
    this never moves one that already exists.
    """
    if auth is None:
        return ""
    have = _public_base(auth)
    if have:
        return have
    name = _usable_public_host(host)
    if not name:
        return ""
    base = ("https" if https else "http") + "://" + name
    try:
        auth.set_setting("public_base_url", base)
    except Exception:  # noqa: BLE001
        log.exception("could not record the public address")
        return ""
    log.info("pay links will use %s (learned from the admin panel)", base)
    return base


_SAMPLE_ORG = "Sample Company"


def _sample_order(plan, now=None) -> dict:
    """An order that does not exist, shaped exactly like one that does.

    Built rather than read so the preview can never show, or alter, a real
    company's invoice -- and so it works on a server that has not raised one
    yet, which is the server whose invoices most need looking at.
    """
    from .billing import payment_reference

    now = now or time.time()
    return {"id": 0, "org_id": 0, "plan": plan["name"],
            "amount_cents": int(round(plan["price_usd"] * 100)),
            "currency": "USD", "months": 1, "status": "paid",
            "created": now, "paid": now,
            "reference": payment_reference(0, _SAMPLE_ORG)}


def _renewal_email(org_name, plan, amount, currency, period_end, due_days,
                   link, ref, replaces: str = "",
                   attached: bool = False, price_line: str = "") -> tuple:
    """(subject, body) for a renewal invoice. Builds it; does not send it.

    Separated so the preview in Platform admin shows the message that will
    actually arrive, rather than a second copy of it written to look the
    same and then free to drift away from it.
    """
    from .billing import money

    when = time.strftime("%d %B %Y", time.localtime(period_end))
    total = money(amount, currency)
    cap = int(plan.get("devices") or 0)
    cap_words = f"up to {cap} devices" if cap else "unlimited devices"
    line = price_line or f"  {total} for the month"
    text = (
        f"Hello,\n\n"
        + (f"This invoice replaces the one sent earlier for {replaces}: "
           f"you have since moved to {plan['label']}, so next month is "
           f"billed at its price. The earlier invoice is withdrawn; please "
           f"pay this one instead.\n\n" if replaces else "")
        + f"Your EasyMikroTik packet for {org_name} renews on {when}.\n\n"
        f"  Router monitoring, {cap_words}\n"
        f"{line}\n"
        f"  Payable within {due_days} days\n\n"
        f"{_how_to_pay(link, ref)}\n\n"
        + (_ATTACHED if attached else "")
        + f"Thank you,\nEasyMikroTik\n")
    return f"EasyMikroTik invoice \u2014 {total}, due {when}", text


def _how_to_pay(link: str, ref: str) -> str:
    """The paragraph every billing email ends on: the card link, or -- only
    when card payment is off -- the bank transfer.

    Never both. A bank transfer lands where this server cannot see it, so
    somebody here has to find it on a statement and record it by hand; an
    email offering it beside a working card link was inviting the one
    payment that can leave a paid-up company suspended.
    """
    if link:
        return (f"Pay now: {link}\n\n"
                f"Paying by card takes a moment and your service simply "
                f"carries on -- nobody here has to do anything.")
    return ("To pay, sign in to your account and open Billing.\n\n"
            f"Paying by bank transfer? Quote {ref} so the payment can be "
            f"matched to your account.")


def _signup_code_email(code: str, company: str) -> tuple:
    """(subject, text, html) of the email carrying a sign-up code. The code
    leads the subject, so a phone's notification shows it without opening
    the message."""
    from html import escape

    from .auth import OTP_TTL
    from .brand import BRAND
    mins = OTP_TTL // 60
    subject = f"{code} is your {BRAND} sign-up code"
    text = (f"Hello,\n\n"
            f"Someone (hopefully you) is creating an {BRAND} account for "
            f"\"{company}\" with this email address.\n\n"
            f"Your code: {code}\n\n"
            f"Type it on the sign-up page to finish. It works for {mins} "
            f"minutes.\n\n"
            f"Not you? Ignore this email -- no account is created without "
            f"the code.\n")
    html = (f'<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;'
            f'color:#0f172a">'
            f'<p>Someone (hopefully you) is creating an {BRAND} account for '
            f'<b>{escape(company)}</b> with this email address.</p>'
            f'<p style="margin:18px 0 6px">Your code:</p>'
            f'<p style="font-size:30px;font-weight:700;letter-spacing:8px;'
            f'margin:0 0 18px;font-family:Consolas,monospace">{code}</p>'
            f'<p>Type it on the sign-up page to finish. It works for {mins} '
            f'minutes.</p>'
            f'<p style="color:#64748b;font-size:12px">Not you? Ignore this '
            f'email &mdash; no account is created without the code.</p></div>')
    return subject, text, html


def _send_new_login_email(auth, smtp_cfg, user: dict, ip: str, agent: str,
                          when: float) -> None:
    """Tell someone their account was just signed in to from an address it
    has never been used from. Nothing is blocked: the point is that a
    password somebody else has is noticed the first time it is used."""
    from email.message import EmailMessage

    from .notify.org_email import _smtp_send, effective_smtp
    to = (user.get("email") or "").strip()
    smtp = effective_smtp(auth, smtp_cfg) if auth is not None else None
    if not to or not (smtp and getattr(smtp, "host", "")):
        return
    stamp = time.strftime("%d %b %Y %H:%M", time.localtime(when))
    msg = EmailMessage()
    msg["Subject"] = (f"{smtp.subject_prefix} New sign-in to your "
                      f"{_BRAND} account").strip()
    msg["From"] = smtp.from_addr
    msg["To"] = to
    msg.set_content(
        f"Hello,\n\n"
        f"Your {_BRAND} account ({to}) was signed in to on {stamp} from an "
        f"address it has not been used from before:\n\n"
        f"  Address: {ip}\n"
        f"  Browser: {(agent or 'not given')[:200]}\n\n"
        f"If that was you -- a new phone, a new office, travelling -- there is "
        f"nothing to do.\n\n"
        f"If it was not you, somebody has your password. Sign in, change it "
        f"under Account (that signs every other session out), and turn on "
        f"two-factor sign-in there.\n\n"
        f"{_BRAND}\n")
    _smtp_send(smtp, msg)


def _send_signup_code(smtp_cfg, to: str, code: str, company: str) -> None:
    """Email a sign-up code. Raises if it could not be sent, so the sign-up
    page can say so rather than wait for a code that is never coming."""
    from email.message import EmailMessage

    from .notify.org_email import _smtp_send
    subject, text, html = _signup_code_email(code, company)
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_cfg.from_addr
    msg["To"] = to
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    _smtp_send(smtp_cfg, msg)


def _password_reset_email(reset_url: str) -> tuple:
    """(subject, text, html) of the email carrying a password-reset link."""
    from html import escape

    from .auth import RESET_TTL
    from .brand import BRAND
    mins = RESET_TTL // 60
    subject = f"Reset your {BRAND} password"
    text = (f"Hello,\n\n"
            f"Someone (hopefully you) asked to reset the password on this "
            f"{BRAND} account.\n\n"
            f"Set a new password: {reset_url}\n\n"
            f"The link works for {mins} minutes.\n\n"
            f"If you did not ask for this, ignore this email -- your "
            f"password stays the same.\n")
    html = (f'<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;'
            f'color:#0f172a">'
            f'<p>Someone (hopefully you) asked to reset the password on this '
            f'{BRAND} account.</p>'
            f'<p><a href="{escape(reset_url)}">Set a new password</a></p>'
            f'<p>The link works for {mins} minutes.</p>'
            f'<p style="color:#64748b;font-size:12px">If you did not ask for '
            f'this, ignore this email &mdash; your password stays the same.'
            f'</p></div>')
    return subject, text, html


def _send_password_reset(smtp_cfg, to: str, reset_url: str) -> None:
    """Email a password-reset link. Raises if it could not be sent, so
    the form can say so rather than leave a link that never arrived."""
    from email.message import EmailMessage

    from .notify.org_email import _smtp_send
    subject, text, html = _password_reset_email(reset_url)
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_cfg.from_addr
    msg["To"] = to
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    _smtp_send(smtp_cfg, msg)


def _company_currency(billing, org_id) -> str:
    """"ZAR" when a company has already paid in rand, "" otherwise.

    A card here is only ever charged in rand, so a company that has paid by
    card reads its bank statement in rand. Used where there is no browser to
    ask -- an emailed invoice -- and as one of the signs on the page."""
    if not billing or org_id is None:
        return ""
    try:
        for o in billing.orders_for_org(int(org_id), 50):
            if o.get("status") == "paid" and "ZAR" in (
                    str(o.get("currency") or "").upper(),
                    str(o.get("charged_currency") or "").upper()):
                return "ZAR"
    except Exception:  # noqa: BLE001 - dollars are a fine default
        log.exception("could not read past payments")
    return ""


def _plan_of_order(billing, order):
    """The plan an invoice should describe.

    A quoted order is not on the price ladder, so the device count lives
    on the company's agreed price. None for a ladder packet: the invoice
    then looks the plan up by name, as it always has.
    """
    from .billing import QUOTED_PLAN, plan_for
    if (billing is not None and order
            and str(order.get("plan") or "") == QUOTED_PLAN):
        return plan_for(billing.get(int(order.get("org_id") or 0)) or {})
    return None


def _invoice_pdf(auth, billing, order, link: str = "", to=None):
    """(bytes, filename) of the invoice -- or receipt, once paid -- as the
    PDF an email carries; None when it cannot be drawn.

    Never stops the email it belongs to: without the PDF the email still
    goes, with its link, and the failure is logged."""
    if not order:
        return None
    try:
        from . import invoice_pdf
        from .billing_runner import _DEFAULT_DUE_DAYS
        from .web_auth import _invoice_data
        org_id = int(order["org_id"])
        org = {"name": ((auth.org_name(org_id) if auth else "") or ""),
               "email": (list(to or []) or [""])[0]}
        d = _invoice_data(org, order,
                          auth.get_billing_contact() if auth else None,
                          pay_link=link, due_days=_DEFAULT_DUE_DAYS,
                          local=_company_currency(billing, org_id),
                          plan=_plan_of_order(billing, order))
        return invoice_pdf.render(d), invoice_pdf.filename(d)
    except Exception:  # noqa: BLE001
        log.exception("could not draw the PDF for order %s", order.get("id"))
        return None


def _payslip_pdf(auth, billing, order, to=None):
    """(bytes, filename) of the payslip for a settled order; None otherwise.

    Drawn from the same invoice values as the receipt that goes beside it, so
    the two documents cannot disagree about what was paid. A PDF that cannot
    be drawn is logged and left out -- it must never hold up the payment
    email, which is best effort after the packet has already been granted.
    """
    if not order or not order.get("paid"):
        return None
    try:
        from . import payslip_pdf
        from .billing_runner import _DEFAULT_DUE_DAYS
        from .web_auth import _invoice_data
        org_id = int(order["org_id"])
        org = {"name": ((auth.org_name(org_id) if auth else "") or ""),
               "email": (list(to or []) or [""])[0]}
        d = _invoice_data(org, order,
                          auth.get_billing_contact() if auth else None,
                          pay_link="", due_days=_DEFAULT_DUE_DAYS,
                          local=_company_currency(billing, org_id),
                          plan=_plan_of_order(billing, order))
        paid_until = ((billing.get(org_id) or {}).get("current_period_end")
                      if billing else None)
        return (payslip_pdf.render(d,
                                   payment_id=str(order.get("payment_id") or ""),
                                   paid_until=paid_until),
                payslip_pdf.filename(d))
    except Exception:  # noqa: BLE001
        log.exception("could not draw the payslip for order %s",
                      order.get("id"))
        return None


def _attach(msg, pdf) -> None:
    """Put an (_invoice_pdf or _payslip_pdf) attachment on a message."""
    if pdf:
        msg.add_attachment(pdf[0], maintype="application", subtype="pdf",
                           filename=pdf[1])


_ATTACHED = "The invoice is attached as a PDF.\n\n"


def _upgrade_email(org_name, plan, amount, currency, days, link,
                   ref, attached: bool = False) -> tuple:
    """(subject, body) for the invoice a mid-month upgrade raises: the
    difference between the packets for the days left, and nothing else."""
    from .billing import UPGRADE_HOLD_DAYS, money

    total = money(amount, currency)
    text = (
        f"Hello,\n\n"
        f"You asked to move {org_name} up to {plan['label']} now.\n\n"
        f"  Router monitoring, up to {plan['devices']} devices, for the "
        f"{days} day{'' if days == 1 else 's'} left of this month\n"
        f"  {total}: the difference between your packets for those days\n"
        f"  Payable within {UPGRADE_HOLD_DAYS} days\n\n"
        f"{_how_to_pay(link, ref)}\n\n"
        f"The bigger packet arrives the moment this is paid. Your renewal "
        f"date does not change; from then on each month's invoice is the "
        f"new packet's price.\n\n"
        f"Not paid within {UPGRADE_HOLD_DAYS} days, this request lapses: "
        f"you stay on the packet you have, and can ask for the upgrade "
        f"again from Billing.\n\n"
        + (_ATTACHED if attached else "")
        + f"Thank you,\nEasyMikroTik\n")
    return (f"EasyMikroTik invoice \u2014 {total}, upgrade to "
            f"{plan['label']}", text)


def _email_upgrade_lapsed(auth, smtp_cfg, order) -> list:
    """Tell a company its upgrade request lapsed unpaid, and that nothing
    else changed. Sent to whoever the invoice went to."""
    from email.message import EmailMessage

    from .billing import UPGRADE_HOLD_DAYS, plan_by_name
    from .notify.org_email import _smtp_send, effective_smtp
    org_id = int(order.get("org_id") or 0)
    smtp_cfg = effective_smtp(auth, smtp_cfg) if auth is not None else smtp_cfg
    if not (smtp_cfg and getattr(smtp_cfg, "host", "")) or auth is None:
        return []
    to = [u["email"] for u in (auth.list_users(org_id) or [])
          if u.get("role") == "owner" and u.get("email")]
    to += [e for e in ((auth.org(org_id) or {}).get("alert_emails") or [])
           if e not in to]
    if not to:
        return []
    plan = plan_by_name(order.get("plan", "")) or {}
    name = (auth.org(org_id) or {}).get("name") or f"Company {org_id}"
    label = plan.get("label") or order.get("plan") or "the bigger packet"
    msg = EmailMessage()
    msg["Subject"] = f"EasyMikroTik: your upgrade to {label} lapsed"
    msg["From"] = smtp_cfg.from_addr
    msg["To"] = ", ".join(to)
    msg.set_content(
        f"Hello,\n\n"
        f"The invoice for moving {name} up to {label} was not paid within "
        f"{UPGRADE_HOLD_DAYS} days, so the request has lapsed and the "
        f"invoice is withdrawn. Nothing is owed for it.\n\n"
        f"Your packet has not changed, and nothing else has. If you still "
        f"want the bigger packet, ask for it again from Billing: a new "
        f"invoice is raised for the days left in the month at that time.\n\n"
        f"Thank you,\nEasyMikroTik\n")
    try:
        _smtp_send(smtp_cfg, msg)
        return to
    except Exception:  # noqa: BLE001
        log.exception("could not email org %s that its upgrade lapsed",
                      org_id)
        return []


def _email_router_shared(auth, smtp_cfg, owner_org, owner_dev, joiner_name,
                         owner_name, joiner_dev, login, when) -> None:
    """The emails that say a second company's login is on a router: to the
    first company's owners and admins (naming the second), and to the
    platform's superadmins (naming both)."""
    from email.message import EmailMessage

    from .notify.org_email import _smtp_send, effective_smtp
    smtp = effective_smtp(auth, smtp_cfg)
    if not (smtp and getattr(smtp, "host", "")) or auth is None:
        log.warning("router %s is now shared, but no mail server is set up",
                    owner_dev)
        return
    staff = [u["email"] for u in auth.list_users(owner_org)
             if u.get("email") and u.get("role") in ("owner", "admin")]
    if staff:
        msg = EmailMessage()
        msg["Subject"] = (f"{smtp.subject_prefix} {joiner_name} added its "
                          f"login to your router {owner_dev}").strip()
        msg["From"] = smtp.from_addr
        msg["To"] = ", ".join(staff)
        msg.set_content(
            f"Hello,\n\n"
            f"{joiner_name} added its {_BRAND} login ({login}) to your router "
            f"{owner_dev} on {when}.\n\n"
            f"It shares the router's existing connection. Your own login and "
            f"your settings were left as they were, and neither account can "
            f"remove the other's login or the connection.\n\n"
            f"Someone with full admin access to the router pasted {joiner_name}'s "
            f"setup script on it. If you did not expect that, check who has "
            f"admin logins on the router (System > Users) and change those "
            f"passwords, then remove the login {login}.\n\n"
            f"Both accounts can now change this router's settings, so a "
            f"change made by one can overwrite a change made by the other.\n\n"
            f"{_BRAND}\n")
        _smtp_send(smtp, msg)
    admins = auth.superadmin_emails()
    if admins:
        msg = EmailMessage()
        msg["Subject"] = (f"{smtp.subject_prefix} Router shared by two "
                          f"companies: {owner_dev}").strip()
        msg["From"] = smtp.from_addr
        msg["To"] = ", ".join(admins)
        msg.set_content(
            f"{joiner_name} added its login ({login}) to a router that "
            f"{owner_name} already had connected, on {when}.\n\n"
            f"  {owner_name}: device {owner_dev} (holds the connection)\n"
            f"  {joiner_name}: device {joiner_dev} (rides on it)\n\n"
            f"{owner_name} has been told by email.\n")
        _smtp_send(smtp, msg)


def _router_tunnel_pub(api) -> str:
    """The public key of the router's `mikromon` WireGuard interface, or ""."""
    try:
        for w in api.fetch(("interface", "wireguard")):
            if w.get("name") == "mikromon":
                return str(w.get("public-key") or "")
    except Exception:  # noqa: BLE001 - no WireGuard (RouterOS 6) is "none"
        pass
    return ""


# A device on another account's connection cannot change that connection.
_RIDING_MSG = ("This router shares another account's connection, which is "
               "theirs to set up and repair. Your own login on it works as "
               "normal; if they remove the router from their account, the "
               "connection passes to yours.")

# Why the automatic setup stops on a router it must not change.
_CLAIM_REFUSED = {
    "unknown": ("This router already has a WireGuard connection called "
                "'mikromon' that this server does not know (another "
                "EasyMikroTik server's, or one left from a removed router). "
                "Nothing was changed. Use 'Give me a script to paste', which "
                "can replace a leftover, or remove it on the router first."),
    "samelogin": ("This router already has this login, belonging to another "
                  "account's device on it, so nothing was changed. This "
                  "device now uses its own login name instead: press Set it "
                  "up again."),
}


def _email_renewal(auth, smtp_cfg, org_id, order_id, plan, amount, currency,
                   period_end, due_days, link, kind="renewal",
                   days=0, replaces: str = "", billing=None,
                   price_line: str = "") -> list:
    """The renewal invoice, as an email somebody can act on.

    Sent to the owner. The pay link is the point of the message, so it is
    the first thing after the amount rather than a footnote -- an invoice
    that has to be hunted through for a way to pay gets paid by bank
    transfer, which is the path that needs a human here.

    The invoice itself rides along as a PDF (given `billing` to read the
    order from): the email used to carry the link and nothing else, so
    whoever pays the bills had nothing to file or forward.

    kind="upgrade" sends the invoice a mid-month upgrade raises instead
    (`days` left in the month). Returns who it went to; [] if nobody.
    """
    from .billing import payment_reference
    from .notify.org_email import _smtp_send, effective_smtp
    from email.message import EmailMessage

    smtp_cfg = effective_smtp(auth, smtp_cfg) if auth is not None else smtp_cfg
    if not (smtp_cfg and getattr(smtp_cfg, "host", "")):
        log.warning("%s: org %s invoiced but no mail server is "
                    "configured, so nothing was sent", kind, org_id)
        return []
    to = _billing_recipients(auth, org_id)
    if not to:
        log.warning("%s: org %s has nobody to email", kind, org_id)
        return []

    org = (auth.org(org_id) if auth else None) or {}
    name = org.get("name") or f"Company {org_id}"
    ref = payment_reference(org_id, org.get("name", ""))
    if not link:
        log.warning("renewal: org %s was invoiced with NO pay link -- switch "
                    "on card payment and set the public address in Platform "
                    "admin, or every renewal needs recording by hand", org_id)

    pdf = (_invoice_pdf(auth, billing, billing.order(int(order_id)), link, to)
           if billing is not None else None)
    if kind == "upgrade":
        subject, text = _upgrade_email(name, plan, amount, currency, days,
                                       link, ref, attached=bool(pdf))
    else:
        subject, text = _renewal_email(name, plan, amount, currency,
                                       period_end, due_days, link, ref,
                                       replaces=replaces, attached=bool(pdf),
                                       price_line=price_line)

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_cfg.from_addr
    msg["To"] = ", ".join(to)
    msg.set_content(text)
    _attach(msg, pdf)
    try:
        _smtp_send(smtp_cfg, msg)
        log.info("%s: invoice for org %s emailed to %s%s", kind, org_id, to,
                 " with the PDF" if pdf else "")
        return to
    except Exception:  # noqa: BLE001 - the invoice exists either way
        log.exception("%s: could not email the invoice for org %s", kind,
                      org_id)
        return []


def _payment_received_text(order, org_name, paid_until=None,
                           attached: bool = False,
                           payslip: bool = False) -> str:
    """The "payment received" email, in the currency the card was charged.

    It said "we have received R25.00" for a $25 invoice charged R411: the
    dollar figure with a rand sign in front of it. It now says what left the
    customer's account, what that bought in dollars, and the rate between
    the two -- so the email, the receipt and the bank statement agree.
    """
    from .billing import money, order_amounts
    amt = order_amounts(order)
    if amt["charged"] is not None:
        got = money(amt["charged"], amt["charged_currency"])
    else:
        got = money((order.get("amount_cents") or 0) / 100,
                    order.get("currency") or "USD")
    lines = [f"Thank you - we have received {got} from {org_name}."]
    if (amt["charged"] is not None and amt["usd"] is not None
            and amt["charged_currency"] != "USD"):
        basis = amt["basis"].rstrip(".")
        lines.append(f"That is US${amt['usd']:,.2f} for your packet"
                     + (f", {basis[:1].lower()}{basis[1:]}." if basis
                        else "."))
    if paid_until:
        when = time.strftime("%d %B %Y", time.localtime(float(paid_until)))
        lines.append(f"Your packet is paid up until {when.lstrip('0')} and "
                     f"is active now.")
    else:
        lines.append("Your packet is active now.")
    if attached and payslip:
        lines.append("Your receipt is attached as a PDF along with your "
                     "payslip, and both are also on the Billing page of the "
                     "dashboard, under Payments.")
    elif attached:
        lines.append("Your receipt is attached as a PDF, and is also on the "
                     "Billing page of the dashboard, under Payments.")
    elif payslip:
        lines.append("Your payslip is attached as a PDF, and your invoice is "
                     "on the Billing page of the dashboard, under Payments.")
    else:
        lines.append("Your invoice is on the Billing page of the dashboard, "
                     "under Payments.")
    return "\n\n".join(lines) + "\n"


def _billing_recipients(auth, org_id) -> list:
    """Who a company's invoices and payment reminders go to: its owners,
    then its alert addresses, each once."""
    if auth is None:
        return []
    to = [u["email"] for u in (auth.list_users(org_id) or [])
          if u.get("role") == "owner" and u.get("email")]
    to += [e for e in ((auth.org(org_id) or {}).get("alert_emails") or [])
           if e not in to]
    return to


def _reminder_email(stage, org_name, total, due, cutoff, link, ref,
                    contact: str = "", attached: bool = False) -> tuple:
    """(subject, body) for a payment reminder. Builds it; does not send it.

    stage is "overdue" (the day the paid-up date passes), "final" (two days
    before the account is suspended) or "suspended". Every one ends on the
    link that pays the invoice, because the reminder exists to get the card
    paid -- which carries the account on by itself -- before anybody here
    has to do anything.
    """
    def day(ts):
        return time.strftime("%d %B %Y", time.localtime(ts)) if ts else ""

    what = f"The invoice for {org_name}'s EasyMikroTik packet ({total})"
    if stage == "suspended":
        subject = f"EasyMikroTik: {org_name} is suspended"
        lead = (f"{what}, due on {day(due)}, was not paid, so the account is "
                f"now suspended.\n\n"
                + ("Paying it switches the account back on as soon as the "
                   "payment clears." if link else
                   "Paying it switches the account back on once the payment "
                   "is received."))
    elif stage == "final":
        subject = f"EasyMikroTik: {org_name} will be suspended on {day(cutoff)}"
        lead = (f"{what}, due on {day(due)}, is still unpaid. If it is still "
                f"unpaid on {day(cutoff)}, the account will be suspended.")
    else:
        subject = f"EasyMikroTik: payment overdue for {org_name}"
        lead = (f"{what} was due on {day(due)} and has not been paid yet.\n\n"
                f"Everything keeps working for now. If it is still unpaid on "
                f"{day(cutoff)}, the account will be suspended.")
    asked = (f"Already paid? Let us know at {contact} and we will sort it "
             f"out.\n\n" if contact else "")
    return subject, (f"Hello,\n\n{lead}\n\n{_how_to_pay(link, ref)}\n\n"
                     + (_ATTACHED if attached else "")
                     + f"{asked}Thank you,\nEasyMikroTik\n")


def _email_reminder(auth, billing, smtp_cfg, org_id, stage,
                    base: str = "") -> bool:
    """Chase a company's unpaid renewal invoice, with the link that pays it.

    True when it was dealt with -- sent, or nothing to chase -- and False
    when it should be tried again at tomorrow's pass.

    The "final" one also goes to the platform admins. The card pays itself,
    so the one way a paid-up company still gets suspended is a bank transfer
    nobody recorded; two days' warning is time to look at the statement and
    press Paid.
    """
    from email.message import EmailMessage

    from . import billing_runner
    from .billing import money, payment_reference
    from .notify.org_email import _smtp_send, effective_smtp

    smtp_cfg = effective_smtp(auth, smtp_cfg) if auth is not None else smtp_cfg

    order = billing.open_renewal(org_id) if billing else None
    if not order:
        # Nothing was invoiced for the lapsed period (no agreed price, say).
        # Platform admin already reports that; there is no invoice to chase.
        log.warning("billing: org %s is %s but has no unpaid renewal invoice "
                    "to remind it about", org_id, stage)
        return True
    if not (smtp_cfg and getattr(smtp_cfg, "host", "")):
        log.warning("billing: org %s is %s but no mail server is configured, "
                    "so no reminder was sent", org_id, stage)
        return False
    org = (auth.org(org_id) if auth else None) or {}
    name = org.get("name") or f"Company {org_id}"
    row = billing.get(org_id) or {}
    total = money((order.get("amount_cents") or 0) / 100,
                  order.get("currency") or "USD")
    due = order.get("due") or row.get("current_period_end")
    cutoff = row.get("grace_period_end")
    ref = payment_reference(org_id, org.get("name", ""))
    link = billing_runner.pay_link(auth, int(order["id"]), base)
    try:
        contact = ((auth.get_billing_contact() or {}).get("email", "")
                   if auth else "")
    except Exception:  # noqa: BLE001 - the reminder matters more
        contact = ""

    ok = True
    to = _billing_recipients(auth, org_id)
    if to:
        pdf = _invoice_pdf(auth, billing, order, link, to)
        subject, text = _reminder_email(stage, name, total, due, cutoff,
                                        link, ref, contact,
                                        attached=bool(pdf))
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = smtp_cfg.from_addr
        msg["To"] = ", ".join(to)
        msg.set_content(text)
        _attach(msg, pdf)
        try:
            _smtp_send(smtp_cfg, msg)
            log.info("billing: %s reminder for org %s emailed to %s", stage,
                     org_id, to)
        except Exception:  # noqa: BLE001
            log.exception("billing: could not email the %s reminder to org "
                          "%s", stage, org_id)
            ok = False
    else:
        log.warning("billing: org %s is %s and has nobody to email", org_id,
                    stage)

    admins = auth.superadmin_emails() if (auth and stage == "final") else []
    if admins:
        when = (time.strftime("%d %B %Y", time.localtime(cutoff))
                if cutoff else "soon")
        due_s = (time.strftime("%d %B %Y", time.localtime(due))
                 if due else "")
        msg = EmailMessage()
        msg["Subject"] = (f"{smtp_cfg.subject_prefix} {name} will be suspended "
                          f"on {when}: {total} unpaid").strip()
        msg["From"] = smtp_cfg.from_addr
        msg["To"] = ", ".join(admins)
        msg.set_content(
            f"{name} has not paid its renewal invoice: {total}, due {due_s}, "
            f"reference {ref}. It will be suspended on {when}.\n\n"
            + (f"They have been sent a reminder with the link that pays it."
               if to else "Nobody at the company could be emailed.")
            + "\n\nIf they paid by bank transfer, open Platform admin, find "
            f"them under \"Waiting for payment\" and press Paid -- otherwise "
            f"they are suspended even though the money arrived.\n")
        try:
            _smtp_send(smtp_cfg, msg)
        except Exception:  # noqa: BLE001 - the company's reminder stands
            log.exception("billing: could not warn the platform admins that "
                          "org %s is about to be suspended", org_id)
    return ok


def _server_selfcheck(devices_db, metrics_db, access_cfg, smtp_cfg,
                      retention_days=30, billing_db="", config_path="",
                      card_ready=None, runner_status=None, pay_base=None):
    """Run the server self-check for the Platform admin panel.

    Wrapped so a failing check can never take the page down: this is the
    page somebody opens BECAUSE something is broken, and a diagnostic that
    breaks the panel it lives on is worse than none at all.
    """
    try:
        from .selfcheck import run_all
        peers_path = ""
        expected = 0
        if devices_db:
            hub = _hub_load(_hub_path(devices_db))
            peers_path = hub.get("wg_peers") or _WG_PEERS_DEFAULT
            expected = sum(1 for m in (hub.get("leases_meta") or {}).values()
                           if (m or {}).get("pubkey"))
        return run_all(peers_path=peers_path, expected_peers=expected,
                       access_cfg=access_cfg, metrics_db=metrics_db or "",
                       retention_days=retention_days, smtp_cfg=smtp_cfg,
                       billing_db=billing_db,
                       config_path=config_path,
                       card_ready=card_ready,
                       runner_status=runner_status,
                       pay_base=pay_base)
    except Exception:  # noqa: BLE001
        log.exception("server self-check failed")
        return []


def _tunnel_panel(devices_db):
    """(rows, error) for the Platform admin tunnel table, computed once per
    request. Wrapped so a failure here can never take the page down: this is
    a diagnostic, and a diagnostic that breaks the panel it lives on is
    worse than none."""
    if not devices_db:
        return [], ""
    try:
        hub = _hub_load(_hub_path(devices_db))
        peers_path = hub.get("wg_peers") or _WG_PEERS_DEFAULT
        return _tunnel_health_rows(hub, peers_path)
    except Exception as exc:  # noqa: BLE001
        log.exception("tunnel health panel failed")
        return [], str(exc)


def _hub_load(path) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:  # noqa: BLE001 — missing/invalid -> fresh
        return {}


def _hub_save(path, data) -> None:
    try:
        _atomic_write(path, json.dumps(data, indent=2))
    except Exception:  # noqa: BLE001 — best effort
        log.warning("could not save hub settings to %s", path)


def _pick_unused_tunnel_ip(hub, used) -> str:
    """Random IP across the hub's 10.10.x.y /16 space, avoiding every address
    in `used`. Shared by _alloc_tunnel_ip (devices) and _alloc_roadwarrior_ip
    (human WireGuard peers riding on a router's own hub connection — see the
    Tunnel tab) so the two namespaces can never collide with each other.

    Third octet (0-254) and fourth octet (2-254) are both chosen randomly so
    sequential registration produces no detectable pattern. The pool has
    ~64k addresses; if random probing keeps hitting collisions (dense
    allocation) it falls back to a shuffled exhaustive scan.
    """
    import random
    subnet = hub.get("subnet", _HUB_SUBNET_DEFAULT)
    base = ".".join(subnet.split("/")[0].split(".")[:2])   # "10.10"
    hub_ip = f"{base}.0.1"
    used = set(used) | {hub_ip}
    # Fast path: random probing succeeds almost instantly when allocation is sparse
    for _ in range(500):
        ip = f"{base}.{random.randint(0, 254)}.{random.randint(2, 254)}"
        if ip not in used:
            return ip
    # Fallback: shuffled exhaustive scan for dense allocations
    thirds = list(range(0, 255))
    random.shuffle(thirds)
    for third in thirds:
        fourths = list(range(2, 255))
        random.shuffle(fourths)
        for fourth in fourths:
            ip = f"{base}.{third}.{fourth}"
            if ip not in used:
                return ip
    return f"{base}.0.2"


def _rw_used_ips(hub) -> set:
    return {rw.get("ip", "") for rw in (hub.get("roadwarriors") or {}).values()}


def _adoptable_lease(hub, name: str, host: str):
    """An existing lease that clearly belongs to this device under another name.

    Used when a device has no lease of its own. A lease whose tunnel IP is the
    address the device is already being polled at is not a coincidence -- it
    is this router, filed under the name it had before somebody renamed it.
    Matching on the IP rather than on the name is the whole point: the name is
    exactly the thing that changed.

    Returns the old key, or None. Deliberately conservative: it never adopts a
    lease that a live device still holds, and never guesses from a similar
    name, because adopting the wrong one hands a router somebody else's key.
    """
    if not host:
        return None
    meta = hub.get("leases_meta") or {}
    if name in meta:
        return None
    for other, m in meta.items():
        if other != name and (m or {}).get("ip") == host:
            return other
    return None


def _migrate_device_name(hub, old: str, new: str) -> bool:
    """Move a device's tunnel lease from one name to another.

    Returns whether anything moved. The peers file is NOT rewritten here --
    the caller does that once, after saving, so a rename that touches several
    structures still produces exactly one reload.
    """
    if not old or not new or old == new:
        return False
    moved = False
    leases = hub.get("leases") or {}
    if old in leases and new not in leases:
        leases[new] = leases.pop(old)
        moved = True
    meta = hub.get("leases_meta") or {}
    if old in meta and new not in meta:
        meta[new] = meta.pop(old)
        moved = True
    joined = hub.get("joined") or {}
    if old in joined and new not in joined:
        joined[new] = joined.pop(old)
        moved = True
    for j, o in list(joined.items()):
        if o == old:
            joined[j] = new
            moved = True
    for tok in (hub.get("prov_tokens") or {}).values():
        if (tok or {}).get("name") == old:
            tok["name"] = new
            moved = True
    return moved


# ---- one router, two companies ---------------------------------------------
# A router has ONE tunnel to this hub, whoever set it up first. A second
# company that sets the same router up does not get a second tunnel -- two
# tunnels to one hub on one router send replies out of the wrong one -- and
# must not replace the first company's: it adds its own login and rides on
# the tunnel that is there. hub["joined"] records that: {device: the device
# whose tunnel record it rides on}. A device that rides on another has no
# lease of its own; its host is the owner's tunnel address.

def _default_login(org_id) -> str:
    """The login a company's routers get: one per company, so two companies
    on one router never share -- or reset -- each other's."""
    return f"mkm-{int(org_id or 0)}"


def _tunnel_owner(hub, name) -> str:
    """The device whose tunnel record `name` uses (itself, if its own)."""
    return (hub.get("joined") or {}).get(name) or name


def _lease_by_pubkey(hub, pub) -> str:
    """The device holding the tunnel record with this public key, or ""."""
    if not pub:
        return ""
    for n, m in sorted((hub.get("leases_meta") or {}).items()):
        if (m or {}).get("pubkey") == pub:
            return n
    return ""


def _join_tunnel(hub, joiner, owner) -> str:
    """Make `joiner` ride on `owner`'s tunnel. Returns the tunnel address.
    Whatever record `joiner` had of its own goes: its keys never reached
    the router, and a second record for one router is how two entries end
    up fighting over one key."""
    joined = hub.setdefault("joined", {})
    joined[joiner] = owner
    (hub.get("leases") or {}).pop(joiner, None)
    (hub.get("leases_meta") or {}).pop(joiner, None)
    for j, o in list(joined.items()):
        if o == joiner:
            joined[j] = owner
    meta = (hub.get("leases_meta") or {}).get(owner) or {}
    return meta.get("ip") or (hub.get("leases") or {}).get(owner, "")


def _release_shared(hub, name) -> bool:
    """A device is being deleted. Returns True when the router's tunnel must
    stay, because another device -- usually another company's -- still uses
    it. If the deleted device held the tunnel record, it passes to the
    first device riding on it, so that one keeps working."""
    joined = hub.get("joined") or {}
    if name in joined:
        joined.pop(name)
        return True
    riders = sorted(j for j, o in joined.items() if o == name)
    if not riders:
        return False
    heir = riders[0]
    joined.pop(heir)
    _migrate_device_name(hub, name, heir)
    return True


_PROV_TOKEN_TTL = 7 * 86400


def _new_prov_token(hub, name) -> str:
    """A token for one generated script, so the router can ask this server
    about the connection it already has. Expires; never names a device."""
    toks = hub.setdefault("prov_tokens", {})
    now = time.time()
    for t, v in list(toks.items()):
        if float((v or {}).get("expires") or 0) < now:
            toks.pop(t, None)
    tok = secrets.token_urlsafe(18)
    toks[tok] = {"name": name, "expires": now + _PROV_TOKEN_TTL}
    return tok


def _alloc_tunnel_ip(hub, name) -> str:
    """Random stable per-device tunnel IP across the 10.10.x.y /16 space."""
    leases = hub.setdefault("leases", {})
    if name in leases:
        return leases[name]
    used = set(leases.values()) | _rw_used_ips(hub)
    ip = _pick_unused_tunnel_ip(hub, used)
    leases[name] = ip
    return ip


def _alloc_roadwarrior_ip(hub, key, label, org_id) -> str:
    """Allocate (or return the existing) tunnel IP for a human's own personal
    WireGuard peer — a direct peer of the HUB itself (see the Team page's
    "Personal VPN access" section), not riding on any one router's
    connection. Drawn from the SAME pool as device leases so it can never
    collide with a router's own tunnel IP."""
    rw = hub.setdefault("roadwarriors", {})
    existing = rw.get(key)
    if existing and existing.get("ip"):
        existing["label"], existing["org_id"] = label, org_id
        return existing["ip"]
    used = set(hub.get("leases", {}).values()) | _rw_used_ips(hub)
    ip = _pick_unused_tunnel_ip(hub, used)
    rw[key] = {"label": label, "org_id": org_id, "ip": ip}
    return ip


def _wg_keypair():
    """Generate a WireGuard keypair via the `wg` CLI (wireguard-tools on the
    Ubuntu hub). Returns (private, public) or (None, error)."""
    import subprocess
    try:
        priv = subprocess.run(["wg", "genkey"], capture_output=True, text=True,
                              check=True).stdout.strip()
        pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True,
                             text=True, check=True).stdout.strip()
        return priv, pub
    except Exception as exc:  # noqa: BLE001 — wg missing / failed
        return None, str(exc)


def _write_wg_peers(path, leases, prefer=None):
    """Rebuild the hub's WireGuard peers file from every device lease
    ({name: {ip, pubkey, extra}}). `extra` (optional) is a list of additional
    addresses/subnets to accept from that same peer — road-warrior human
    peers (bare IPs) and site-to-site LAN subnets (CIDRs) both ride on their
    host device's own hub connection this way (see _hub_wg_leases). Entries
    without a "/" are treated as single IPs (suffixed /32); entries that
    already carry a mask (a shared LAN subnet) are used as-is. The hub's wg0
    includes this file. Returns (ok, err)."""
    blocks = []
    # WireGuard keys its peer table BY PUBLIC KEY, so two [Peer] blocks
    # sharing one key do not describe two peers -- the second silently
    # replaces the first, and whichever AllowedIPs lands last decides where
    # that router's traffic is sent. A rename that orphaned a lease is how
    # two entries come to hold the same key, and the symptom is a healthy
    # router whose packets go to an address nobody is listening on.
    #
    # `prefer` is the set of names that still have a device. When a key is
    # claimed twice, the live one wins; without that the winner would come
    # down to sort order, which is to say chance.
    prefer = set(prefer or ())
    by_key: dict = {}
    for nm, lease in sorted(leases.items()):
        pub, ip = lease.get("pubkey"), lease.get("ip")
        if not (pub and ip):
            continue
        held = by_key.get(pub)
        if held is None or (nm in prefer and held[0] not in prefer):
            by_key[pub] = (nm, lease)
        if held is not None:
            log.error("hub peers: %r and %r both claim public key %s...; "
                      "keeping %r. One is a leftover from a rename -- two "
                      "peers cannot share a key, and the loser's address "
                      "would answer on nothing.",
                      held[0], nm, str(pub)[:12], by_key[pub][0])
    for pub, (nm, lease) in sorted(by_key.items(), key=lambda kv: kv[1][0]):
        ip = lease.get("ip")
        extra_cidrs = [e if "/" in e else f"{e}/32"
                      for e in lease.get("extra") or []]
        allowed = ", ".join([f"{ip}/32"] + extra_cidrs)
        blocks.append(f"[Peer]\n# {nm}\nPublicKey = {pub}\n"
                      f"AllowedIPs = {allowed}")
    try:
        _atomic_write(path, "\n\n".join(blocks)
                      + ("\n" if blocks else ""))
        return True, ""
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def _vpn_flat_subnets(hub) -> dict:
    """Flatten hub.json's "vpn_groups" (each main host + its sub-units) into
    a single {device_name: subnet} map — the shape _hub_wg_leases,
    _write_wg_routes and _subnet_conflict all just need "every registered
    site's subnet", regardless of whether that site is a main host or a
    sub-unit of one."""
    out = {}
    for main_name, group in (hub.get("vpn_groups") or {}).items():
        if group.get("subnet"):
            out[main_name] = group["subnet"]
        for member_name, member in (group.get("members") or {}).items():
            if member.get("subnet"):
                out[member_name] = member["subnet"]
    return out


def _vpn_group_info(hub, device_name):
    """Where `device_name` sits in the VPN grouping right now:
      ("main", group_dict)  — it's a main host (group_dict has "subnet"/"members")
      ("member", main_name) — it's a sub-unit of another router's group
      (None, None)          — not part of any group yet
    A device can only ever be ONE of these — enforced when adding/making main."""
    groups = hub.get("vpn_groups") or {}
    if device_name in groups:
        return "main", groups[device_name]
    for main_name, group in groups.items():
        if device_name in (group.get("members") or {}):
            return "member", main_name
    return None, None


def _hub_wg_leases(hub) -> dict:
    """Build the {name: {ip, pubkey, extra}} shape _write_wg_peers needs:
    one entry per router (folding in site-to-site LAN subnets, see
    _vpn_flat_subnets, as "extra" allowed addresses on the router's own hub
    peer entry — otherwise the hub would silently drop that traffic even
    though the router happily forwards it), plus one entry per person's own
    personal VPN peer (see _alloc_roadwarrior_ip) — a peer of the hub in its
    own right, not riding on any router's connection, so no "extra" of its
    own."""
    leases_meta = hub.get("leases_meta") or {}
    leases_all = hub.get("leases") or {}
    extra_by_device: dict = {}
    for dev, subnet in _vpn_flat_subnets(hub).items():
        extra_by_device.setdefault(dev, []).append(subnet)
    out = {n: {"ip": m.get("ip") or leases_all.get(n),
               "pubkey": m.get("pubkey"),
               "extra": extra_by_device.get(n, [])}
           for n, m in leases_meta.items()}
    for key, rw in (hub.get("roadwarriors") or {}).items():
        if rw.get("ip") and rw.get("pubkey"):
            out[f"person:{rw.get('label') or key}"] = {
                "ip": rw["ip"], "pubkey": rw["pubkey"], "extra": []}
    return out


def _subnet_conflict(hub, device_name, subnet) -> str:
    """Validate a site's proposed LAN subnet against every other subnet
    already in play — the hub's own tunnel pool, and every other registered
    site (main host or sub-unit) — so two sites never end up with
    overlapping routes. Returns an error message, or "" if clear."""
    import ipaddress
    try:
        net = ipaddress.ip_network(str(subnet).strip(), strict=False)
    except ValueError:
        return ("That doesn't look like a valid network (e.g. "
                "192.168.1.0/24).")
    hub_subnet = hub.get("subnet", _HUB_SUBNET_DEFAULT)
    try:
        hub_net = ipaddress.ip_network(hub_subnet, strict=False)
        if net.overlaps(hub_net):
            return (f"That network overlaps with the VPN tunnel network "
                    f"({hub_subnet}) — pick a different one.")
    except ValueError:
        pass
    for other_name, other_subnet in _vpn_flat_subnets(hub).items():
        if other_name == device_name or not other_subnet:
            continue
        try:
            other_net = ipaddress.ip_network(other_subnet, strict=False)
        except ValueError:
            continue
        if net.overlaps(other_net):
            return (f"That network overlaps with {other_name}'s network "
                    f"({other_subnet}) — pick a different one.")
    return ""


def _write_wg_routes(path, hub):
    """Write one line per registered site subnet (main hosts + sub-units)
    so the hub's reload service (deploy/install.sh) can add a kernel route
    for each one, alongside the fixed tunnel-pool route it already
    maintains. Returns (ok, err)."""
    subnets = sorted(set(_vpn_flat_subnets(hub).values()))
    try:
        _atomic_write(path, "\n".join(subnets) + ("\n" if subnets else ""))
        return True, ""
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def _prep_vpn_group(name, flat, devices_db) -> None:
    """Web-layer glue for the VPN tab: read this device's spot in the VPN
    grouping (main host / sub-unit / neither) and inject what tunnel_plan
    needs to build routes to every other site in that same group — since
    tunnel_plan only sees flat/multi, not devices_db/hub.json. Read-only
    with respect to the grouping itself (that's only ever changed by the
    dedicated make-main/add-member/remove-member/stop-main actions); this
    just resolves "what does MY group need me to route to" for whichever
    group (if any) this device is currently in."""
    flat["_vpn_other_subnets"] = []
    flat["_vpn_hub_ip"] = ""
    flat["_vpn_hub_subnet"] = _HUB_SUBNET_DEFAULT
    flat["_vpn_in_group"] = False
    if not devices_db:
        return
    hub = _hub_load(_hub_path(devices_db))
    hub.setdefault("subnet", _HUB_SUBNET_DEFAULT)
    flat["_vpn_hub_ip"] = _hub_tunnel_ip(hub)
    flat["_vpn_hub_subnet"] = hub["subnet"]
    role, info = _vpn_group_info(hub, name)
    others: set = set()
    if role == "main":
        flat["_vpn_in_group"] = True
        for member in (info.get("members") or {}).values():
            if member.get("subnet"):
                others.add(member["subnet"])
    elif role == "member":
        flat["_vpn_in_group"] = True
        group = (hub.get("vpn_groups") or {}).get(info, {})
        if group.get("subnet"):
            others.add(group["subnet"])
        for member_name, member in (group.get("members") or {}).items():
            if member_name != name and member.get("subnet"):
                others.add(member["subnet"])
    flat["_vpn_other_subnets"] = sorted(others)


def _sync_vpn_group_to_hub(devices_db) -> None:
    """After a confirmed VPN-tab apply, rewrite the hub's wg-peers.conf
    (extended AllowedIPs) and wg-routes.conf (kernel routes) so the reload
    service picks up the change. Best-effort: never blocks the response."""
    try:
        hub_file = _hub_path(devices_db)
        hub = _hub_load(hub_file)
        peers_path = hub.get("wg_peers") or _WG_PEERS_DEFAULT
        routes_path = hub.get("wg_routes") or _WG_ROUTES_DEFAULT
        _write_wg_peers(peers_path, _hub_wg_leases(hub))
        _write_wg_routes(routes_path, hub)
    except Exception:  # noqa: BLE001
        pass


def _vpn_available_devices(devices_db, hub, exclude_name, org_id) -> list:
    """Other devices in the SAME company that aren't already part of any
    VPN group (as a main host or a sub-unit) — for the "add sub-unit"
    dropdown. Always org-scoped: a company must never see, let alone
    connect to, another company's routers."""
    if not devices_db:
        return []
    from .devices_store import DevicesStore
    try:
        ds = DevicesStore(devices_db)
        try:
            org_names = set(ds.names_for_org(org_id)) if org_id is not None else set()
        finally:
            ds.close()
    except Exception:  # noqa: BLE001
        return []
    grouped = set(hub.get("vpn_groups") or {})
    for group in (hub.get("vpn_groups") or {}).values():
        grouped.update((group.get("members") or {}).keys())
    return sorted(n for n in org_names if n != exclude_name and n not in grouped)


def _rw_allowed_subnets(hub, devices_db, org_id) -> list:
    """What a personal VPN peer belonging to `org_id` should have as its own
    AllowedIPs: every one of THIS company's own routers' tunnel IPs (as
    /32s), plus every VPN-group subnet that at least one of this company's
    routers is a member of. Deliberately NOT the whole hub network — this
    is a shared, multi-tenant hub, and a wide-open peer would be able to
    reach every OTHER company's routers too. A snapshot at generation time:
    adding more devices later doesn't retroactively widen an already-issued
    peer's config — regenerate it (Team page) to pick up new devices."""
    if not devices_db or org_id is None:
        return []
    from .devices_store import DevicesStore
    try:
        ds = DevicesStore(devices_db)
        try:
            org_names = set(ds.names_for_org(org_id))
        finally:
            ds.close()
    except Exception:  # noqa: BLE001
        return []
    leases = hub.get("leases") or {}
    out = sorted({f"{ip}/32" for name, ip in leases.items() if name in org_names})
    for dev, subnet in _vpn_flat_subnets(hub).items():
        if dev in org_names and subnet not in out:
            out.append(subnet)
    return out


def _org_wg_addresses(hub, devices_db, org_id) -> list:
    """Every address that legitimately belongs to `org_id` on this shared,
    multi-tenant hub: this company's own routers' tunnel IPs, their linked
    VPN-group subnets (_rw_allowed_subnets covers both), PLUS every Personal
    VPN peer already issued to this company's team (Team page). Used to
    restrict a freshly-created Remote-access temporary login to "anyone
    connecting via this company's own WireGuard presence" — not pinned to
    one single address (which person on the team actually clicks Create
    varies), but still meaningfully narrower than "anyone at all": another
    company's WireGuard traffic on this same hub is never included."""
    out = set(_rw_allowed_subnets(hub, devices_db, org_id))
    for rw in (hub.get("roadwarriors") or {}).values():
        if rw.get("org_id") == org_id and rw.get("ip"):
            out.add(f"{rw['ip']}/32")
    # The on-demand WinBox/WebFig proxy sits on the hub and connects to the
    # router over the tunnel, so the router sees the hub's own address
    # (10.10.0.1) as the source. Without it, the optional "restrict to this
    # company's WireGuard presence" lock would refuse a login that arrived
    # through the hub — the path that is supposed to work from anywhere.
    try:
        import ipaddress as _ipa
        net = _ipa.ip_network(
            (hub or {}).get("subnet") or _HUB_SUBNET_DEFAULT, strict=False)
        hub_ip = str(next(net.hosts()))
        out.add(f"{hub_ip}/32")
    except (ValueError, StopIteration):
        out.add("10.10.0.1/32")
    return sorted(out)


def _roadwarrior_box(devices_db, hub, org_id, csrf) -> str:
    """Team page: personal VPN access — lets a company issue its own staff
    a direct WireGuard peer of the hub (not tied to any one router), so
    Winbox/SSH/ping to the company's own routers works from an ordinary
    laptop with no on-router config and no per-device temporary login."""
    if not devices_db or not csrf:
        return ""
    mine = [(key, rw) for key, rw in (hub.get("roadwarriors") or {}).items()
           if rw.get("org_id") == org_id]

    def revoke_ask(rw):
        return (f"Revoke {rw.get('label', 'this peer')}'s VPN access? "
                f"Their client will stop connecting immediately.")
    rows = "".join(
        f'<tr><td>{esc(rw.get("label", ""))}</td>'
        f'<td><code>{esc(rw.get("ip", ""))}</code></td>'
        f'<td><form method="POST" action="/admin/roadwarrior-revoke" '
        f'class="inline" onsubmit="{confirm_attr(revoke_ask(rw))}">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="key" value="{esc(key)}">'
        f'<button class="btn ghost" type="submit">Revoke</button>'
        f'</form></td></tr>'
        for key, rw in sorted(mine, key=lambda kr: kr[1].get("label", "")))
    table = (f'<table><tr><th>Label</th><th>Tunnel IP</th><th><span class="sr-only">Actions</span></th></tr>'
            f'{rows}</table>' if mine else
            '<p class="muted">Nobody has personal VPN access yet.</p>')
    return (f'<div class="box"><h2>Personal VPN access</h2>'
            f'<p class="muted">Give someone on your team a direct WireGuard '
            f'connection into your company\'s routers — useful when Remote '
            f'access\'s tunnel-only address isn\'t reachable from their own '
            f'computer. mikromon generates the keys and shows a ready-to-'
            f'import config <b>once</b> — it can\'t be shown again, so save '
            f'it immediately; use Revoke + Add again for a fresh one if '
            f'it\'s lost.</p>'
            f'{table}'
            f'<form method="POST" action="/admin/roadwarrior-add" '
            f'style="margin-top:10px">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input name="label" aria-label="Who this is for" placeholder="e.g. Alice\'s laptop" required> '
            f'<button class="btn" type="submit">Add a peer</button>'
            f'</form></div>')


def _roadwarrior_conf_text(label, priv, ip, hub_ip, hub_port, hub_pubkey,
                           allowed) -> str:
    allowed_str = ", ".join(allowed) if allowed else ip + "/32"
    return (f"# mikromon personal VPN access — {label}\n"
            f"[Interface]\n"
            f"PrivateKey = {priv}\n"
            f"Address = {ip}/32\n\n"
            f"[Peer]\n"
            f"PublicKey = {hub_pubkey}\n"
            f"Endpoint = {hub_ip}:{hub_port}\n"
            f"AllowedIPs = {allowed_str}\n"
            f"PersistentKeepalive = 25")


def _render_roadwarrior_config_page(user, label, conf_text) -> str:
    """Shown ONCE, right after a personal VPN peer is created — the
    WireGuard client config to hand to the person. Never a redirect: the
    private key would end up in the URL/browser history. mikromon never
    stores the private key, so if this page is lost, revoke this peer on
    the Team page and add it again for a fresh one."""
    import base64
    b64 = base64.b64encode(conf_text.encode("utf-8")).decode("ascii")
    inner = (
        f'<div class="wrap" style="max-width:760px">'
        f'<div class="box" style="border-left:4px solid #16a34a">'
        f'<h1 style="margin-top:0">Personal VPN access created for '
        f'{esc(label)}</h1>'
        f'<p><b>Save this now</b> — mikromon never stores the private key, '
        f'so this is the only time it\'s shown. Import it into the '
        f'WireGuard app (Windows/Mac/Linux/iOS/Android all have one) as a '
        f'new tunnel, then turn it on.</p>'
        f'<pre style="{_PRE}">{esc(conf_text)}</pre>'
        f'<p><a class="btn" download="mikromon-{esc(label)}.conf" '
        f'href="data:text/plain;charset=utf-8;base64,{b64}">'
        f'Download .conf file</a></p>'
        f'<p class="muted">Only reaches this company\'s own routers and '
        f'their linked VPN-group networks — not other companies on this '
        f'server. If you add more routers or VPN links later, revoke this '
        f'peer and add it again to pick up the new addresses.</p>'
        f'<a class="btn ghost" href="/admin">Done</a>'
        f'</div></div>')
    return _page(label + " · Personal VPN access", _header(user, "/admin") + inner)


def _vpn_refresh_form(name, csrf) -> str:
    q = esc(name)
    return (f'<form method="POST" action="/device/vpn-refresh" '
            f'style="margin-top:10px">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="device" value="{q}">'
            f'<button class="btn ghost" type="submit">Refresh routes &amp; '
            f'firewall rule now</button></form>'
            f'<p class="muted" style="margin-top:4px;font-size:12px">Pushes '
            f'the current routes and firewall rule to the whole group again '
            f'— use this if a router was offline when it was last added or '
            f'removed, or after a mikromon update changes what gets pushed.</p>')


def _vpn_group_box(name, devices_db, org_id, csrf) -> str:
    """The VPN tab's site-grouping controls: "Make this the main VPN host"
    when ungrouped, or (for a main host) the current sub-units + an "add
    sub-unit" picker. A sub-unit's own tab shows only the Refresh button —
    its status is already covered by tunnel_form's static message, and it
    can only be added/removed from its main host's own tab (by design —
    see tunnel_form)."""
    if not devices_db or not csrf:
        return ""
    hub = _hub_load(_hub_path(devices_db))
    role, info = _vpn_group_info(hub, name)
    q = esc(name)

    if role is None:
        return (f'<div class="box"><h2>Site-to-site VPN grouping</h2>'
                f'<p class="muted">Not part of a VPN group yet. Make this '
                f'router the main host to start connecting other sites to '
                f'it, or add it as a sub-unit from another router\'s VPN '
                f'tab instead.</p>'
                f'<form method="POST" action="/device/vpn-make-main">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="device" value="{q}">'
                f'<div class="actions"><button class="btn" type="submit">'
                f'Make this the main VPN host</button></div></form></div>')

    if role == "member":
        return (f'<div class="box"><h2>Site-to-site VPN grouping</h2>'
                f'{_vpn_refresh_form(name, csrf)}</div>')

    # role == "main"
    members = (info or {}).get("members") or {}
    rows = ""
    for member_name, member in sorted(members.items()):
        rows += (f'<tr><td>{esc(member_name)}</td>'
                f'<td><code>{esc(member.get("subnet", ""))}</code></td>'
                f'<td><form method="POST" action="/device/vpn-remove-member" '
                f'class="inline">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="device" value="{q}">'
                f'<input type="hidden" name="member" value="{esc(member_name)}">'
                f'<button class="btn ghost" type="submit">Remove</button>'
                f'</form></td></tr>')
    table = (f'<table><tr><th>Sub-unit</th><th>Network</th><th><span class="sr-only">Actions</span></th></tr>'
            f'{rows}</table>' if members else
            '<p class="muted">No sub-units connected here yet.</p>')

    available = _vpn_available_devices(devices_db, hub, name, org_id)
    if available:
        opts = "".join(f'<option value="{esc(d)}">{esc(d)}</option>' for d in available)
        add_form = (f'<form method="POST" action="/device/vpn-add-member" '
                   f'style="margin-top:10px">'
                   f'<input type="hidden" name="csrf" value="{csrf}">'
                   f'<input type="hidden" name="device" value="{q}">'
                   f'<select name="member" style="min-width:200px">{opts}</select> '
                   f'<button class="btn" type="submit">Add sub-unit</button>'
                   f'</form>')
    else:
        add_form = ('<p class="muted" style="margin-top:10px">No other '
                    'company routers are available to add — they\'re either '
                    'already part of a VPN group, or you don\'t have any '
                    'other routers yet.</p>')

    stop_form = ("" if members else
                f'<form method="POST" action="/device/vpn-stop-main" '
                f'style="margin-top:14px">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="device" value="{q}">'
                f'<button class="btn ghost" type="submit">Stop being the '
                f'main VPN host</button></form>')
    refresh = _vpn_refresh_form(name, csrf) if members else ""
    return (f'<div class="box"><h2>Site-to-site VPN grouping</h2>'
            f'<p class="muted">This router is the <b>main VPN host</b>. Add '
            f'other company routers below as sub-units — routes are pushed '
            f'automatically to this router and every affected sub-unit as '
            f'soon as you add or remove one, no need to open each router\'s '
            f'own VPN tab.</p>'
            f'{table}{add_form}{refresh}{stop_form}</div>')


def _nextdns_cleanup_legacy(api_key, raw) -> list:
    """Delete the extra NextDNS profiles a router picked up while mikromon
    briefly ran one profile per WAN uplink, and empty the field that held
    them. Mutates `raw`; returns plain notes for the redirect message.

    A router is meant to have exactly one profile now, reached over DoH.
    Leaving the extras behind would keep them on the NextDNS account for
    nothing, counting against its profile limit and cluttering the profile
    picker with names nothing refers to any more."""
    from . import nextdns as nextdns_client

    legacy = {str(k): str(v) for k, v in
              (raw.get("nextdns_wan_profiles") or {}).items() if v}
    if not legacy:
        return []
    notes = []
    for key in sorted(legacy):
        pid = legacy[key]
        try:
            nextdns_client.delete_profile(api_key, pid)
            notes.append(f"removed the leftover per-uplink profile {pid}")
        except nextdns_client.NextDnsError as exc:
            # Best-effort, exactly like the disable path: an orphaned profile
            # is untidy, a device that will not let go of it is worse.
            notes.append(f"could not delete the leftover profile {pid} "
                         f"({exc}) - remove it on NextDNS by hand")
    raw["nextdns_wan_profiles"] = {}
    return notes


def _nextdns_drop(api_key, raw, defaults) -> list:
    """Take a router off NextDNS in the dashboard: delete every profile it
    owns, main first, and clear its NextDNS state -- snapshot included, so
    read that first if it is wanted. Mutates `raw` (the caller saves it);
    returns notes on any profile that could not be deleted.

    Every profile, because a per-uplink one left behind would keep filtering
    (and counting against the account's profile limit) for a router that has
    been told to stop using NextDNS. Best-effort, because a profile orphaned
    on the account is untidy and a router stuck showing NextDNS on is worse."""
    from . import nextdns as nextdns_client
    from .config import build_device

    notes = []
    for pid in build_device(raw, defaults).nextdns_all_profile_ids():
        try:
            if not api_key:
                raise nextdns_client.NextDnsError(
                    "this server has no NextDNS API key")
            nextdns_client.delete_profile(api_key, pid)
        except nextdns_client.NextDnsError as exc:
            notes.append(f"could not delete the NextDNS profile {pid} "
                         f"({exc}) - remove it on NextDNS by hand")
    raw["nextdns_enabled"] = False
    raw["nextdns_profile_id"] = ""
    raw["nextdns_wan_profiles"] = {}
    raw["nextdns_dns_snapshot"] = {}
    return notes


def _nextdns_mirror_settings(api_key, main_id, wan_ids) -> list:
    """Copy every setting mikromon manages from one profile onto others.
    Now used only to apply the superadmin's optional template profile to a
    freshly created one: NextDNS has no server-side clone (see
    nextdns.create_profile), so a new profile starts blank and the template
    has to be copied across afterwards.

    One PATCH per section rather than one combined call, for the same reason
    _device_nextdns_parental_post splits its own: a single id NextDNS rejects
    otherwise takes the whole patch — and every unrelated toggle in it —
    down with it."""
    from . import nextdns as nextdns_client

    errors = []
    try:
        main = nextdns_client.get_profile(api_key, main_id)
    except nextdns_client.NextDnsError as exc:
        return [f"could not read the main profile: {exc}"]
    security = main.get("security") or {}
    privacy = main.get("privacy") or {}
    pc = main.get("parentalControl") or {}
    sections = [
        ("security", {k: bool(security.get(k))
                      for k, _l, _h in _NEXTDNS_SECURITY_FIELDS}),
        ("privacy", {k: bool(privacy.get(k))
                     for k, _l, _h in _NEXTDNS_PRIVACY_BOOLS}),
        ("privacy", {"blocklists": list(privacy.get("blocklists") or [])}),
        ("parentalControl", {k: bool(pc.get(k))
                             for k, _l, _h in _NEXTDNS_PARENTAL_BOOLS}),
        ("parentalControl", {"categories": list(pc.get("categories") or [])}),
        ("parentalControl", {"services": list(pc.get("services") or [])}),
    ]
    wanted_lists = {
        ln: [e.get("id") for e in (main.get(ln) or []) if e.get("id")]
        for ln in ("denylist", "allowlist")}
    for pid in wan_ids:
        for section, patch in sections:
            try:
                nextdns_client.update_section(api_key, pid, section, patch)
            except nextdns_client.NextDnsError as exc:
                errors.append(f"{pid} {section}: {exc}")
        try:
            dst = nextdns_client.get_profile(api_key, pid)
        except nextdns_client.NextDnsError as exc:
            errors.append(f"{pid}: {exc}")
            continue
        for list_name, wanted in wanted_lists.items():
            have = [e.get("id") for e in (dst.get(list_name) or []) if e.get("id")]
            for domain in [d for d in wanted if d not in have]:
                try:
                    nextdns_client.add_list_entry(api_key, pid, list_name, domain)
                except nextdns_client.NextDnsError as exc:
                    errors.append(f"{pid} {list_name} +{domain}: {exc}")
            for domain in [d for d in have if d not in wanted]:
                try:
                    nextdns_client.remove_list_entry(api_key, pid, list_name, domain)
                except nextdns_client.NextDnsError as exc:
                    errors.append(f"{pid} {list_name} -{domain}: {exc}")
    return errors


def _nextdns_box(name, cfg, csrf, nextdns_configured: bool) -> str:
    """The DNS tab's NextDNS enable/disable control — a separate, real
    NextDNS.io cloud profile per router, alongside that tab's own local
    filter presets/blocklists above it. Enabling auto-creates a fresh
    NextDNS.io profile for THIS router via the API (see web.py's
    _device_nextdns_post) and pushes the router's DNS to it immediately —
    no separate Preview/Apply step, same reasoning as the VPN tab's
    grouping controls (see _vpn_group_box)."""
    q = esc(name)
    if not nextdns_configured:
        return (f'<div class="box"><h2>NextDNS</h2>'
                f'<p class="muted">Not set up on this server yet — a '
                f'superadmin needs to add a NextDNS API key first '
                f'(Platform admin &rarr; NextDNS).</p></div>')
    if cfg.nextdns_enabled and cfg.nextdns_profile_id:
        pid = cfg.nextdns_profile_id
        return (
            f'<div class="box"><h2>NextDNS</h2>'
            f'<p>Enabled — this router has its own profile, '
            f'<code>{esc(pid)}</code>, and resolves through it over '
            f'DNS-over-HTTPS on whichever internet line is up. Manage its '
            f'blocked/allowed domains, security, parental control and '
            f'privacy settings below — everything for this router stays '
            f'in this dashboard, nothing to sign into on NextDNS.io.</p>'
            f'<form method="POST" action="/device/nextdns" onsubmit="'
            f'{confirm_attr(f"Turn NextDNS off for {name} and delete its profile? Its blocked and allowed domains and its security, parental control and privacy settings are deleted with it. That cannot be undone.")}">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="device" value="{q}">'
            f'<input type="hidden" name="enable" value="0">'
            f'<button class="btn" type="submit">Disable &amp; delete '
            f'this profile</button></form>'
            f'<form method="POST" action="/device/nextdns-reapply" '
            f'style="margin-top:8px">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="device" value="{q}">'
            f'<button class="btn" type="submit">Re-apply to this router'
            f'</button></form>'
            f'<p class="muted" style="margin-top:4px;font-size:12px">'
            f'Pushes this profile to the router again. Safe to press any '
            f'time — it only ever puts things back the way they should be.'
            f'</p>'
            f'<p class="muted" style="margin-top:4px;font-size:12px">'
            f'Deletes the profile in NextDNS too, including its blocklist '
            f'history for this router.</p></div>')
    return (
        f'<div class="box"><h2>NextDNS{_help_dot("nextdns", "NextDNS")}</h2>'
        f'<form method="POST" action="/device/nextdns">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{q}">'
        f'<input type="hidden" name="enable" value="1">'
        f'<button class="btn" type="submit">Enable NextDNS for this router'
        f'</button></form></div>')


# Blocked for the few seconds a router test takes, then removed again. IANA
# reserves example.org for documentation, so nothing real ever depends on it
# resolving - which is what makes it safe to block on a live network.
_NEXTDNS_PROBE_DOMAIN = "example.org"


def _existing_network_box(existing) -> str:
    """What the router already has: addresses, VLANs and where the ports are.

    Shown because a department is planned ON something, not in a vacuum. The
    question "which port is free" has an answer on the router and nowhere
    else, and making somebody open Winbox to find it is how a port gets
    claimed twice.

    Anything mikromon put there is marked, so a second look at this tab does
    not read as a pile of conflicts with its own last push.
    """
    existing = existing or {}
    if not existing.get("read"):
        why = existing.get("error") or "the router could not be reached"
        return (f'<div class="box" style="border-color:#b45309">'
                f'<h3 style="margin:0 0 4px;font-size:14px">The router\'s '
                f'own addresses could not be read</h3>'
                f'<p class="muted" style="margin:0">{esc(str(why))}. '
                f'Departments can still be planned and saved &mdash; but '
                f'until this reads, nothing here can tell you whether a '
                f'range or a port is already in use, so check before you '
                f'push.</p></div>')

    addr_rows = ""
    for a in sorted(existing.get("addresses") or [],
                    key=lambda x: x.get("interface", "")):
        tag = ('<span class="badge ok" style="font-size:10px">mikromon</span>'
               if "mikromon:" in (a.get("comment") or "") else "")
        dis = (' <span class="muted" style="font-size:11px">(disabled)</span>'
               if a.get("disabled") else "")
        addr_rows += (f'<tr><td><code>{esc(a["address"])}</code>{dis}</td>'
                      f'<td>{esc(a["interface"])}</td><td>{tag}</td></tr>')

    port_rows = ""
    for p in sorted(existing.get("ports") or [],
                    key=lambda x: x.get("interface", "")):
        pvid = p.get("pvid") or ""
        where = (f'VLAN {esc(pvid)}' if pvid and pvid != "1"
                 else '<span class="muted">untagged / VLAN 1</span>')
        tag = ('<span class="badge ok" style="font-size:10px">mikromon</span>'
               if "mikromon:" in (p.get("comment") or "") else "")
        port_rows += (f'<tr><td><code>{esc(p["interface"])}</code></td>'
                      f'<td>{esc(p.get("bridge") or "")}</td>'
                      f'<td>{where}</td><td>{tag}</td></tr>')

    vlan_rows = "".join(
        f'<tr><td><code>{esc(v["name"])}</code></td>'
        f'<td>{esc(v["vlan_id"])}</td><td>{esc(v.get("interface") or "")}</td>'
        f'<td>{"<span class=\'badge ok\' style=\'font-size:10px\'>mikromon</span>" if "mikromon:" in (v.get("comment") or "") else ""}</td></tr>'
        for v in sorted(existing.get("vlans") or [],
                        key=lambda x: x.get("vlan_id", "")))

    def block(title, head, rows, empty):
        if not rows:
            return (f'<div style="flex:1;min-width:230px">'
                    f'<div class="muted" style="font-size:11px;'
                    f'text-transform:uppercase;letter-spacing:.07em;'
                    f'margin-bottom:4px">{title}</div>'
                    f'<p class="muted" style="margin:0;font-size:12px">'
                    f'{empty}</p></div>')
        return (f'<div style="flex:1;min-width:230px">'
                f'<div class="muted" style="font-size:11px;'
                f'text-transform:uppercase;letter-spacing:.07em;'
                f'margin-bottom:4px">{title}</div>'
                f'<table style="font-size:12px"><thead><tr>{head}</tr>'
                f'</thead><tbody>{rows}</tbody></table></div>')

    return (f'<div class="box"><h3 style="margin:0 0 4px;font-size:14px">'
            f'Already on this router</h3>'
            f'<p class="muted" style="margin:0 0 10px;font-size:12px">'
            f'Read from the router just now. A department planned on top of '
            f'one of these does not fail cleanly &mdash; it half works.</p>'
            f'<div style="display:flex;gap:22px;flex-wrap:wrap">'
            + block("Addresses", "<th>Range</th><th>On</th><th><span class='sr-only'>Actions</span></th>",
                    addr_rows, "No IP addresses configured.")
            + block("Ports", "<th>Port</th><th>Bridge</th><th>VLAN</th>"
                             "<th><span class='sr-only'>Actions</span></th>", port_rows,
                    "No bridge ports. Nothing is plugged into a bridge, so a "
                    "department VLAN would have nowhere to land.")
            + block("VLANs", "<th>Name</th><th>Id</th><th>On</th><th><span class='sr-only'>Actions</span></th>",
                    vlan_rows, "No VLANs yet.")
            + '</div></div>')


def _mbps_label(value) -> str:
    """A stored speed cap as a person reads it; no cap is unlimited."""
    return "Unlimited" if value is None else f"{value:g}"


def _departments_box(name, csrf, departments, ports=(), problems=(),
                     todo=(), plan_text="", existing=None) -> str:
    """One company, several networks, each filtered differently.

    Ordered the way somebody actually works: what exists now, what is
    unfinished about it, what the router would be told, and only then the
    form. A form at the top of a page is a form somebody fills in before
    reading that two of their departments are on the same VLAN.
    """
    q = esc(name)
    rows = ""
    for d in departments:
        dns = (", ".join(d["resolvers"]) if d["resolvers"]
               else '<span style="color:var(--warning-text)">none &mdash; not filtered '
                    'separately</span>')
        # Built out here: a second f-string nested inside the row, quoting
        # its own attributes, is unreadable rather than clever.
        port_cell = (esc(", ".join(d["ports"])) if d["ports"]
                     else '<span class="muted">trunk only</span>')
        prof = (f'<a href="https://my.nextdns.io/{esc(d["profile_id"])}/setup"'
                f' target="_blank" rel="noopener">{esc(d["profile_id"])}</a>'
                if d["profile_id"] else
                '<span class="muted">not linked</span>')
        down, up = d.get("down_mbps"), d.get("up_mbps")
        if down is None and up is None:
            speed = '<span class="muted">Unlimited</span>'
        else:
            speed = esc(f'{_mbps_label(down)} ↓ / {_mbps_label(up)} ↑ Mbps')
        rows += (
            f'<tr><td><b>{esc(d["name"])}</b></td>'
            f'<td>{d["vlan"]}</td>'
            f'<td><code>{esc(d["subnet"])}</code><br>'
            f'<span class="muted" style="font-size:11px">gateway '
            f'{esc(d["gateway"])}</span></td>'
            f'<td>{speed}</td>'
            f'<td>{port_cell}</td>'
            f'<td>{prof}</td><td style="font-size:12px">{dns}</td>'
            f'<td><form method="POST" action="/device/departments" '
            f'onsubmit="{confirm_attr("Remove " + d["name"] + "? The VLAN stays on the router until you push again.")}">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="device" value="{q}">'
            f'<input type="hidden" name="action" value="delete">'
            f'<input type="hidden" name="name" value="{esc(d["name"])}">'
            f'<button class="btn ghost" type="submit" '
            f'style="padding:2px 8px;font-size:12px">Remove</button>'
            f'</form></td></tr>')

    table = (f'<table><thead><tr><th>Department</th><th>VLAN</th>'
             f'<th>Range</th><th>Speed limit</th><th>Ports</th><th>NextDNS</th>'
             f'<th>Clients use</th><th><span class="sr-only">Actions</span></th></tr></thead>'
             f'<tbody>{rows}</tbody></table>') if rows else (
        '<p class="muted">No departments yet. Everything on this router '
        'shares one network and one NextDNS profile.</p>')

    warn = ""
    if problems:
        warn += ('<div class="box" style="border-color:#dc2626">'
                 '<b style="color:var(--danger-text)">These have to be fixed before '
                 'anything can be pushed</b><ul style="margin:6px 0 0">'
                 + "".join(f'<li>{esc(p)}</li>' for p in problems)
                 + '</ul></div>')
    if todo:
        warn += ('<div class="box" style="border-color:#b45309">'
                 '<b style="color:var(--warning-text)">Not filtered separately yet</b>'
                 '<ul style="margin:6px 0 0">'
                 + "".join(f'<li><b>{esc(t["name"])}</b> &mdash; '
                           f'{esc(t["why"])}</li>' for t in todo)
                 + '</ul></div>')

    preview = ""
    if plan_text:
        preview = (f'<h3 style="font-size:14px;margin:18px 0 6px">What the '
                   f'router would be told</h3>'
                   f'<pre style="{_PRE}">{esc(plan_text)}</pre>'
                   f'<p class="muted" style="font-size:12px;margin:6px 0 0">'
                   f'Nothing has been sent. VLAN filtering is left switched '
                   f'off deliberately &mdash; turning it on in the same push '
                   f'that creates the VLANs is how somebody loses the link '
                   f'they are managing the router over.</p>')

    port_opts = "".join(f'<option value="{esc(p)}">' for p in ports)
    form = (
        f'<h3 style="font-size:14px;margin:18px 0 6px">Add a department</h3>'
        f'<form method="POST" action="/device/departments" '
        f'style="display:grid;grid-template-columns:repeat(auto-fit,'
        f'minmax(150px,1fr));gap:10px;align-items:end">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="hidden" name="device" value="{q}">'
        f'<input type="hidden" name="action" value="save">'
        f'<label style="font-size:12px">Name<br>'
        f'<input name="name" placeholder="Sales" style="width:100%"></label>'
        f'<label style="font-size:12px">VLAN<br>'
        f'<input name="vlan" placeholder="20" style="width:100%"></label>'
        f'<label style="font-size:12px">IP range<br>'
        f'<input name="subnet" placeholder="10.20.20.0/24" '
        f'style="width:100%"></label>'
        f'<label style="font-size:12px">Download cap (Mbps)<br>'
        f'<input name="down_mbps" placeholder="e.g. 50" '
        f'style="width:100%"></label>'
        f'<label style="font-size:12px">Upload cap (Mbps)<br>'
        f'<input name="up_mbps" placeholder="e.g. 50" '
        f'style="width:100%"></label>'
        f'<label style="font-size:12px">Ports on this VLAN<br>'
        f'<input name="ports" list="dev-ports-{q}" '
        f'placeholder="ether3, ether4" style="width:100%">'
        f'<datalist id="dev-ports-{q}">{port_opts}</datalist></label>'
        f'<label style="font-size:12px">NextDNS profile<br>'
        f'<input name="profile_id" placeholder="abc123" '
        f'style="width:100%"></label>'
        f'<label style="font-size:12px">Clients use these DNS servers<br>'
        f'<input name="resolvers" placeholder="from the profile\'s setup '
        f'page" style="width:100%"></label>'
        f'<button class="btn" type="submit">Add</button>'
        f'</form>')

    return (
        f'<div class="box"><h2>Departments</h2>'
        f'<p class="muted" style="margin:0 0 12px">A department is its own '
        f'VLAN, its own IP range and its own NextDNS profile, so Sales can '
        f'reach Instagram and Support cannot. Departments cannot reach each '
        f'other; all of them reach the internet.</p>'
        f'{warn}{table}'
        f'{_existing_network_box(existing)}'
        f'<p class="muted" style="font-size:12px;margin:10px 0 0">'
        f'<b>Why each department needs its own DNS servers:</b> RouterOS '
        f'can only hold ONE DNS-over-HTTPS profile, so pointing every '
        f'department at the router gives them all the same filtering. '
        f'Instead each VLAN hands its clients their own profile\'s '
        f'resolver addresses &mdash; copy those from that profile\'s '
        f'NextDNS setup page.</p>'
        f'{preview}{form}</div>')


def _nextdns_test_box(name, csrf) -> str:
    """The DNS tab's "is this router really using NextDNS?" button.

    Exists because my.nextdns.io's own banner cannot answer that question: it
    reports on the machine running the browser, so a PC with Secure DNS on in
    Chrome/Edge shows "this device is not using NextDNS" whether the router is
    filtering perfectly or not working at all. This asks the router directly,
    over its own API, with no browser or client PC in the path."""
    q = esc(name)
    return (f'<div class="box"><h2>Is this router really using NextDNS?'
            f'{_help_dot("nextdns", "the NextDNS test")}</h2>'
            f'<form method="POST" action="/device/nextdns-test">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="device" value="{q}">'
            f'<div class="actions"><button class="btn" type="submit">'
            f'Test from this router</button></div></form></div>')


def _humanize_id(s: str) -> str:
    """'socialNetworks' -> 'Social Networks' — best-effort label for a
    NextDNS category/service/blocklist id that isn't in a curated name map.
    NextDNS's API returns these as plain ids with no display name attached."""
    words = re.findall(r'[A-Z]?[a-z0-9]+|[A-Z]+(?=[A-Z]|$)', s or "")
    return " ".join(w.capitalize() for w in words) if words else s


def _nextdns_list_box(name, csrf, title, list_name, entries: list) -> str:
    """One box for either the denylist or the allowlist — same shape for
    both, just a different NextDNS list name and page title."""
    q = esc(name)
    rows = "".join(
        f'<div class="linkrow"><span style="flex:1">{esc(e.get("id", ""))}</span>'
        f'<form method="POST" action="/device/nextdns-list" class="inline">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{q}">'
        f'<input type="hidden" name="list" value="{list_name}">'
        f'<input type="hidden" name="action" value="remove">'
        f'<input type="hidden" name="domain" value="{esc(e.get("id", ""))}">'
        f'<button class="btn ghost" type="submit" style="padding:4px 10px">'
        f'Remove</button></form></div>'
        for e in entries) or '<p class="muted">Nothing here yet.</p>'
    return (
        f'<div class="box"><h2>{esc(title)}</h2>{rows}'
        f'<form method="POST" action="/device/nextdns-list" style="margin-top:10px">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{q}">'
        f'<input type="hidden" name="list" value="{list_name}">'
        f'<input type="hidden" name="action" value="add">'
        f'<div class="actions">'
        f'<input type="text" name="domain" placeholder="example.com" style="flex:1">'
        f'<button class="btn" type="submit">Add</button></div></form></div>')


# The security section's fields are stable/well-documented NextDNS API
# names — "csam" is deliberately excluded, it isn't a togglable setting.
_NEXTDNS_SECURITY_FIELDS = [
    ("threatIntelligenceFeeds", "Threat intelligence feeds",
     "Blocks domains known to host malware, phishing, and other active threats."),
    ("aiThreatDetection", "AI threat detection",
     "Machine-learning detection of malicious domains not yet on any blocklist."),
    ("googleSafeBrowsing", "Google Safe Browsing",
     "Blocks sites flagged by Google's Safe Browsing service."),
    ("cryptojacking", "Cryptojacking protection",
     "Blocks domains used to mine cryptocurrency in a browser without consent."),
    ("dnsRebinding", "DNS rebinding protection",
     "Blocks DNS responses resolving to private/local IPs — a common attack technique."),
    ("idnHomographs", "Homograph protection",
     "Blocks look-alike domains that use lookalike Unicode characters."),
    ("typosquatting", "Typosquatting protection",
     "Blocks domains registered to catch common typos of popular sites."),
    ("dga", "Domain generation algorithm (DGA) protection",
     "Blocks algorithmically-generated domains used by botnet malware."),
    ("nrd", "Newly registered domains",
     "Blocks domains registered in roughly the last 30 days — a common phishing pattern."),
    ("ddns", "Dynamic DNS",
     "Blocks dynamic DNS hostnames, often abused for command-and-control traffic."),
    ("parking", "Parked domains",
     "Blocks expired/parked domains that often serve ads or malware."),
]


def _nextdns_toggle_rows(prefix, fields, current: dict,
                         instant: bool = True) -> str:
    """Rows of switches. `instant` makes each one apply when it is clicked.

    Every other tab on a device works that way, so a switch here that waits
    for a Save button below it reads as a switch that did not work -- the
    gesture is the same, and only this tab quietly ignored it.
    """
    inst = ' data-mm-instant="1"' if instant else ""
    return "".join(
        f'<label class="chk" style="display:flex;margin:6px 0">'
        f'<input type="checkbox" name="{prefix}_{key}" value="1" class="switch"'
        f'{inst}{" checked" if current.get(key) else ""}> '
        f'<span><b>{esc(label)}</b><br><span class="muted">{esc(help_)}</span></span>'
        f'</label>'
        for key, label, help_ in fields)


def _nextdns_security_box(name, csrf, security: dict) -> str:
    return (
        f'<div class="box"><h2>NextDNS — Security</h2>'
        f'<form method="POST" action="/device/nextdns-security" data-mm-instant-form="1">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{esc(name)}">'
        f'{_nextdns_toggle_rows("f", _NEXTDNS_SECURITY_FIELDS, security)}'
        f'<div class="actions" style="margin-top:12px">'
        f'<button class="btn" type="submit">Save</button>'
        f'<span class="muted" style="margin-left:10px;font-size:12px">'
        f'Switches apply as you click them.</span></div></form></div>')


# NextDNS profiles don't expose an "all possible bool fields" catalog for
# parental control the way security does — these three are the well-
# documented top-level toggles.
_NEXTDNS_PARENTAL_BOOLS = [
    ("safeSearch", "Force Safe Search",
     "Forces safe/moderated search results on Google, Bing, DuckDuckGo, and others."),
    ("youtubeRestrictedMode", "YouTube Restricted Mode",
     "Forces YouTube's own restricted-content mode."),
    ("blockBypass", "Block bypass methods",
     "Blocks known VPN/proxy services that would otherwise bypass this filtering."),
]

# Curated categories/services, so there's something to check on a FRESH
# profile — confirmed live: NextDNS's GET /profiles/{id} only ever returns
# entries that have already been added (empty on a new profile), unlike
# the security section's fields (which are always present); rendering
# only what the API returns meant an empty, unusable checklist for every
# new router. Best-effort ids (not published as a fixed catalog by
# NextDNS's API) — the "add another" field below covers anything missing
# or misspelled here, same safety net as the blocklist box.
# The complete set, from the same source as the services above. There are
# only seven, and "porn" is their id -- not "pornography", which is the sort
# of reasonable-looking guess that fails the whole PATCH.
_NEXTDNS_CATEGORIES = [
    ("dating", "Dating"), ("gambling", "Gambling"),
    ("gaming", "Online Gaming"), ("piracy", "Piracy"),
    ("porn", "Pornography"), ("social-networks", "Social Networks"),
    ("video-streaming", "Video Streaming"),
]
# Read from NextDNS's own metadata repository (github.com/nextdns/metadata,
# one JSON file per service) at commit 6f9b6cd -- the last before the repo
# was deprecated and emptied in January 2023. NOT inferred from product
# names: two rounds of sensible-looking spellings were both rejected,
# because an id here is a fact about NextDNS rather than something derivable
# from what a thing is called. "disneyplus", not "disney+" or "disney-plus".
#
# It will drift -- they have added services since. That is what
# set_parental_entries is for: a rejected id names itself and costs one
# checkbox rather than the whole section.
_NEXTDNS_SERVICES = [
    ("9gag", "9GAG"), ("amazon", "Amazon"), ("bereal", "BeReal"),
    ("blizzard", "Blizzard"), ("dailymotion", "Dailymotion"),
    ("discord", "Discord"), ("disneyplus", "Disney+"), ("ebay", "eBay"),
    ("facebook", "Facebook"), ("fortnite", "Fortnite"),
    ("hbomax", "HBO Max"), ("hulu", "Hulu"), ("imgur", "Imgur"),
    ("instagram", "Instagram"), ("leagueoflegends", "League of Legends"),
    ("messenger", "Messenger"), ("minecraft", "Minecraft"),
    ("netflix", "Netflix"), ("pinterest", "Pinterest"),
    ("playstation-network", "PlayStation Network"),
    ("primevideo", "Prime Video"), ("reddit", "Reddit"),
    ("roblox", "Roblox"), ("signal", "Signal"), ("skype", "Skype"),
    ("snapchat", "Snapchat"), ("spotify", "Spotify"), ("steam", "Steam"),
    ("telegram", "Telegram"), ("tiktok", "TikTok"), ("tinder", "Tinder"),
    ("tumblr", "Tumblr"), ("twitch", "Twitch"), ("twitter", "Twitter / X"),
    ("vimeo", "Vimeo"), ("vk", "VK"), ("whatsapp", "WhatsApp"),
    ("xboxlive", "Xbox Live"), ("youtube", "YouTube"), ("zoom", "Zoom"),
]


def _nextdns_checklist(prefix, items: list, active_ids: set) -> str:
    return "".join(
        f'<label class="chk" style="display:inline-flex;margin:3px 14px 3px 0">'
        f'<input type="checkbox" name="{prefix}_{esc(iid)}" value="1" class="switch"'
        f'{" checked" if iid in active_ids else ""}> {esc(label)}</label>'
        for iid, label in items)


def _nextdns_parental_checklist_section(title, prefix, curated: list,
                                        live_entries: list) -> str:
    """Curated ids first (in their given order), then anything the live
    profile already has that ISN'T in the curated list (e.g. added earlier
    via a typed custom id, or from NextDNS's own site) — so nothing already
    active ever silently disappears from view."""
    curated_ids = {iid for iid, _label in curated}
    active_ids = {e.get("id") for e in live_entries if e.get("active")}
    extra = sorted(((e.get("id"), _humanize_id(e.get("id") or ""))
                    for e in live_entries
                    if e.get("id") and e.get("id") not in curated_ids),
                   key=lambda t: t[1])
    return (f'<h3 style="font-size:13px;margin:14px 0 6px">{esc(title)}</h3>'
            f'{_nextdns_checklist(prefix, curated + extra, active_ids)}')


def _nextdns_parental_box(name, csrf, pc: dict) -> str:
    q = esc(name)
    cats_html = _nextdns_parental_checklist_section(
        "Categories", "cat", _NEXTDNS_CATEGORIES, pc.get("categories") or [])
    svcs_html = _nextdns_parental_checklist_section(
        "Websites, apps &amp; games", "svc", _NEXTDNS_SERVICES,
        pc.get("services") or [])
    return (
        f'<div class="box"><h2>NextDNS — Parental Control</h2>'
        f'<form method="POST" action="/device/nextdns-parental" data-mm-instant-form="1">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{q}">'
        f'{_nextdns_toggle_rows("b", _NEXTDNS_PARENTAL_BOOLS, pc)}'
        f'{cats_html}{svcs_html}'
        f'<div class="f full" style="margin-top:10px">'
        f'<label class="f">Add another category or service by id</label>'
        f'<div class="actions">'
        f'<input type="text" name="add_category" placeholder="Category id, '
        f'e.g. piracy" style="flex:1">'
        f'<input type="text" name="add_service" placeholder="Service id, '
        f'e.g. discord" style="flex:1"></div>'
        f'<p class="muted" style="margin-top:6px">Not in the list above? '
        f'Type its id here — usually just the lowercase name (discord, '
        f'netflix, epic-games, and so on).</p>'
        f'</div>'
        f'<div class="actions" style="margin-top:12px">'
        f'<button class="btn" type="submit">Save</button>'
        f'<span class="muted" style="margin-left:10px;font-size:12px">'
        f'The three switches above apply as you click them. Categories '
        f'and services save with this button &mdash; ticking twenty of '
        f'them one call at a time is what NextDNS rate limits.</span>'
        f'</div></form></div>')


_NEXTDNS_PRIVACY_BOOLS = [
    ("disguisedTrackers", "Block disguised third-party trackers",
     "Blocks trackers that disguise themselves as first-party requests (CNAME cloaking)."),
    ("allowAffiliate", "Allow affiliate &amp; tracking links",
     "Exempts affiliate/referral links from blocklists so purchase tracking still works."),
]

# A handful of widely-known blocklist ids, shown as a hint next to the
# "add" field — best-effort. NextDNS's API doesn't publish a full catalog,
# so this isn't exhaustive; any exact id (from a blocklist's own listing
# page) can be typed in directly regardless of whether it's in this map.
_NEXTDNS_KNOWN_BLOCKLISTS = {
    "nextdns-recommended": "NextDNS Recommended",
    "oisd": "OISD",
    "oisd-nsfw": "OISD NSFW",
    "1hosts-lite": "1Hosts (Lite)",
    "1hosts-pro": "1Hosts (Pro)",
    "steven-black": "Steven Black's Hosts",
    "hagezi-pro": "HaGeZi Pro",
}


def _nextdns_privacy_box(name, csrf, privacy: dict) -> str:
    q = esc(name)
    blocklists = privacy.get("blocklists") or []
    rows = "".join(
        f'<div class="linkrow"><span style="flex:1">'
        f'{esc(_NEXTDNS_KNOWN_BLOCKLISTS.get(b.get("id", ""), _humanize_id(b.get("id") or "")))}'
        f' <span class="muted">({esc(b.get("id", ""))})</span></span>'
        f'<form method="POST" action="/device/nextdns-blocklist" class="inline">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{q}">'
        f'<input type="hidden" name="action" value="remove">'
        f'<input type="hidden" name="blocklist" value="{esc(b.get("id", ""))}">'
        f'<button class="btn ghost" type="submit" style="padding:4px 10px">'
        f'Remove</button></form></div>'
        for b in blocklists) or '<p class="muted">No blocklists added yet.</p>'
    known_hint = ", ".join(f'{v} ({k})' for k, v in _NEXTDNS_KNOWN_BLOCKLISTS.items())
    return (
        f'<div class="box"><h2>NextDNS — Privacy &amp; Blocklists</h2>'
        f'<h3 style="font-size:13px;margin:0 0 6px">Active blocklists</h3>'
        f'{rows}'
        f'<form method="POST" action="/device/nextdns-blocklist" style="margin-top:10px">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{q}">'
        f'<input type="hidden" name="action" value="add">'
        f'<div class="actions">'
        f'<input type="text" name="blocklist" placeholder="Blocklist id, e.g. oisd" '
        f'style="flex:1">'
        f'<button class="btn" type="submit">Add</button></div>'
        f'<p class="muted" style="margin-top:6px">Popular ones: {esc(known_hint)}.</p>'
        f'</form>'
        f'<h3 style="font-size:13px;margin:16px 0 6px">Other privacy settings</h3>'
        f'<form method="POST" action="/device/nextdns-privacy-settings" '
        f'data-mm-instant-form="1">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{q}">'
        f'{_nextdns_toggle_rows("b", _NEXTDNS_PRIVACY_BOOLS, privacy)}'
        f'<div class="actions" style="margin-top:10px">'
        f'<button class="btn" type="submit">Save</button>'
        f'<span class="muted" style="margin-left:10px;font-size:12px">'
        f'Switches apply as you click them.</span>'
        f'</div></form></div>')


def _remote_regenerate_box(name, users, csrf) -> str:
    """Remote access tab: a "forgot to copy the password" fix. RouterOS
    never lets a password be read back once set, and mikromon never stores
    it — so the only way to recover a missed copy/paste is to revoke that
    login and recreate it under the same name with a fresh password, shown
    once again on the same one-time reveal page."""
    if not users:
        return ""
    rows = "".join(
        f'<tr><td>{esc(u.get("name", ""))}</td>'
        f'<td><form method="POST" action="/device/remote-regenerate" '
        f'class="inline">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{esc(name)}">'
        f'<input type="hidden" name="username" value="{esc(u.get("name", ""))}">'
        f'<button class="btn ghost" type="submit">Regenerate password</button>'
        f'</form></td></tr>'
        for u in users)
    return (f'<div class="box"><h2>Forgot to copy the details?</h2>'
            f'<p class="muted">RouterOS never lets a password be read back '
            f'once set, so if you missed it, the fix is a fresh one — this '
            f'revokes the login below and issues it a new password '
            f'immediately, shown once again.</p>'
            f'<table><tr><th>Login</th><th><span class="sr-only">Actions</span></th></tr>{rows}</table></div>')


def _hub_peers_status(peers_path: str) -> dict:
    """Read wg-peers.conf and return which devices are registered (no root needed)."""
    try:
        with open(peers_path, encoding="utf-8") as f:
            content = f.read()
    except FileNotFoundError:
        return {"ok": False, "error": "file not found", "names": []}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "names": []}
    names = [line[2:].strip() for line in content.splitlines()
             if line.startswith("# ") and line[2:].strip()]
    return {"ok": True, "error": "", "names": names}


# MTU for the dial-home tunnel. RouterOS defaults a WireGuard interface to
# 1420, which assumes a 1500-byte path underneath. A router on PPPoE (1492),
# LTE or CGNAT has less than that, and WireGuard sets DF -- so anything over
# the real path MTU is dropped in silence rather than fragmented.
#
# The failure that causes is genuinely confusing, because SMALL exchanges keep
# working: the TCP handshake, the API login, a port probe and a one-row
# /system/resource all fit, so "Test connection" passes and the router looks
# healthy. The first larger response -- /ip/service, /ip/route, /interface --
# silently vanishes and the read times out. Diagnosed live from
# "read ip/service failed: timed out" arriving AFTER a successful login.
#
# 1280 is the floor IPv6 guarantees every path can carry, so it works
# everywhere without needing to know what is underneath. It costs a little
# throughput on the site-to-site tunnels that share this interface, which is
# a fair price for a management path that actually works.
_WG_TUNNEL_MTU = 1280


def _shared_outcome(a, login, join_url) -> None:
    """What the router says when its connection was not this company's to set
    up. Inside the decision block, so $mmmode is in scope."""
    host = join_url.split("/")[2] if join_url.count("/") >= 2 else "the server"
    a(':if ($mmmode = "joined") do={')
    a('  :put ""')
    a('  :put "mikromon: this router was already connected to EasyMikroTik '
      'through another account."')
    a('  :put "  This account\'s own login (' + login + ') was added alongside '
      'it. The existing"')
    a('  :put "  connection and the other account\'s login were left exactly '
      'as they were."')
    a("}")
    a(':if ($mmmode = "unknown") do={')
    a('  :put ""')
    a('  :put "mikromon: STOP - this router has a WireGuard interface called '
      'mikromon that"')
    a('  :put "  this server does not know: another EasyMikroTik server\'s, or '
      'left over from"')
    a('  :put "  a router removed earlier. Nothing was changed. If it is a '
      'leftover, remove it"')
    a('  :put "  (/interface wireguard remove [find name=mikromon]) and paste '
      'the script again."')
    a("}")
    a(':if ($mmmode = "samelogin") do={')
    a('  :put ""')
    a('  :put "mikromon: STOP - this router already has a login called '
      + login + ' that belongs"')
    a('  :put "  to another account, so nothing was changed. This account '
      'uses its own"')
    a('  :put "  login name from now on: generate a new script on the '
      'Provision page and"')
    a('  :put "  paste that one."')
    a("}")
    a(':if ($mmmode = "expired") do={')
    a('  :put ""')
    a('  :put "mikromon: STOP - this script has expired. Generate a new one on '
      'the Provision page."')
    a("}")
    a(':if ($mmmode != "own" && $mmmode != "joined" && $mmmode != "unknown" '
      '&& $mmmode != "samelogin" && $mmmode != "expired") do={')
    a('  :put ""')
    a('  :put "mikromon: STOP - this router already has an EasyMikroTik '
      'connection, and"')
    a('  :put "  ' + host + ' could not be asked whose it is, so nothing was '
      'changed. Check"')
    a('  :put "  the router can reach the internet (DNS and HTTPS), then paste '
      'the script again."')
    a("}")


def _provision_script(name, raw, pwuser, pwd, *,
                      hub_ip="", hub_port="51820", hub_pubkey="", wg_priv="",
                      wg_pub="", tunnel_ip="", subnet="", harden=True,
                      enable_api=True, lock_api=True, join_url="",
                      prev_pub="") -> str:
    """A one-paste RouterOS bootstrap script that is SAFE on an already-configured
    router: every step is guarded so it only ADDS what is missing and never
    resets existing config. The WireGuard dial-home tunnel needs RouterOS 7.1+.

    It is also safe on a router another company already connected: before
    touching the tunnel it checks whose it is (`prev_pub` is this device's
    own previous key; anything else is asked of `join_url`), and on another
    company's router it only adds this company's own login."""
    u = pwuser
    L = []
    tunnel = bool(hub_ip and hub_pubkey and wg_priv and tunnel_ip)

    def a(s=""):
        L.append(s)

    def user_block(uname, upwd, group):
        # create if missing, else just (re)set password + group — idempotent.
        # address="" clears a leftover source lock so the login works from
        # anywhere (LAN, public IP, VPN, or the hub WinBox proxy).
        a(":if ([:len [/user find name=" + uname + "]] = 0) do={")
        a('  /user add name=' + uname + ' password="' + upwd + '" group=' + group
          + ' comment="mikromon-managed"')
        a("} else={")
        a('  /user set [/user find name=' + uname + '] password="' + upwd
          + '" group=' + group + ' address=""')
        a("}")

    a(f"# === mikromon provisioning for {name} ===")
    a("# Safe to paste on a NEW *or* an already-configured router: it only ADDS")
    a("# what is missing and never resets your existing config. The WireGuard")
    a("# tunnel block needs RouterOS 7.1+.")
    a("")
    if tunnel:
        a("# 1) the mikromon management login is added in step 5, once it is")
        a("#    known whose EasyMikroTik connection this router already has")
    else:
        a("# 1) the mikromon management user (full access - used for both")
        a("#    monitoring and config-push; one login keeps things simple)")
        user_block(u, pwd, "full")
    if enable_api:
        a("")
        a("# 2) make sure the API is reachable for mikromon (idempotent)")
        a("/ip service set api disabled=no")
    a("")
    a("# 3) baseline defaults - ONLY on an unconfigured (factory) unit")
    a(':if ([/system identity get name] = "MikroTik") do={')
    a('  /system identity set name="' + name + '"')
    a("  # add any other fresh-unit defaults you want here (NTP, DNS, etc.)")
    a("}")
    if harden:
        a("")
        a("# 4) hardening - turn off legacy plaintext services (idempotent)")
        a("/ip service set telnet disabled=yes")
        a("/ip service set ftp disabled=yes")
    a("")
    a("# 4a) WinBox login must work from anywhere: enable the service and")
    a("#     clear any leftover source-address lock. The Restrict management")
    a("#     access tab can still lock it later; provisioning puts it back.")
    a("/ip service set winbox disabled=no")
    a(':do { /ip service set winbox address="" } on-error={}')
    a("{")
    a(':do { :local mmwf [:parse "/ip service set winbox available-from=\\"\\""] ; '
      "$mmwf } on-error={}")
    a("}")
    if hub_ip and hub_pubkey and wg_priv and tunnel_ip:
        port = hub_port or "51820"
        _sn_base = ".".join((subnet or _HUB_SUBNET_DEFAULT).split("/")[0].split(".")[:2])
        net = f"{_sn_base}.0.0/16"   # cover all sub-/24 ranges so hub is reachable
        a("")
        # A router that cannot write to its own flash accepts every command
        # below and saves none of them -- RouterOS logs "could not save
        # configuration changes, no free inodes left" and carries on. The
        # script then reports success, the router reports unprovisioned, and
        # nothing about that says which of the two is lying. Checked once,
        # up front, so the answer is on screen before anything is attempted.
        a("")
        a("# 4b) Can this router still save configuration at all?")
        a("{")
        a(":local mmfree [/system resource get free-hdd-space]")
        a(":if ($mmfree < 200000) do={")
        a('  :put "mikromon: STOP - this router has almost no free storage"')
        a('  :put ("  free space: " . $mmfree . " bytes")')
        a('  :put "  RouterOS accepts configuration changes in this state and'
          ' then"')
        a('  :put "  silently fails to save them, so provisioning will appear'
          ' to"')
        a('  :put "  work and change nothing. Clear space first:"')
        a('  :put "    /file print          (remove old backups, .npk '
          'packages, fetch"')
        a('  :put "                          downloads, and user files)"')
        a('  :put "    /system logging      (set the disk action to memory if'
          ' logs"')
        a('  :put "                          are filling it)"')
        a('  :put "  then reboot and paste this script again."')
        a("} else={")
        a('  :put ("mikromon: flash OK, " . $mmfree . " bytes free")')
        a("}")
        a("}")
        a("# 5) Whose EasyMikroTik connection does this router already have?")
        a("#    None, or this device's own: set it up. Another company's: leave")
        a("#    it exactly as it is and only add this company's own login.")
        a("{")
        a(':local mmmode "own"')
        a(':local mmpub ""')
        a(":do { :set mmpub [/interface wireguard get [find name=mikromon] "
          "public-key] } on-error={}")
        a(':if ($mmpub != "" && $mmpub != "' + (prev_pub or wg_pub) + '" '
          '&& $mmpub != "' + wg_pub + '") do={')
        a('  :put "mikromon: this router already has an EasyMikroTik '
          'connection - asking whose it is..."')
        a("  :do {")
        a('    :local mmr [/tool fetch url="' + join_url + '" http-method=post '
          'http-header-field=("x-mm-pub: " . $mmpub) output=user as-value]')
        a('    :set mmmode ($mmr->"data")')
        a('  } on-error={ :set mmmode "unreachable" }')
        a("}")
        a(':if ($mmmode = "own" || $mmmode = "joined") do={')
        user_block(u, pwd, "full")
        a("}")
        a(':if ($mmmode = "own") do={')
        a("# WireGuard dial-home tunnel (RouterOS 7.1+)")
        a("# Add interface if absent, then always sync settings so re-running")
        a("# this script picks up a new key (generated each time you provision).")
        a("# UDP 13231 is reserved for this management interface. Remote-user")
        a("# WireGuard used to be able to take the same port, which left")
        a("# mikromon enabled but not running — WinBox then shows it as not")
        a("# active. Move our own remote-user interface off that port first;")
        a("# if a customer interface already holds 13231, pick the next free")
        a("# port for mikromon rather than stealing theirs.")
        a("{")
        a(":local mmlisten 13231")
        a(":foreach mmid in=[/interface wireguard find] do={")
        a("  :local mmnm [/interface wireguard get $mmid name]")
        a("  :local mmpt [/interface wireguard get $mmid listen-port]")
        a('  :if ($mmnm = "mikromon-users" && $mmpt = 13231) do={')
        a("    :local mmnp 13232")
        a("    :while ([:len [/interface wireguard find where listen-port=$mmnp]] > 0) do={")
        a("      :set mmnp ($mmnp + 1)")
        a("    }")
        a("    /interface wireguard set $mmid listen-port=$mmnp")
        a('    :do { /ip firewall filter set [find comment="mikromon:vpnusers:in"] '
          "dst-port=$mmnp } on-error={}")
        a("  }")
        a("}")
        a(":foreach mmid in=[/interface wireguard find] do={")
        a("  :local mmnm [/interface wireguard get $mmid name]")
        a("  :local mmpt [/interface wireguard get $mmid listen-port]")
        a('  :if ($mmnm != "mikromon" && $mmpt = 13231) do={')
        a("    :set mmlisten 13232")
        a("    :while ([:len [/interface wireguard find where listen-port=$mmlisten]] > 0) do={")
        a("      :set mmlisten ($mmlisten + 1)")
        a("    }")
        a("  }")
        a("}")
        a(":if ([:len [/interface wireguard find name=mikromon]] = 0) do={")
        a('  /interface wireguard add name=mikromon listen-port=$mmlisten '
          'private-key="' + wg_priv + '" mtu=' + str(_WG_TUNNEL_MTU)
          + ' comment="mikromon:tunnel:if"')
        a("}")
        a("/interface wireguard set [/interface wireguard find name=mikromon] "
          'disabled=no listen-port=$mmlisten '
          'private-key="' + wg_priv + '" mtu=' + str(_WG_TUNNEL_MTU))
        a("}")
        # Deleting the interface orphans its address rather than removing
        # it: RouterOS keeps the row, points it at "unknown" and flags it
        # invalid. `find interface=mikromon` no longer matches that, so
        # without this the add below makes a SECOND row and every
        # delete-and-recreate cycle leaves one more behind. Only rows
        # carrying our own comment are touched.
        a(':do { /ip address remove [/ip address find '
          'comment="mikromon:tunnel:addr" && interface!="mikromon"] } '
          "on-error={}")
        a(":if ([:len [/ip address find interface=mikromon]] = 0) do={")
        a("  /ip address add address=" + tunnel_ip + "/16 interface=mikromon "
          'comment="mikromon:tunnel:addr"')
        a("}")
        a("/ip address set [/ip address find interface=mikromon] "
          "address=" + tunnel_ip + "/16 disabled=no")
        # Same orphaning applies to peers: a deleted interface leaves its
        # peer rows behind. The set below re-points ONE of them, so any
        # extras from earlier cycles would linger and compete.
        a(':do { /interface wireguard peers remove [/interface wireguard '
          'peers find comment="mikromon:tunnel:hub" '
          '&& interface!="mikromon"] } on-error={}')
        a(":if ([:len [/interface wireguard peers find "
          'comment="mikromon:tunnel:hub"]] = 0) do={')
        a('  /interface wireguard peers add interface=mikromon public-key="'
          + hub_pubkey + '" endpoint-address=' + hub_ip + " endpoint-port="
          + port + " allowed-address=" + net
          + ' persistent-keepalive=25s comment="mikromon:tunnel:hub"')
        a("}")
        # interface= is set here, not just on the add. The add only runs when
        # no peer carries our comment, so a peer that already exists on a
        # DIFFERENT WireGuard interface was found, skipped, and left where it
        # was -- while the tunnel address went on `mikromon`. Seen live on a
        # router whose peer sat on `peer3`: handshakes left one interface, the
        # address lived on another, and the peer printed rx=0 tx=296. From the
        # dashboard that is indistinguishable from a router being switched
        # off, and from the router it looks perfectly configured.
        a('/interface wireguard peers set '
          '[/interface wireguard peers find comment="mikromon:tunnel:hub"] '
          'interface=mikromon '
          'public-key="' + hub_pubkey + '" endpoint-address=' + hub_ip
          + " endpoint-port=" + port + " allowed-address=" + net
          + " persistent-keepalive=25s")
        a(":if ([:len [/ip firewall filter find "
          'comment="mikromon:tunnel:fw"]] = 0) do={')
        a('  /ip firewall filter add chain=input in-interface=mikromon '
          'action=accept comment="mikromon:tunnel:fw"')
        a("} else={")
        a('  /ip firewall filter set [find comment="mikromon:tunnel:fw"] '
          "disabled=no")
        a("}")
        a("  # put it FIRST so a default input drop can't block tunnel access")
        a('  /ip firewall filter move [find comment="mikromon:tunnel:fw"] '
          "destination=0")
        a("")
        a("# 5a) Did the tunnel actually come up? Pasting the script has always")
        a("#     been silent about this, so a router whose config is perfect but")
        a("#     whose link blocks the tunnel looked identical to a success --")
        a("#     the failure only showed up later, in the dashboard, as")
        a("#     \"unreachable\" with nothing to point at.")
        a(':put ""')
        # The hub silently discards a handshake from a public key it does
        # not know, which looks from the router exactly like the packets
        # never arriving: rx stays 0 while tx climbs. Seen live with
        # tx=314KiB and rx=0. So check the key BEFORE blaming the link --
        # mikromon knows precisely which public key it registered, and the
        # router can read its own, so the two can simply be compared.
        if wg_pub:
            a(':put ""')
            # One brace block, deliberately. The script is meant to be PASTED,
            # and RouterOS runs each top-level line of a paste as its own
            # script -- so `:local` on one line is gone by the next. Split
            # across lines, `:set mmhave` threw "syntax error (line 1 column
            # 12)" because mmhave did not exist in that line's scope, and then
            # BOTH variables read as empty, compared equal, and the check
            # cheerfully printed "key OK" without ever having read a key.
            # A check that reports success when it did not run is worse than
            # no check. Braces make the terminal buffer the whole thing and
            # run it once, which is the only way the variables survive.
            a("{")
            a(':local mmwant "' + wg_pub + '"')
            a(':local mmhave ""')
            a(':do { :set mmhave [/interface wireguard get '
              "[find name=mikromon] public-key] } on-error={}")
            a(":if ($mmhave = $mmwant) do={")
            a('  :put "mikromon: key OK - this router\'s key matches the one '
              'registered on the hub."')
            a("} else={")
            a('  :put "mikromon: KEY MISMATCH - the hub will silently ignore '
              'this router."')
            a('  :put ("  hub expects:  " . $mmwant)')
            a('  :put ("  router has:   " . $mmhave)')
            a('  :put ""')
            # "Re-paste the script" was the old advice and it was useless:
            # re-pasting is exactly what had already failed. RouterOS had
            # kept a key of its own and ignored the private-key line, so
            # doing it again produced the same mismatch. Nothing on the
            # router needs to change -- the hub can be told to trust the key
            # the router already has, and the router is the one thing that
            # knows it. So print the command, filled in.
            a('  :put "  Do NOT re-paste this script - that is what just '
              'failed. Nothing on"')
            a('  :put "  this router needs to change. Run this ON THE '
              'MIKROMON SERVER to make"')
            a('  :put "  the hub accept the key this router already has:"')
            a('  :put ""')
            a('  :put ("      python tools/set_router_key.py \\"'
              + name.replace('"', "") + '\\" " . $mmhave)')
            a('  :put ""')
            a('  :put "  The tunnel comes up within a minute. No new keys, '
              'no second visit."')
            a("}")
            a("}")
        a(':put "mikromon: waiting 6s for the WireGuard handshake..."')
        a(":delay 6s")
        a('/interface wireguard peers print detail where comment="mikromon:tunnel:hub"')
        a(':put ""')
        a(':put "mikromon: read last-handshake above."')
        a(':put "  A time (e.g. 5s ago)  = TUNNEL IS UP. Nothing more to do."')
        a(':put "  Blank / never         = this router is NOT reaching the hub."')
        a(':put "    The config here is fine -- the packets are not getting out."')
        a(':put "    Most common cause: the internet link this router is"')
        a(':put "    currently using blocks or CGNATs outbound UDP to"')
        a(":put \"    " + hub_ip + ":" + port + " (typical on LTE/CGNAT backup lines).\"")
        a(':put "    Try: /ping ' + hub_ip + ' count=4   and if that works but"')
        a(':put "    the handshake stays blank, it is UDP filtering, not routing."')
        a(':put ""')
        a("}")
        a(':if ($mmmode = "own" || $mmmode = "joined") do={')
        a("# 5b) make sure WebFig + Winbox are on, so you can manage this router")
        a("#     remotely over the tunnel (from the dashboard's Remote access)")
        a("/ip service set www disabled=no")
        a("/ip service set winbox disabled=no")
        a(':do { /ip service set winbox address="" } on-error={}')
        if lock_api:
            a("")
            a("# 6) Lock the API to the VPN tunnel - no public exposure. WireGuard")
            a("#    already encrypts the tunnel, so binding the API services to the")
            a("#    tunnel subnet removes them from the internet entirely (no")
            a("#    API-SSL/cert needed - the tunnel is the encryption). Runs LAST")
            a("#    so you don't lock yourself out mid-script: you reach mikromon")
            a("#    over the tunnel afterwards, on plain API (8728).")
            # RouterOS 7.24 renamed this property from `address` to
            # `available-from` ("backwards compatible via deprecation", per
            # MikroTik's own changelog) -- so 7.24 still accepts the old name
            # but prints a deprecation warning, and says it will be removed.
            # This fleet spans 7.18 to 7.24, and 7.18 has never heard of
            # `available-from`.
            #
            # The obvious shape for that -- try the new name, fall back to the
            # old one inside on-error -- DOES NOT WORK, and shipped broken:
            #
            #     :do { /ip service set api available-from=... }
            #       on-error={ /ip service set api address=... }
            #
            # on-error catches errors raised while a command RUNS. An unknown
            # property is rejected when the line is PARSED, before either
            # branch exists, so on 7.20 the whole thing died with "expected
            # end of command (line 1 column 27)" -- column 27 being exactly
            # where `available-from` starts -- and neither name was applied.
            # Seen live on a 7.20.7 board.
            #
            # :parse defers compiling the new-name command to run time, which
            # is inside the :do and therefore catchable. The fallback branch
            # is written literally because `address` parses on every version
            # in the fleet; only the new name needs deferring.
            for _svc in ("api", "api-ssl"):
                a(":do { :local mmf [:parse \"/ip service set " + _svc
                  + " available-from=" + net + "\"] ; $mmf } on-error={ "
                  ":do { /ip service set " + _svc + " address=" + net
                  + " } on-error={} }")
            # Read back rather than trusting either branch. A router whose
            # flash has no free inodes accepts a `set` and logs "could not
            # save configuration changes" WITHOUT raising, so the command
            # looks like it worked and the setting is simply not there. That
            # is invisible from here otherwise, and it is why one site kept
            # coming back unprovisioned however many times the script was
            # pasted.
            a("{")
            a(":local mmgot \"\"")
            a(":do { :set mmgot [/ip service get [find name=api] "
              "available-from] } on-error={"
              " :do { :set mmgot [/ip service get [find name=api] address] }"
              " on-error={} }")
            a(":if ([:len $mmgot] = 0) do={")
            a('  :put "mikromon: WARNING - could not restrict the API to the '
              'tunnel."')
            a('  :put "  Check /log print for \'no free inodes left\' or '
              '\'could not save"')
            a('  :put "  configuration changes\' - a full flash accepts '
              'changes and saves none."')
            a("}")
            a("}")
        a("}")
        _shared_outcome(a, u, join_url)
        a("}")
    a("")
    a('/log info "mikromon provisioning done"')
    return "\n".join(L)


_REVEAL_JS = ("<script>function mmReveal(b,id){var i=document.getElementById(id);"
              "if(i.type==='password'){i.type='text';b.textContent='Hide';}"
              "else{i.type='password';b.textContent='Show';}}</script>")


def _plain_field(lbl, val):
    return (f'<div class="f"><label class="f">{esc(lbl)}</label>'
            f'<input readonly value="{esc(val or "")}" onclick="this.select()" '
            f'style="width:100%;font-family:ui-monospace,monospace"></div>')


def _secret_field(lbl, val, fid):
    """A read-only credential field that is masked until you click Show."""
    return (f'<div class="f"><label class="f">{esc(lbl)}</label>'
            f'<div style="display:flex;gap:6px">'
            f'<input id="{fid}" type="password" readonly value="{esc(val or "")}" '
            f'onclick="this.select()" '
            f'style="flex:1;font-family:ui-monospace,monospace">'
            f'<button type="button" class="btn ghost" '
            f'onclick="mmReveal(this,\'{fid}\')">Show</button></div></div>')


def _provision_actions(provisioned: bool, online: bool) -> str:
    """The two provisioning buttons, worded and guarded for the state the
    router is actually in.

    On a router that already works these are destructive: both mint a new
    password and a new tunnel key and store them immediately, so a press that
    is not followed through leaves the router unable to connect. That was
    invisible -- the consequence was one clause at the end of a grey paragraph
    BELOW the buttons -- and people pressed Generate to look at the script and
    broke working sites. The wording avoids RouterOS vocabulary entirely,
    because the person clicking it may never have opened Winbox.
    """
    if not provisioned:
        return (
            '<div class="actions" style="margin-top:12px">'
            '<button class="btn" type="submit" name="auto" value="1">'
            'Set up automatically</button> '
            '<button class="btn ghost" type="submit" name="auto" value="0">'
            'Give me a script to paste</button></div>')

    ask = (("This router is working right now. " if online else "")
           + "Setting it up again gives it a NEW password and a NEW tunnel "
             "key. It will STOP connecting until the new setup has finished "
             "on the router itself. Only do this if it is not connecting and "
             "you are fixing it. Continue?")
    js = f' onclick="{confirm_attr(ask)}"'
    return (
        '<div class="actions" style="margin-top:12px">'
        '<button class="btn ghost" type="submit" name="auto" value="1"'
        + js + '>Set it up again</button> '
        '<button class="btn ghost" type="submit" name="auto" value="0"'
        + js + '>Give me a new script</button></div>'
        '<p class="muted" style="font-size:12px;margin:8px 0 0">'
        'A router that is already connecting does not need anything on this '
        'page.</p>')


def _render_device_provision(name, user, raw, csrf, *, hub_ip="", script=None,
                             creds=None, msg="", error="", provisioned=False,
                             online=False, login="", shared=False,
                             fetch_url="", fetch_insecure=False) -> str:
    tabbar = _device_tabbar(name, "provision", True, csrf)
    q = quote(name)
    banner = (f'<div class="box" style="border-left:4px solid #16a34a">{esc(msg)}'
              f'</div>' if msg else "")
    err = (f'<div class="box" style="border-left:4px solid #dc2626">{esc(error)}'
           f'</div>' if error else "")
    pwuser = (login or (raw or {}).get("push_username")
              or (raw or {}).get("username") or "mkmonitor")
    # This page reads completely differently depending on whether the router
    # has been set up, and it used to look identical either way. Both buttons
    # mint a NEW password and a NEW tunnel key and store them at once -- right
    # for a new router, a way to break a working one. Reported live: people
    # pressed Generate to have a LOOK at the script, and the site stopped
    # connecting, because nothing said that looking and changing were the same
    # act.
    if not provisioned:
        intro = ('<div class="box" style="border-left:4px solid var(--accent)">'
                 '<h2 style="margin-top:0">This router is not set up yet</h2>'
                 '<p style="margin-bottom:0">Use one of the buttons below, '
                 'once. They create a login for ' + esc(_BRAND) + ', switch on '
                 'the connection it uses, and link the router back to this '
                 'server privately &mdash; so you never need a fixed address '
                 'or anything opened up at the site. Nothing here can harm a '
                 'router that is not set up yet.</p></div>')
    else:
        _state = ("connected and being monitored right now" if online
                  else "set up already, but not reachable at the moment")
        _tone = "var(--success)" if online else "var(--warning)"
        intro = ('<div class="box" style="border-left:4px solid ' + _tone + '">'
                 '<h2 style="margin-top:0">This router is already set up</h2>'
                 '<p>It is <b>' + _state + '</b>. You should not need this '
                 'page again unless it has stopped connecting.</p>'
                 + ('<p style="margin-bottom:0"><b>Both buttons below give '
                    'your login on it a brand-new password</b>, saved here '
                    'straight away; its connection is not touched. Until the '
                    'new setup finishes on the router, your old password is '
                    'the one it knows.</p></div>' if shared else
                    '<p style="margin-bottom:0"><b>Both buttons below give it a '
                    'brand-new password and a brand-new key</b>, saved here '
                    'straight away. The router keeps its old ones until the new '
                    'setup actually finishes on it &mdash; so pressing a button '
                    'and not seeing it through is what stops a router '
                    'connecting.</p></div>'))
    if shared:
        intro += ('<div class="box" style="border-left:4px solid var(--accent)">'
                  '<h2 style="margin-top:0">This router is shared with another '
                  'account</h2><p style="margin-bottom:0">It was already '
                  'connected to ' + esc(_BRAND) + ' through another account '
                  'when you added it, so it uses that connection. You have '
                  'your own login on it (<code>' + esc(pwuser) + '</code>); '
                  'the connection itself is theirs, so setting this up again '
                  'only re-creates your login. Neither account can remove the '
                  "other's. If they remove the router from their account, "
                  'the connection passes to yours.</p></div>')
    form = (
        f'<div class="box"><h2>Generate provisioning script</h2>'
        f'<form method="POST" action="/device/provision">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{esc(name)}">'
        f'<div class="fields">'
        f'<input type="hidden" name="pwuser" value="{esc(pwuser)}">'
        f'<div class="f"><label class="f">Username <span class="muted">'
        f'(the {esc(_BRAND)} management login)</span></label>'
        f'<div class="muted" style="padding:7px 0"><code>{esc(pwuser)}</code> '
        f'<span style="font-size:11px">— fixed, not editable</span></div></div>'
        f'<div class="f"><label class="f">Dial-home tunnel</label>'
        f'<select name="transport">'
        f'<option value="wg" selected>WireGuard (RouterOS 7.1+)</option>'
        f'<option value="">None (just user + API)</option></select></div>'
        f'<div class="f"><label class="f">Hub address (this server\'s IP)</label>'
        f'<input type="hidden" name="hub" value="{esc(hub_ip)}">'
        f'<div class="muted" style="padding:7px 0">'
        f'<code>{esc(hub_ip) or "(auto-detected)"}</code> '
        f'<span style="font-size:11px">— set by the server, not editable</span>'
        f'</div></div>'
        f'<div class="f full"><div class="chkrow">'
        f'<label class="chk"><input type="checkbox" '
        f'name="enable_api" value="1" class="switch" checked> Enable the API '
        f'service (needed for {esc(_BRAND)} to connect over the API)</label>'
        f'<label class="chk"><input type="checkbox" '
        f'name="lock_api" value="1" class="switch" checked> Lock the API to the '
        f'VPN tunnel (no public exposure — WireGuard encrypts it, so no API-SSL '
        f'needed; needs the tunnel above)</label>'
        f'</div></div>'
        f'</div>'
        + _provision_actions(provisioned, online)
        + f'</form>'
        f'<p class="muted"><b>Set up automatically</b> connects to the router over its API (using the Host and login from the Devices page) and '
        f'does the whole thing itself &mdash; no terminal, nothing to paste. Use it when you can reach the router now, for example on its own '
        f'LAN with its default login. <b>Give me a script to paste</b> is for when you cannot reach it directly: you copy the script into the '
        f'router&rsquo;s terminal yourself.</p></div>')
    out = ""
    c = creds or {}
    if script is not None or c.get("applied"):
        ip = c.get("ip", "")
        if ip and c.get("reg_ok"):
            srv = (f'<p class="ok">✓ Registered as a WireGuard peer on this server '
                   f'— the router connects to <code>{esc(c.get("hub", ""))}</code> '
                   f'and gets tunnel IP <code>{esc(ip)}</code>. The device Host was '
                   f'set to <code>{esc(ip)}</code>.</p>')
        elif c.get("no_hub_key"):
            srv = ('<p style="color:#b91c1c">⚠ The WireGuard hub isn\'t set up on '
                   'this server yet (no hub key). Run <code>sudo bash '
                   'deploy/install.sh</code> on the server, then re-run.</p>')
        elif ip:
            srv = (f'<p style="color:#b91c1c">⚠ Could not write the hub peers file '
                   f'(<code>{esc(c.get("peers_path", ""))}</code>: '
                   f'{esc(c.get("reg_err", ""))}). Add this peer on the server:</p>'
                   f'<pre style="{_PRE}">[Peer]\n# {esc(name)}\nPublicKey = '
                   f'{esc(c.get("pubkey", ""))}\nAllowedIPs = {esc(ip)}/32</pre>')
        else:
            srv = ""
        if c.get("applied"):
            head = ('<h2>Provisioned over the API ✓</h2>'
                    f'<p class="muted">{esc(_BRAND)} connected to the router and applied '
                    'everything — nothing to paste. The saved login is below.</p>')
            body = srv
        else:
            head = ('<h2>Provisioning script — paste into the new router</h2>'
                    '<p class="muted">Open the router in WinBox/WebFig → <b>New '
                    'Terminal</b>, paste this, press Enter.</p>')
            full = f'<pre style="{_PRE}">{esc(script)}</pre>'
            if fetch_url:
                full = _prov_link.copy_block(fetch_url, full, fetch_insecure)
            body = f'{full}{srv}'
        out = (f'<div class="box" style="border-left:4px solid #16a34a">{head}{body}'
               f'<div class="fields">'
               f'{_secret_field("Username", c.get("user", ""), "su")}'
               f'{_secret_field("Password", c.get("pwd", ""), "sp")}'
               f'</div></div>')
    inner = (f'<div class="wrap" style="max-width:1100px">'
             f'<h1>{esc(name)} &middot; Provision &amp; connect</h1>{tabbar}{intro}'
             f'{banner}{err}{form}{out}'
             f'<p><a href="/device?name={q}">&larr; overview</a></p></div>'
             f'{_REVEAL_JS}')
    return _page(name + " · Provision", _header(user, "/dashboard") + inner)


def _fmt_backup_date(bname, ctime) -> str:
    """A human-friendly created date. mikromon backups embed a YYYYMMDD-HHMMSS
    stamp in the name (reliable, server-time), so prefer that; otherwise fall
    back to the router's own creation-time (which depends on the router clock)."""
    m = re.search(r"(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})", bname or "")
    if m:
        y, mo, d, hh, mm, _ss = m.groups()
        return f"{y}-{mo}-{d} {hh}:{mm}"
    return str(ctime or "—")


def _flash_line(flash: dict) -> str:
    """Free flash, and how many of the dashboard's backups this router
    keeps -- the two numbers that explain a full router."""
    if not flash:
        return ""
    from .push.runner import FLASH_RESERVE_BYTES, _human
    free, total, keep = flash["free"], flash["total"], flash["keep"]
    # Red near the point where a change would be refused for want of room,
    # not merely below a percentage: 1.5 MB free is normal on a 16 MB router.
    low = 0 <= free < 2 * FLASH_RESERVE_BYTES + 256 * 1024
    color = "#dc2626" if low else "var(--text-muted)"
    return (f'<p style="margin:0 0 10px;font-size:13px;color:{color}">'
            f'Flash: <b>{_human(max(free, 0))}</b> free of {_human(total)}. '
            f'The dashboard keeps its newest {keep} automatic backups here '
            f'and deletes older ones before saving a new one'
            + (", fewer if the flash needs the room" if keep < 10 else "")
            + '. It never deletes a file it did not make.</p>')


def _space_accounting_html(acc: dict) -> str:
    """"Where the space goes": used, in files, in packages, and what is left
    over -- the line that matters when the files do not add up."""
    if not acc:
        return ""
    from .push.runner import _human
    pk = acc.get("packages") or []
    lines = [f'<li>Files: <b>{_human(acc["in_files"])}</b></li>']
    if acc.get("in_packages"):
        lines.append(
            f'<li>RouterOS and its packages: <b>{_human(acc["in_packages"])}'
            f'</b> <span class="muted" style="font-size:12px">('
            + ", ".join(f'{esc(p["name"])} {_human(p["size"])}'
                        + (" — disabled" if p.get("disabled") else "")
                        for p in pk)
            + ')</span></li>')
    if acc.get("bad_blocks"):
        lines.append(f'<li>Lost to bad blocks (worn-out flash): <b>about '
                     f'{_human(acc["bad_blocks"])}</b></li>')
    elsewhere = int(acc.get("elsewhere") or 0)
    lines.append(f'<li>Not in any file: <b>{_human(elsewhere)}</b></li>')
    # Worth explaining only when it is a real share of the flash.
    big_gap = elsewhere > max(5 * 1024 * 1024, acc["total"] // 10)
    why = ""
    if big_gap:
        why = ('<p style="font-size:13px;margin:6px 0 0">That space is used '
               'outside the router\'s file list, so no file here explains it. '
               + ("" if acc.get("in_packages") else
                  "RouterOS itself and its packages take a few tens of MB of "
                  "it. ")
               + 'The rest is usually its settings, certificate revocation '
               'lists kept on the flash, or flash lost to bad blocks. Space '
               'held by a file that was deleted while still in use only comes '
               'back after a reboot.</p>')
    found = "".join(f'<li>{esc(f)}</li>' for f in acc.get("findings") or [])
    return (f'<div style="border:1px solid var(--border);border-radius:8px;'
            f'padding:10px 14px;margin:0 0 12px">'
            f'<b>Where the space goes</b> '
            f'<span class="muted" style="font-size:13px">'
            f'{_human(acc["used"])} used of {_human(acc["total"])}, '
            f'{_human(acc["free"])} free</span>'
            f'<ul style="margin:6px 0 0;padding-left:20px;font-size:13.5px">'
            f'{"".join(lines)}</ul>{why}'
            + (f'<p style="font-size:13px;margin:8px 0 2px"><b>Found on this '
               f'router:</b></p><ul style="margin:0;padding-left:20px;'
               f'font-size:13px">{found}</ul>' if found else "")
            + '</div>')


def _space_box(name, csrf, space=None, scan_error="") -> str:
    """"Free up space": what is using the router's storage, and deleting
    what the dashboard made itself. It never deletes anything else -- those
    files are listed, with what they probably are, for removing in Winbox."""
    from .push.runner import _human
    q = quote(name)
    head = (f'<div class="box" id="space"><h2>Free up space</h2>')
    scan_btn = (f'<a class="btn ghost" href="/device?name={q}&tab=backups'
                f'&scan=1#space">Check for space to free</a>')
    if space is None:
        return (head + f'<p class="muted" style="margin-top:0">Lists what is '
                f'using the router\'s storage. The dashboard can delete the '
                f'files it made itself; anything else is shown so you can '
                f'remove it in Winbox. It never deletes a file it did not '
                f'make.</p>'
                + (f'<p style="color:var(--danger-text)">{esc(scan_error)}</p>'
                   if scan_error else "")
                + f'<div class="actions">{scan_btn}</div></div>')

    def size(n):
        return _human(n) if n >= 0 else "?"

    rows = ""
    for it in space.get("ours") or []:
        box = (f'<input type="checkbox" name="file" value="{esc(it["name"])}"'
               f'{" checked" if it["tick"] else ""}'
               f'{" disabled" if it["locked"] else ""} '
               f'aria-label="Delete {esc(it["name"])}">')
        rows += (f'<tr><td>{box}</td><td><b>{esc(it["name"])}</b>'
                 + (f'<div class="muted" style="font-size:12px">'
                    f'{esc(it["note"])}</div>' if it["note"] else "")
                 + f'</td><td class="muted">{size(it["size"])}</td>'
                 f'<td class="muted">'
                 f'{esc(_fmt_backup_date(it["name"], it.get("time")))}</td>'
                 f'</tr>')
    if rows:
        ours = (f'<h3 style="margin:14px 0 6px">Made by the dashboard</h3>'
                f'<form method="POST" action="/device/backup" '
                f'onsubmit="{confirm_attr("Delete the ticked files from the router? This cannot be undone.")}">'
                f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                f'<input type="hidden" name="device" value="{esc(name)}">'
                f'<input type="hidden" name="backup_action" value="cleanup">'
                f'<table><tr><th style="width:34px"></th><th>File</th>'
                f'<th>Size</th><th>Created</th></tr>{rows}</table>'
                f'<div class="actions" style="margin-top:10px">'
                f'<button class="btn red" type="submit">Delete selected</button>'
                f'</div></form>')
    else:
        ours = ('<p class="muted">The dashboard has no files of its own on this '
                'router to delete.</p>')
    orows = "".join(
        f'<tr><td>{esc(o["name"])}'
        + (f' <span class="muted" style="font-size:12px">'
           f'({int(o.get("files") or 0):,} files)</span>'
           if o.get("folder") else "")
        + f'</td><td class="muted">{size(o["size"])}</td>'
        f'<td class="muted" style="font-size:12.5px">{esc(o["what"])}</td></tr>'
        for o in space.get("others") or [])
    more = (int(space.get("others_groups") or 0)
            - len(space.get("others") or []))
    others = (
        f'<h3 style="margin:18px 0 6px">Not made by the dashboard</h3>'
        f'<p class="muted" style="margin:0 0 8px;font-size:13px">'
        f'{size(int(space.get("others_total") or 0))} in '
        f'{int(space.get("others_count") or 0)} file(s). The dashboard never '
        f'deletes these: remove what you do not need in Winbox → Files.</p>'
        f'<table><tr><th>File</th><th>Size</th><th>What it is</th></tr>'
        f'{orows}</table>'
        + (f'<p class="muted" style="font-size:12.5px">…and {more} smaller '
           f'one(s).</p>' if more > 0 else "")
    ) if orows else ""
    logs = space.get("disk_logging") or []
    tip = (f'<p style="font-size:13px;margin:12px 0 0"><b>Logging writes to '
           f'disk</b> on this router (action: {esc(", ".join(logs))}), so log '
           f'files keep refilling it. In a terminal, <code>/system logging set '
           f'[find action={esc(logs[0])}] action=memory</code> keeps them in '
           f'memory instead.</p>' if logs else "")
    # (The free-space line is in the box just above; not repeated here.)
    return (head + _space_accounting_html(space.get("accounting") or {})
            + ours + others + tip
            + f'<div class="actions" style="margin-top:12px">'
            f'<a class="btn ghost" href="/device?name={q}&tab=backups&scan=1'
            f'#space">Check again</a></div></div>')


def _backup_download_href(name, file) -> str:
    return (f'/device/backup/download?device={quote(name)}'
            f'&file={quote(file)}')


def _render_device_backups(name, user, facts, csrf, *, backups=None,
                           error="", msg="", dry_plan=None, flash=None,
                           error_title="", space=None, scan_error="",
                           made="") -> str:
    """The Backups tab — wired to the real config-push engine (admin-only).

    `error_title` set means the router was reached and refused the action
    (a full flash, say); unset, the error is that it could not be reached.

    `made` is the backup just created: the banner offers to download it
    there and then, since a copy that only lives on the router goes with
    the router.
    """
    from .push.runner import _bytes, _human, made_by_dashboard
    tabbar = _device_tabbar(name, "backups", True, csrf)
    q = quote(name)
    just_made = next((b["name"] for b in (backups or [])
                      if made and (b["name"] == made
                                   or b["name"].endswith("/" + made))), "")
    banner = (f'<div class="box" style="border-left:4px solid #16a34a;'
              f'display:flex;align-items:center;justify-content:space-between;'
              f'gap:12px;flex-wrap:wrap"><span>{esc(msg)}'
              + (' Download a copy to keep somewhere other than the router.'
                 if just_made else "")
              + '</span>'
              + (f'<a class="btn" href="{esc(_backup_download_href(name, just_made))}">'
                 f'Download it</a>' if just_made else "")
              + '</div>' if msg else "")
    unreachable = bool(error) and not error_title
    if error_title and error:
        err = (f'<div class="box" style="border-left:4px solid #dc2626">'
               f'<b>{esc(error_title)}</b> {esc(error)}</div>')
    else:
        err = (f'<div class="box" style="border-left:4px solid #dc2626">'
               f'<b>Could not reach the router:</b> {esc(error)}<br>'
               f'<span class="muted">Check the host, that the API service is '
               f'enabled, and the read-write push user/password on the Devices '
               f'page.</span></div>' if error else "")

    if dry_plan is not None:
        # Step 2: show the dry-run plan and a confirm button.
        resolved = next((o.params.get("name", "") for o in dry_plan.ops
                         if o.action == "run"), "")
        action = (f'<div class="box"><h2>Dry run — nothing has been written yet</h2>'
                  f'<pre style="background:var(--surface-2);color:var(--text);border:1px solid var(--border);padding:12px;border-radius:8px;'
                  f'white-space:pre-wrap">{esc(dry_plan.diff_text())}</pre>'
                  f'<form method="POST" action="/device/backup" class="actions">'
                  f'<input type="hidden" name="csrf" value="{csrf}">'
                  f'<input type="hidden" name="device" value="{esc(name)}">'
                  f'<input type="hidden" name="bkname" value="{esc(resolved)}">'
                  f'<input type="hidden" name="apply" value="1">'
                  f'<button class="btn" type="submit">Confirm &amp; create on the '
                  f'router</button>'
                  f'<a class="btn ghost" href="/device?name={q}&tab=backups">Cancel'
                  f'</a></form></div>')
    else:
        # Step 1: list existing backups + a create form (which previews first).
        def _bk_btn(bname, action, label, cls, confirm):
            return (f'<form method="POST" action="/device/backup" class="inline" '
                    f'onsubmit="{confirm_attr(confirm)}">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    f'<input type="hidden" name="device" value="{esc(name)}">'
                    f'<input type="hidden" name="bkname" value="{esc(bname)}">'
                    f'<input type="hidden" name="backup_action" value="{action}">'
                    f'<button class="btn {cls}" type="submit">{label}</button>'
                    f'</form>')
        rows = ""
        for b in (backups or []):
            bn = b["name"]
            # Download for every backup, whoever made it: a copy off the
            # router is the one that survives the router.
            acts = (f'<a class="btn ghost" '
                    f'href="{esc(_backup_download_href(name, bn))}">Download'
                    f'</a> ')
            # Restore is for .backup files only (an .rsc is imported, not
            # loaded). Delete only on the dashboard's own files: anything
            # else was put on the router some other way, and is not ours.
            acts += (_bk_btn(bn, "restore", "Restore", "",
                             f"Restore {bn}? This REBOOTS the router and "
                             f"replaces its config with this snapshot.")
                     if bn.endswith(".backup") else "")
            acts += (" " + _bk_btn(bn, "delete", "Delete", "ghost",
                                   f"Delete {bn} from the router?")
                     if made_by_dashboard(bn) else
                     ' <span class="muted" style="font-size:12px">Not made by '
                     'the dashboard</span>')
            size = _bytes(b.get("size"))
            rows += (f'<tr><td><b>{esc(bn)}</b></td>'
                     f'<td class="muted">'
                     f'{esc(_human(size) if size >= 0 else str(b.get("size", "")))}'
                     f'</td>'
                     f'<td class="muted">'
                     f'{esc(_fmt_backup_date(bn, b.get("time")))}</td>'
                     f'<td>{acts}</td></tr>')
        if not rows and not unreachable:
            rows = '<tr><td colspan="4" class="muted">No backup files on the router yet.</td></tr>'
        table = (f'<div class="box"><h2>Restore points on the router'
                 f'{_help_dot("backups", "Backups")}</h2>'
                 f'{_flash_line(flash or {})}'
                 f'<p class="muted" style="margin:4px 0 10px">Download keeps '
                 f'a copy somewhere other than the router. A backup holds '
                 f'the router\'s whole configuration, passwords and keys '
                 f'included, so keep it somewhere safe.</p>'
                 f'<table><tr><th>File</th><th>Size</th><th>Created</th>'
                 f'<th>Actions</th></tr>{rows}</table></div>'
                 ) if not unreachable else ""
        create = (f'<div class="box"><h2>Create a backup</h2>'
                  f'<p class="muted">Creates a <code>.backup</code> file on the '
                  f'router named <code>mikromon-&lt;label&gt;-&lt;date&gt;-'
                  f'&lt;time&gt;</code> — a safe, additive write. You will see '
                  f'a dry-run preview before anything is applied.</p>'
                  f'<form method="POST" action="/device/backup" class="actions">'
                  f'<input type="hidden" name="csrf" value="{csrf}">'
                  f'<input type="hidden" name="device" value="{esc(name)}">'
                  f'<input name="bkname" aria-label="Backup label (optional)" placeholder="label (optional)">'
                  f'<button class="btn" type="submit">Preview backup (dry-run)'
                  f'</button></form></div>')
        action = (table
                  + (_space_box(name, csrf, space, scan_error)
                     if not unreachable else "")
                  + create)

    inner = (f'<div class="wrap" style="max-width:1100px">'
             f'<h1>{esc(name)} &middot; Backups</h1>{tabbar}'
             f'{_facts_strip(facts)}{banner}{err}{action}'
             f'<p><a href="/device?name={q}">&larr; overview</a></p></div>')
    return _page(name + " · Backups", _header(user, "/dashboard") + inner)


# ---- generic feature tabs (SD-WAN / Security / DNS / QoS / …) ----------
_FEATURE_JS = """
<script>
 function pushAddRow(name){
   var t=document.getElementById('tmpl-'+name);
   var host=document.querySelector('#rows-'+name+' tbody')
            || document.getElementById('rows-'+name);
   host.appendChild(t.content.cloneNode(true));
 }
 // Move a table row up (dir<0) or down (dir>0). The form submits its inputs in
 // DOM order, so reordering rows here changes the saved priority order.
 function pushMoveRow(btn, dir){
   var tr=btn.closest('tr'), p=tr.parentNode;
   if(dir<0){ var prev=tr.previousElementSibling; if(prev) p.insertBefore(tr,prev); }
   else { var next=tr.nextElementSibling; if(next) p.insertBefore(next,tr); }
 }
 // Drag-and-drop reordering via the ⠿ handle. Delegated so dynamically-added
 // rows work too. Reordering the rows reorders the submitted inputs = priority.
 function mmInitDrag(){
   document.querySelectorAll('table.rowtbl tbody').forEach(function(tb){
     if(tb._dnd) return; tb._dnd=1;
     tb.addEventListener('dragstart', function(e){
       var h=e.target.closest('.draghandle'); if(!h) return;
       tb._drag=h.closest('tr'); if(tb._drag) tb._drag.style.opacity='0.4';
     });
     tb.addEventListener('dragend', function(){
       if(tb._drag){ tb._drag.style.opacity=''; tb._drag=null; }
     });
     tb.addEventListener('dragover', function(e){
       if(!tb._drag) return; e.preventDefault();
       var tr=e.target.closest('tr'); if(!tr || tr===tb._drag) return;
       var r=tr.getBoundingClientRect();
       tb.insertBefore(tb._drag,
         (e.clientY-r.top)/r.height > 0.5 ? tr.nextElementSibling : tr);
     });
   });
 }
 // Toggles sharing a data-exclusive group are one choice, like radio buttons:
 // switching one ON turns the others in the same group OFF, and the one that
 // is on stays on -- it is changed by switching another on (e.g. one DNS
 // provider at a time). One carrying data-mm-ask asks first: Cancel leaves
 // every switch as it was, OK sends its data-mm-ask-send field as 1.
 // Registered before mmInstantToggles, so this runs first and can stop the
 // instant submit.
 function mmExclusive(){
   document.querySelectorAll('input[data-exclusive]').forEach(function(cb){
     if(cb._excl) return; cb._excl=1;
     cb.addEventListener('change', function(ev){
       if(!cb.checked){ cb.checked=true; ev.stopImmediatePropagation(); return; }
       var ask=cb.getAttribute('data-mm-ask');
       if(ask && !confirm(ask)){
         cb.checked=false; ev.stopImmediatePropagation(); return;
       }
       var send=cb.getAttribute('data-mm-ask-send');
       if(ask && send && cb.form){
         var h=document.createElement('input');
         h.type='hidden'; h.name=send; h.value='1'; cb.form.appendChild(h);
       }
       var g=cb.getAttribute('data-exclusive');
       document.querySelectorAll('input[data-exclusive="'+g+'"]').forEach(
         function(o){ if(o!==cb) o.checked=false; });
     });
   });
 }
 document.addEventListener('DOMContentLoaded', mmInitDrag);
 document.addEventListener('DOMContentLoaded', mmExclusive);
 /* A switch applies itself. Flipping one submits its form with apply=1 and
    safe_revert=1 -- so the change goes to the router immediately, but a
    backup is taken first and the router restores itself if the change cuts
    it off. Preview is left as the "just show me" button.
    The whole form is submitted, not just the switch, because the plan is
    built from the tab's full state: sending one field alone would ask the
    engine to reconcile against values it cannot see. */
 function mmInstantToggles(){
   document.querySelectorAll('input.switch[data-mm-instant]').forEach(
     function(sw){
       sw.addEventListener('change', function(){
         var f = sw.closest('form');
         if (!f || !f.dataset.mmInstantForm) return;
         if (!f.querySelector('input[name=apply]')){
           ['apply','safe_revert','instant'].forEach(function(n){
             var h=document.createElement('input');
             h.type='hidden'; h.name=n; h.value='1'; f.appendChild(h);
           });
         }
         /* Say what is happening where they are looking, since the reply
            comes back as a whole new page a few seconds later. */
         var lbl = sw.closest('label');
         if (lbl){
           var s=document.createElement('span');
           s.style.cssText='margin-left:8px;font-size:12px;opacity:.75';
           s.textContent = (sw.checked ? 'turning on' : 'turning off')
                         + '… please wait';
           lbl.appendChild(s);
         }
         /* Tell the shared busy handler a switch started this, so it dims
            the form but does not relabel a button -- the switch has already
            said what is happening, and the button it would pick is Preview,
            which is not what is running.
            Note what is NOT here: disabling anything. A disabled control is
            not submitted, and these switches carry the values being sent.
            Disabling them posted a form with none ticked, which the engine
            read as "turn all of them off". */
         f.dataset.mmToggleBusy = '1';
         if (f.requestSubmit) f.requestSubmit(); else f.submit();
       });
     });
 }
 document.addEventListener('DOMContentLoaded', mmInstantToggles);
</script>"""


def _field_html(desc) -> str:
    t = desc.get("type")
    label = desc.get("label", "")
    hint = (f'<div class="muted" style="margin-top:3px">{desc["hint"]}</div>'
            if desc.get("hint") else "")
    if t == "hidden":
        return f'<input type="hidden" name="{desc["name"]}" value="{esc(desc.get("value",""))}">'
    if t == "toggle":
        ck = " checked" if desc.get("on") else ""
        d = (f'<div class="muted">{esc(desc["desc"])}</div>'
             if desc.get("desc") else "")
        # toggles sharing an "exclusive" group act like radios (only one on) — JS
        # mmExclusive() turns the others off when one is switched on.
        excl = (f' data-exclusive="{esc(desc["exclusive"])}"'
                if desc.get("exclusive") else "")
        # One that asks before it does anything (mmExclusive puts the
        # question): "ask_send" is the field OK sends as 1, so the server can
        # tell the reader said yes.
        ask = (f' data-mm-ask="{esc(desc["ask"])}"'
               f' data-mm-ask-send="{esc(desc.get("ask_send", ""))}"'
               if desc.get("ask") else "")
        # A switch that moves but changes nothing until a second button is
        # pressed is telling the same lie the Provision button told: it looks
        # like the act, and is not. Flipping one applies it there and then.
        # Features opt out (see _INSTANT_TOGGLE_OFF) only where instant is
        # genuinely wrong -- installing RouterOS reboots the router.
        inst = "" if desc.get("no_instant") else ' data-mm-instant="1"'
        return (f'<div class="f"><label class="chk"><input type="checkbox" '
                f'class="switch" name="{desc["name"]}" '
                f'value="{esc(desc["value"])}"{ck}{excl}{ask}{inst}> '
                f'<b>{esc(label)}</b></label>{d}</div>')
    if t == "check":
        # A plain tick box, sent with the form -- unlike "toggle", which
        # applies itself the moment it is flipped.
        ck = " checked" if desc.get("on") else ""
        return (f'<div class="f full"><label class="chk"><input '
                f'type="checkbox" name="{desc["name"]}" value="1"{ck}> '
                f'<b>{esc(label)}</b></label>{hint}</div>')
    if t == "text":
        return (f'<div class="f"><label class="f">{esc(label)}</label>'
                f'<input name="{desc["name"]}" value="{esc(desc.get("value",""))}" '
                f'placeholder="{esc(desc.get("placeholder",""))}" '
                f'style="width:100%">{hint}</div>')
    if t == "secret":
        # Never pre-filled: a key or password typed here goes to the router
        # and is not written back into any page.
        return (f'<div class="f"><label class="f">{esc(label)}</label>'
                f'<input type="password" name="{desc["name"]}" value="" '
                f'autocomplete="new-password" '
                f'placeholder="{esc(desc.get("placeholder",""))}" '
                f'style="width:100%">{hint}</div>')
    if t == "textarea":
        return (f'<div class="f full"><label class="f">{esc(label)}</label>'
                f'<textarea name="{desc["name"]}" rows="4" style="width:100%">'
                f'{esc(desc.get("value",""))}</textarea>{hint}</div>')
    if t == "select":
        opts = "".join(
            f'<option value="{esc(v)}"{" selected" if v == desc.get("value") else ""}>'
            f'{esc(lbl)}</option>' for v, lbl in desc["options"])
        return (f'<div class="f"><label class="f">{esc(label)}</label>'
                f'<select name="{desc["name"]}">{opts}</select>{hint}</div>')
    if t == "time":
        return (f'<div class="f"><label class="f">{esc(label)}</label>'
                f'<input type="time" name="{desc["name"]}" '
                f'value="{esc(desc.get("value",""))}">{hint}</div>')
    if t == "static":
        return (f'<div class="f full"><label class="f">{esc(label)}</label>'
                f'<div>{esc(desc.get("value",""))}</div>{hint}</div>')
    if t == "order":
        return _nat.render_order_field(desc)
    if t == "rows":
        cols = desc["cols"]
        name = desc["name"]
        can_add = desc.get("can_add", True)
        ths = "".join(f"<th>{esc(lbl)}</th>" for _c, lbl, _ph in cols) + "<th><span class='sr-only'>Actions</span></th>"

        def row_html(r):
            tds = "".join(
                f'<td><input name="{name}__{c}" placeholder="{esc(ph)}" '
                f'value="{esc((r or {}).get(c, ""))}" style="width:100%"></td>'
                for c, _lbl, ph in cols)
            return (f'<tr>{tds}<td><button type="button" class="btn ghost" '
                    f'title="remove row" onclick="this.closest(\'tr\').remove()">'
                    f'&times;</button></td></tr>')
        # A blank trailing row (typed into directly) is how you add an entry
        # without the button — only relevant when adding is allowed at all.
        body = "".join(row_html(r) for r in desc.get("rows", []))
        if can_add:
            body += row_html({})
        add_btn = (f'<button type="button" class="btn ghost" '
                   f'onclick="pushAddRow(\'{name}\')" style="margin-top:6px">'
                   f'+ Add row</button>' if can_add else "")
        template = (f'<template id="tmpl-{name}">{row_html({})}</template>'
                   if can_add else "")
        return (f'<div class="f full"><label class="f">{esc(label)}</label>'
                f'<table class="rowtbl" id="rows-{name}"><thead><tr>{ths}</tr>'
                f'</thead><tbody>{body}</tbody></table>'
                f'{add_btn}{hint}{template}</div>')
    if t == "heading":
        sub = (f'<div class="muted" style="margin-top:4px;font-size:12px">'
               f'{esc(desc["hint"])}</div>') if desc.get("hint") else ""
        return (f'<div class="f full" style="margin-top:18px;padding-top:14px;'
                f'border-top:1px solid var(--border)">'
                f'<b style="font-size:13px;color:var(--text)">{esc(label)}</b>'
                f'{sub}</div>')
    if t == "sortable":
        name = desc["name"]
        items = desc.get("items", [])

        def sort_row(item):
            return (
                f'<tr>'
                f'<td style="width:1px"><span class="draghandle" draggable="true" '
                f'title="drag to reorder" style="cursor:grab;padding:0 8px">&#9776;</span></td>'
                f'<td style="width:1px;white-space:nowrap">'
                f'<button type="button" class="btn ghost" title="move up (higher priority)" '
                f'onclick="pushMoveRow(this,-1)">&uarr;</button>'
                f'<button type="button" class="btn ghost" title="move down" '
                f'onclick="pushMoveRow(this,1)">&darr;</button></td>'
                f'<td style="padding:5px 8px">{esc(item["label"])}</td>'
                f'<td style="display:none">'
                f'<input type="hidden" name="{esc(name)}" value="{esc(item["id"])}"></td>'
                f'</tr>')

        body = "".join(sort_row(item) for item in items)
        empty = ('<tr><td colspan="4" class="muted" style="padding:8px">'
                 'No WAN clients found on this router.</td></tr>') if not items else ""
        return (f'<div class="f full"><label class="f">{esc(label)}</label>'
                f'<table class="rowtbl" id="sortable-{esc(name)}">'
                f'<tbody>{body}{empty}</tbody></table>{hint}</div>')
    if t == "list":
        # Read-only status rows — same look as "sortable" minus the drag
        # handle/move buttons/hidden inputs, since nothing here is a form
        # control that gets submitted. Priority/distance is set on the WAN
        # tab; this just reports what's currently live on the router.
        items = desc.get("items", [])
        body = "".join(
            f'<tr><td style="padding:5px 8px">{esc(item["label"])}</td></tr>'
            for item in items)
        empty = ('<tr><td class="muted" style="padding:8px">'
                 'No WAN clients found on this router.</td></tr>') if not items else ""
        return (f'<div class="f full"><label class="f">{esc(label)}</label>'
                f'<table class="rowtbl"><tbody>{body}{empty}</tbody></table>{hint}</div>')
    return ""


def _hidden_from_multi(multi, skip=("csrf", "apply"), *, device="",
                      feature="") -> str:
    """Re-emit a submitted form as hidden inputs, for the Apply that follows
    a preview.

    `device` and `feature` are passed in rather than trusted to be present in
    `multi`, because they decide WHICH router and WHICH change the Apply acts
    on, and a preview built by any other code path may not have carried them.
    One did not, and its Apply button posted a confirmed change with no target
    at all -- the router could not even be named in the refusal.
    """
    out = []
    seen = set()
    for k, vals in multi.items():
        if k in skip:
            continue
        seen.add(k)
        for v in vals:
            out.append(f'<input type="hidden" name="{esc(k)}" value="{esc(v)}">')
    for k, v in (("device", device), ("feature", feature)):
        if v and k not in seen:
            out.append(f'<input type="hidden" name="{esc(k)}" value="{esc(v)}">')
    return "".join(out)


def _log_status_badge(status) -> str:
    cls = {"ok": "ok", "error": "crit", "preview": "warn",
           "rolled-back": "warn"}.get(status, "warn")
    return f'<span class="badge {cls}">{esc(status)}</span>'


def _recent_log_box(recent, device=None) -> str:
    if not recent:
        return ('<div class="box"><h2>Recent activity</h2>'
                '<p class="muted">No push activity logged yet.</p></div>')
    rows = ""
    for r in recent:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
        dev = f'<td>{esc(r["device"])}</td>' if device is None else ""
        rows += (f'<tr><td class="muted">{when}</td>{dev}'
                 f'<td>{esc(r["feature"])}</td><td>{esc(r["mode"])}</td>'
                 f'<td>{_log_status_badge(r["status"])}</td>'
                 f'<td>{esc(r["summary"])}'
                 f'<details><summary class="muted">detail</summary>'
                 f'<pre style="white-space:pre-wrap;background:var(--surface-2);color:var(--text);padding:8px;'
                 f'border-radius:6px">{esc(r["detail"])}</pre></details></td></tr>')
    devh = "<th>Device</th>" if device is None else ""
    return (f'<div class="box"><h2>Recent activity</h2><table>'
            f'<tr><th>When</th>{devh}<th>Feature</th><th>Mode</th><th>Status</th>'
            f'<th>Summary</th></tr>{rows}</table></div>')


def _alert_status_badge(severity, recovery) -> str:
    if recovery:
        return '<span class="badge ok">recovered</span>'
    label, cls = {30: ("critical", "crit"), 20: ("warning", "warn"),
                  10: ("info", "warn")}.get(int(severity or 0), ("warning", "warn"))
    return f'<span class="badge {cls}">{esc(label)}</span>'


def _activity_timeline_box(push_rows, alert_rows, device=None) -> str:
    """Unified timeline: config-push events (preview/apply/success/failure)
    interleaved with WAN/reachability alert history (problem + recovery),
    newest first — everything that happened to a device in one feed."""
    merged = [("push", r["ts"], r) for r in push_rows]
    merged += [("alert", r["ts"], r) for r in alert_rows]
    merged.sort(key=lambda t: t[1], reverse=True)
    if not merged:
        return ('<div class="box"><h2>Recent activity</h2>'
                '<p class="muted">Nothing logged yet.</p></div>')
    devh = "<th>Device</th>" if device is None else ""
    rows = ""
    for kind, ts, r in merged:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
        dev = f'<td>{esc(r["device"])}</td>' if device is None else ""
        if kind == "push":
            rows += (f'<tr><td class="muted">{when}</td>{dev}'
                     f'<td>Config push</td>'
                     f'<td>{esc(r["feature"])} &middot; {esc(r["mode"])}</td>'
                     f'<td>{_log_status_badge(r["status"])}</td>'
                     f'<td>{esc(r["summary"])}'
                     f'<details><summary class="muted">detail</summary>'
                     f'<pre style="white-space:pre-wrap;background:var(--surface-2);color:var(--text);padding:8px;'
                     f'border-radius:6px">{esc(r["detail"])}</pre></details></td></tr>')
        else:
            kind = ("Logins" if str(r["key"]).startswith(
                ("router_user", "login_list")) else "WAN / reachability")
            rows += (f'<tr><td class="muted">{when}</td>{dev}'
                     f'<td>{kind}</td>'
                     f'<td>{esc(r["title"])}</td>'
                     f'<td>{_alert_status_badge(r["severity"], r["recovery"])}</td>'
                     f'<td class="muted">{esc(r["key"])}</td></tr>')
    return (f'<div class="box"><h2>Recent activity</h2><table>'
            f'<tr><th>When</th>{devh}<th>Type</th><th>Event</th><th>Status</th>'
            f'<th>Summary</th></tr>{rows}</table></div>')


def _adopt_box(name, slug, feature, csrf, unmanaged) -> str:
    """List existing (unmanaged) rows on the router, with Adopt buttons."""
    if not unmanaged:
        return ""
    can_adopt = bool(feature.get("adopt"))
    rows = ""
    for u in unmanaged:
        if can_adopt:
            action = (f'<form method="POST" action="/device/adopt" class="inline">'
                      f'<input type="hidden" name="csrf" value="{csrf}">'
                      f'<input type="hidden" name="device" value="{esc(name)}">'
                      f'<input type="hidden" name="feature" value="{esc(slug)}">'
                      f'<input type="hidden" name="adopt_id" value="{esc(u["id"])}">'
                      f'<button class="btn ghost" type="submit">Adopt</button></form>')
        else:
            action = '<span class="muted">read-only</span>'
        rows += f'<tr><td>{esc(u["text"])}</td><td>{action}</td></tr>'
    note = (f"Adopt = bring a rule under {_BRAND} management (stamps a "
            "<code>mikromon:…</code> comment) so it appears in the editor above. "
            "Previewed and reversible." if can_adopt else
            "Shown for reference. Adopting these into an editable policy is coming "
            "next.")
    return (f'<div class="box"><h2>Existing on the router (unmanaged)</h2>'
            f'<p class="muted">{note}</p><table><tr><th>Rule</th><th><span class="sr-only">Actions</span></th></tr>'
            f'{rows}</table></div>')


_QUEUE_BUILDER_JS = '''<script>
function qbGen(){
  var from=parseInt(document.getElementById('qb-from').value)||40;
  var to=parseInt(document.getElementById('qb-to').value)||60;
  var pfx=document.getElementById('qb-pfx').value||'User';
  var dl=document.getElementById('qb-dl').value||'3';
  var ul=document.getElementById('qb-ul').value||'3';
  var base=document.getElementById('qb-base').value.trim();
  var target=(document.getElementById('qb-target')||{value:''}).value.trim();
  if(to<from)to=from;
  var lim=dl+'M/'+ul+'M';
  var L=['# Queue setup: '+pfx+'-'+from+' to '+pfx+'-'+to+', '+lim,
         '# Generated by MikroMon — review before applying',''];
  if(target){
    L.push('/queue simple');
    L.push('add name=("'+pfx+'-cap") target=("'+target+'") max-limit='+lim);
  }else if(base){
    L.push('/queue simple');
    L.push(':for i from='+from+' to='+to+' do={');
    L.push('    add name=("'+pfx+'-$i") target=("'+base+'.$i") max-limit='+lim);
    L.push('    }');
  }else{
    L.push('# Auto-detect LAN subnet from bridge interface');
    L.push(':local subnet ""');
    L.push(':foreach a in=[/ip address find where interface~"bridge"] do={');
    L.push('  :if ($subnet="") do={');
    L.push('    :local addr [/ip address get $a address]');
    L.push('    :local ip [:pick $addr 0 [:find $addr "/"]]');
    L.push('    :local d1 [:find $ip "."]');
    L.push('    :local d2 [:find $ip "." ($d1+1)]');
    L.push('    :local d3 [:find $ip "." ($d2+1)]');
    L.push('    :set subnet [:pick $ip 0 $d3]');
    L.push('  }');
    L.push('}');
    L.push(':if ($subnet="") do={ :error "Could not detect bridge subnet" }');
    L.push('');
    L.push('/queue simple');
    L.push(':for i from='+from+' to='+to+' do={');
    L.push('    add name=("'+pfx+'-$i") target=($subnet . ".$i") max-limit='+lim);
    L.push('    }');
  }
  document.getElementById('qb-out').value=L.join('\\n');
}
window.addEventListener('DOMContentLoaded',qbGen);
</script>'''


def _queue_script_box(name, csrf, facts=None) -> str:
    """Interactive queue setup builder shown on the Queues tab.
    Generates a RouterOS :for-loop script from form fields; submits via scripts pipeline."""
    qn = esc(name)
    base_attr = 'placeholder="leave blank to auto-detect"'
    return (
        f'<div class="box"><h2>Queue Setup Builder'
        f'{_help_dot("qos", "the queue builder")}</h2>'
        f'<div class="fields">'
        f'<div class="f"><label class="f">Range from (host #)</label>'
        f'<input id="qb-from" type="number" min="1" max="254" value="40" oninput="qbGen()"></div>'
        f'<div class="f"><label class="f">Range to (host #)</label>'
        f'<input id="qb-to" type="number" min="1" max="254" value="60" oninput="qbGen()"></div>'
        f'<div class="f"><label class="f">Name prefix (e.g. User)</label>'
        f'<input id="qb-pfx" type="text" value="User" oninput="qbGen()"></div>'
        f'<div class="f"><label class="f">Download limit (Mbps)</label>'
        f'<input id="qb-dl" type="number" min="1" value="3" oninput="qbGen()"></div>'
        f'<div class="f"><label class="f">Upload limit (Mbps)</label>'
        f'<input id="qb-ul" type="number" min="1" value="3" oninput="qbGen()"></div>'
        f'<div class="f"><label class="f">Department subnet / IP to cap (optional)</label>'
        f'<input id="qb-target" list="mm-dept-targets" '
        f'placeholder="e.g. 10.20.30.0/24 or 192.168.88.50" oninput="qbGen()"></div>'
        f'<div class="f"><label class="f">LAN subnet (first 3 octets)</label>'
        f'<input id="qb-base" type="text" {base_attr} oninput="qbGen()"></div>'
        f'</div>'
        f'<hr style="margin:14px 0;border:none;border-top:1px solid var(--border)">'
        f'<form method="POST" action="/device/push">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{qn}">'
        f'<input type="hidden" name="feature" value="scripts">'
        f'<div class="fields">'
        f'<div class="f"><label class="f">Script name</label>'
        f'<input name="new_name" value="queue-setup" placeholder="queue-setup"></div>'
        f'<div class="f full"><label class="f">'
        f'Generated RouterOS script (review before submitting)</label>'
        f'<textarea id="qb-out" name="new_source" rows="10"'
        f' style="width:100%;font-family:ui-monospace,Consolas,monospace;'
        f'font-size:13px;padding:8px;border:1px solid #cbd5e1;border-radius:7px"'
        f'></textarea></div>'
        f'</div>'
        f'<div class="actions" style="margin-top:12px">'
        f'<button class="btn" type="submit">Preview &amp; save script</button>'
        f'</div></form>'
        + _QUEUE_BUILDER_JS + '</div>'
    )


def _dept_speed_helper(departments) -> str:
    """Saved departments offered as quick-fill targets on the Queues tab.

    Locking one phone or a whole department subnet to a speed is a Queues
    job. Typing a range twice is how a cap ends up on the wrong network, so
    the ranges already saved for this router are listed here and offered to
    the queue builder as a datalist.
    """
    if not departments:
        return ""
    opts = "".join(
        f'<option value="{esc(d["subnet"])}" label="{esc(d["name"])}"></option>'
        for d in departments)
    rows = "".join(
        f'<li><b>{esc(d["name"])}</b> &mdash; <code>{esc(d["subnet"])}</code>'
        + (f' (capped at {esc(_mbps_label(d.get("up_mbps")))} ↑ / '
           f'{esc(_mbps_label(d.get("down_mbps")))} ↓ Mbps)'
           if (d.get("down_mbps") is not None
               or d.get("up_mbps") is not None) else "")
        + "</li>"
        for d in departments)
    return (
        '<datalist id="mm-dept-targets">' + opts + '</datalist>'
        '<div class="box" id="dept-speed-help">'
        '<h2>Quick-fill department / address speed cap</h2>'
        '<p class="muted" style="margin:0 0 8px">Pick a saved department '
        'below, or type any single IP address, in the Queue Setup '
        'Builder\'s "Department subnet / IP to cap" box. One queue caps a '
        'whole department subnet or one phone; the speed boxes apply to '
        'both.</p>'
        f'<ul style="margin:0 0 0 18px">{rows}</ul></div>')


def _voip_box(name, csrf, cur, lines, fields) -> str:
    """VoIP priority on the Queues tab: what it is doing now, the settings,
    and Preview. Not an instant form -- the preview is the review, since
    switching it on turns FastTrack off."""
    q = quote(name)
    head = f'<h2>VoIP priority{_help_dot("voip", "VoIP priority")}</h2>'
    if cur.get("unsupported"):
        return (f'<div class="box" id="voip">{head}<p>{esc(lines[0])} '
                f'<a href="/device?name={q}&tab=update">Open the Update '
                f'tab</a></p></div>')
    items = ""
    for ln in lines:
        style = (' style="color:var(--warning-text)"'
                 if ln.startswith("⚠") else "")
        items += f"<li{style}>{esc(ln)}</li>"
    hidden = (f'<input type="hidden" name="csrf" value="{csrf}">'
              f'<input type="hidden" name="device" value="{esc(name)}">'
              f'<input type="hidden" name="feature" value="voip">'
              f'<input type="hidden" name="view" value="qos">')
    on = bool(cur.get("on"))
    label = "Preview changes" if on else "Preview switching it on"
    form = (f'<form method="POST" action="/device/push">{hidden}'
            f'<input type="hidden" name="voip_on" value="on">'
            f'<div class="fields">{"".join(_field_html(d) for d in fields)}'
            f'</div><div class="actions" style="margin-top:14px">'
            f'<button class="btn" type="submit">{label}</button></div></form>')
    off = (f'<form method="POST" action="/device/push" style="margin-top:10px">'
           f'{hidden}<input type="hidden" name="voip_on" value="off">'
           f'<button class="btn ghost" type="submit">Preview switching it '
           f'off</button></form>' if on else "")
    return (f'<div class="box" id="voip">{head}'
            f'<ul style="margin:0 0 12px 18px">{items}</ul>{form}{off}</div>')


# Greys out the timer fields that do not apply: all of them until
# Recurring is ticked, and the day unless the timer is weekly. Greyed fields
# are disabled, so they are not sent; the server applies the same rule
# (features.timer_choice) for a browser without JavaScript.
_SCHED_FORM_JS = """
<script>
(function(){
  function sync(f){
    var ev = f.elements.sched_every;
    if (!ev) return;
    var box = f.elements.sched_recurring;
    var on = box ? box.checked : true;
    var day = f.elements.sched_day, at = f.elements.sched_time;
    [[ev, on, 'Tick Recurring to set a timer'],
     [day, on && ev.value === 'week',
      on ? 'Only used for a weekly timer' : 'Tick Recurring to set a timer'],
     [at, on, 'Tick Recurring to set a timer']].forEach(function(p){
      var el = p[0];
      if (!el) return;
      el.disabled = !p[1];
      el.title = p[1] ? '' : p[2];
      var wrap = el.closest('.f') || el;
      wrap.style.opacity = p[1] ? '' : '.45';
    });
  }
  function wire(){
    document.querySelectorAll('form').forEach(function(f){
      if (!f.elements.sched_every || f.dataset.mmSched) return;
      f.dataset.mmSched = '1';
      ['sched_recurring', 'sched_every'].forEach(function(n){
        var el = f.elements[n];
        if (el) el.addEventListener('change', function(){ sync(f); });
      });
      sync(f);
    });
  }
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', wire);
  else wire();
})();
</script>"""


def _script_timer_cell(hidden, sch) -> str:
    """A saved script's timer: what it is now, and a form to change it."""
    from .push.features import SCHEDULE_DAYS, describe_schedule
    every = sch["every"] if sch else "off"
    recurring = every != "off"
    choices = [("day", "Every day"), ("week", "Every week")]
    if every == "other":
        # Timed by hand on the router (every 12h, say): kept unless changed.
        choices.insert(0, ("keep", "As set on the router"))
        every = "keep"
    opts = "".join(f'<option value="{v}"{" selected" if v == every else ""}>'
                   f'{lbl}</option>' for v, lbl in choices)
    day = (sch or {}).get("day") or "mon"
    days = "".join(f'<option value="{v}"{" selected" if v == day else ""}>'
                   f'{lbl}</option>' for v, lbl in SCHEDULE_DAYS)
    at = (sch or {}).get("at", "")
    at = at if re.fullmatch(r"\d\d:\d\d", at) else "03:00"
    nxt = (f'<div class="muted">next run {esc(sch["next"])}</div>'
           if sch and sch.get("next") else "")
    return (f'<div>{esc(describe_schedule(sch))}</div>{nxt}'
            f'<form method="POST" action="/device/push" class="inline" '
            f'style="margin-top:6px">{hidden("schedule")}'
            f'<input type="hidden" name="sched_form" value="1">'
            f'<label class="chk" style="margin-right:6px"><input '
            f'type="checkbox" name="sched_recurring" value="1"'
            f'{" checked" if recurring else ""}> Recurring</label> '
            f'<select name="sched_every">{opts}</select> '
            f'<select name="sched_day" title="Only used for a weekly timer">'
            f'{days}</select> '
            f'<input type="time" name="sched_time" value="{at}"> '
            f'<button class="btn ghost" type="submit">Save timer</button></form>')


def _script_clock_line(clock) -> str:
    """What the timers go by: the router's own clock, not this server's."""
    if not clock:
        return ('<p class="muted">Timers run by the router\'s own clock and '
                'time zone.</p>')
    if clock.get("unset"):
        return (f'<div class="fwarn" style="margin:0 0 12px">&#9888; The '
                f'router\'s clock has never been set (it says '
                f'{esc(clock["date"])}), so a timer will not run when you '
                f'expect. Set its time first: System &rarr; Clock, or switch on '
                f'its NTP client.</div>')
    tz = f" ({esc(clock['tz'])})" if clock.get("tz") else ""
    return (f'<p class="muted">Timers run by the router\'s own clock, which '
            f'says {esc(clock["time"])} on {esc(clock["date"])}{tz}.</p>')


def _scripts_box(name, csrf, scripts, clock=None) -> str:
    """List mikromon-managed /system scripts with Run and Remove buttons and
    each one's timer.

    Every action POSTs to /device/push (so it gets the dry-run -> confirm ->
    apply -> log pipeline) with a script_action + script_name."""
    q = esc(name)
    rows = ""
    for s in scripts:
        sn = esc(s.get("name", ""))
        src = s.get("source", "") or ""
        last = s.get("last-started", "")
        meta = (f'<span class="muted"> · last run {esc(last)}</span>' if last else "")

        def hidden(action):
            return (f'<input type="hidden" name="csrf" value="{csrf}">'
                    f'<input type="hidden" name="device" value="{q}">'
                    f'<input type="hidden" name="feature" value="scripts">'
                    f'<input type="hidden" name="script_action" value="{action}">'
                    f'<input type="hidden" name="script_name" value="{sn}">')

        def act(action, label, cls):
            return (f'<form method="POST" action="/device/push" class="inline">'
                    f'{hidden(action)}'
                    f'<button class="btn {cls}" type="submit">{label}</button></form>')
        rows += (f'<tr><td><b>{sn}</b>{meta}'
                 f'<details><summary class="muted">source</summary>'
                 f'<pre style="white-space:pre-wrap;background:var(--surface-2);color:var(--text);padding:8px;'
                 f'border-radius:6px">{esc(src)}</pre></details></td>'
                 f'<td>{_script_timer_cell(hidden, s.get("_schedule"))}</td>'
                 f'<td style="white-space:nowrap">{act("run", "Run", "ghost")} '
                 f'{act("remove", "Remove", "ghost")}</td></tr>')
    if not rows:
        return ""
    return (f'<div class="box"><h2>Saved scripts on the router'
            f'{_help_dot("scripts", "Custom scripts")}</h2>'
            f'{_script_clock_line(clock)}'
            f'<table><tr><th>Script</th><th>Timer</th><th><span class="sr-only">Actions</span></th></tr>{rows}'
            f'</table></div>')


_PRE = ('white-space:pre-wrap;background:var(--surface-2);color:var(--text);'
        'padding:10px;border-radius:6px;'
        'font-family:ui-monospace,Consolas,monospace')


_WG_REPORT_STYLE = {
    "healthy":   ("#16a34a", "✓ Tunnel healthy"),
    "repaired":  ("#16a34a", "✓ Tunnel repaired"),
    "attention": ("#d97706", "⚠ Tunnel needs attention"),
    "failed":    ("#dc2626", "✗ Tunnel repair failed"),
}
_WG_STEP = {"ok": ("✓", "#16a34a"), "fixed": ("🔧", "#2563eb"),
            "warn": ("⚠", "#d97706"), "error": ("✗", "#dc2626")}


def _wg_repair_report_html(report) -> str:
    """Render a WireGuard self-repair report: overall status + every check, with
    what was auto-fixed and a clear message for anything that needs a human."""
    color, title = _WG_REPORT_STYLE.get(report.get("status"),
                                        ("var(--text-muted)", "Tunnel report"))
    items = []
    for s in report.get("steps", []):
        icon, c = _WG_STEP.get(s.get("level"), ("•", "var(--text-muted)"))
        items.append(f'<li style="margin:6px 0"><span style="color:{c};'
                     f'font-weight:bold">{icon}</span> {esc(s.get("msg", ""))}</li>')
    applied = report.get("applied", [])
    applied_html = (f'<p class="muted" style="margin:8px 0 0">Applied '
                    f'{len(applied)} automatic fix(es): {esc(", ".join(applied))}'
                    f'.</p>' if applied else "")
    return (f'<div class="box" style="border-left:4px solid {color}">'
            f'<h2 style="margin-top:0;color:{color}">{esc(title)}</h2>'
            f'<p class="muted" style="margin:0 0 8px">RouterOS '
            f'{esc(report.get("version", "?"))} — diagnosed the WireGuard '
            f'dial-home tunnel and applied any safe fixes.</p>'
            f'<ul style="list-style:none;padding:0;margin:0">{"".join(items)}</ul>'
            f'{applied_html}</div>')


_REMOTE_TEST_STYLE = {
    "healthy":   ("#16a34a", "✓ Looks reachable"),
    "attention": ("#d97706", "⚠ Needs attention"),
    "failed":    ("#dc2626", "✗ Found the problem"),
}


_NEXTDNS_TEST_STYLE = {
    "healthy":   ("#16a34a", "✓ This router IS using NextDNS"),
    "attention": ("#d97706", "⚠ Inconclusive — see below"),
    "failed":    ("#dc2626", "✗ This router is NOT using NextDNS"),
}


def _nextdns_test_report_html(report, name) -> str:
    """Render the router-side NextDNS proof. Deliberately states what the
    result does and does not cover: a green verdict here says the ROUTER is
    filtering, which is a different question from whether the PC you are
    reading this on is — and conflating the two is what sent this round in
    circles in the first place."""
    color, title = _NEXTDNS_TEST_STYLE.get(report.get("status"),
                                           ("var(--text-muted)", "NextDNS test"))
    items = []
    for st in report.get("steps", []):
        icon, c = _WG_STEP.get(st.get("level"), ("•", "var(--text-muted)"))
        items.append(f'<li style="margin:6px 0"><span style="color:{c};'
                     f'font-weight:bold">{icon}</span> {esc(st.get("msg", ""))}</li>')
    footer = ("This was asked of the router itself over its own API — no "
              "browser and no client PC in the path. If it passes here but "
              "your own computer still reaches a blocked site, the router is "
              "fine and that computer is bypassing it: switch off Secure DNS "
              "in Chrome/Edge (Settings → Privacy and security → Use secure "
              "DNS) and Windows 11's own DoH, then flush its cache with "
              "ipconfig /flushdns.")
    return (f'<div class="box" style="border-left:4px solid {color}">'
            f'<h2 style="margin-top:0;color:{color}">{esc(title)}</h2>'
            f'<p class="muted" style="margin:0 0 8px">{esc(name)} — '
            f'{esc(footer)}</p>'
            f'<ul style="list-style:none;padding:0;margin:0">{"".join(items)}</ul>'
            f'</div>')


def _remote_test_report_html(report, tunnel_ip) -> str:
    """Render a Remote-access connectivity report: what mikromon's own
    server (which sits ON the hub, so it can always reach the router) found
    when it checked the management services, the tunnel firewall rule, and
    tried each port directly — plus the one thing it can't check for you:
    whether your OWN computer is on the same tunnel (see Personal VPN
    access on the Team page)."""
    color, title = _REMOTE_TEST_STYLE.get(report.get("status"),
                                          ("var(--text-muted)", "Connectivity report"))
    items = []
    for s in report.get("steps", []):
        icon, c = _WG_STEP.get(s.get("level"), ("•", "var(--text-muted)"))
        items.append(f'<li style="margin:6px 0"><span style="color:{c};'
                     f'font-weight:bold">{icon}</span> {esc(s.get("msg", ""))}</li>')
    return (f'<div class="box" style="border-left:4px solid {color}">'
            f'<h2 style="margin-top:0;color:{color}">{esc(title)}</h2>'
            f'<p class="muted" style="margin:0 0 8px">Checked from '
            f'mikromon\'s own server against '
            f'{esc(tunnel_ip) if tunnel_ip else "this router"}. If every '
            f'check above passes but Winbox still hangs on "Connecting…", '
            f'the router side is fine — the computer running Winbox isn\'t '
            f'on the tunnel. See <a href="/admin">Personal VPN access</a> '
            f'on the Team page.</p>'
            f'<ul style="list-style:none;padding:0;margin:0">{"".join(items)}</ul>'
            f'</div>')


def _remote_test_box(name, csrf) -> str:
    q = esc(name)
    return (f'<div class="box"><h2>Test connectivity</h2>'
            f'<p class="muted">Creating a login only proves mikromon\'s own '
            f'server can reach this router — it doesn\'t prove YOUR '
            f'computer can. Run this to check the router side: whether '
            f'Winbox/WebFig/SSH are enabled and not address-restricted in a '
            f'way that would silently block you, whether the tunnel\'s '
            f'firewall rule is in place, and whether each port actually '
            f'answers.</p>'
            f'<form method="POST" action="/device/remote-test">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="device" value="{q}">'
            f'<div class="actions"><button class="btn ghost" type="submit">'
            f'Test connectivity</button></div></form></div>')


def _hubtunnel_box(name, current, csrf="", devices_db=None) -> str:
    """Hub-side (Ubuntu WireGuard server) setup help. deploy/install.sh sets this
    up automatically; the Provision tab registers each device as a peer."""
    wg = ("# Ubuntu hub - WireGuard server (deploy/install.sh does this for you):\n"
          "sudo apt install wireguard wireguard-tools\n"
          "# /etc/wireguard/wg0.conf — peers are applied automatically by\n"
          "#   mikromon-wg-reload.service (triggered when the peers file changes):\n"
          "[Interface]\nPrivateKey = <hub private key>\nAddress = 10.10.0.1/16\n"
          "ListenPort = 51820")

    peer_html = ""
    if devices_db:
        hub = _hub_load(_hub_path(devices_db))
        peers_path = hub.get("wg_peers") or _WG_PEERS_DEFAULT
        st = _hub_peers_status(peers_path)
        if st["ok"]:
            registered = name in st["names"]
            count = len(st["names"])
            dot_col = "#16a34a" if registered else "#dc2626"
            dot_icon = "✓" if registered else "✗"
            status_msg = (f"<b>{esc(name)}</b> is registered as a hub peer."
                          if registered else
                          f"<b>{esc(name)}</b> is NOT in the hub peers file — "
                          f"re-run <b>Provision</b> or click <b>Reload peers</b> below.")
            name_list = "".join(f'<li><code>{esc(n)}</code></li>'
                                for n in st["names"])
            list_html = (f'<ul style="margin:4px 0 10px 18px;font-size:12px;'
                         f'color:#475569">{name_list}</ul>'
                         if name_list else
                         '<p class="muted" style="font-size:12px">'
                         'No peers registered yet.</p>')
            reload_form = ""
            if csrf:
                reload_form = (
                    f'<form method="POST" action="/hub/reload-peers">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    f'<input type="hidden" name="device" value="{esc(name)}">'
                    f'<button class="btn ghost" type="submit">Reload hub peers now</button>'
                    f'</form>'
                    f'<p class="muted" style="font-size:12px;margin-top:4px">'
                    f'Rewrites <code>{esc(peers_path)}</code> from the saved leases and '
                    f'triggers <code>wg syncconf</code> via the '
                    f'<code>mikromon-wg-reload.path</code> unit. Use this if a device '
                    f'was provisioned but the tunnel has not established.</p>')
            peer_html = (
                f'<h3 style="margin:16px 0 8px">Hub peer status</h3>'
                f'<p style="color:{dot_col};margin-bottom:6px">'
                f'{dot_icon} {status_msg}</p>'
                f'<p class="muted" style="font-size:12px;margin-bottom:2px">'
                f'{count} device(s) in <code>{esc(peers_path)}</code>:</p>'
                f'{list_html}{reload_form}')
        else:
            reload_form = ""
            if csrf:
                reload_form = (
                    f'<form method="POST" action="/hub/reload-peers">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    f'<input type="hidden" name="device" value="{esc(name)}">'
                    f'<button class="btn ghost" type="submit">Create peers file</button>'
                    f'</form>')
            peer_html = (
                f'<h3 style="margin:16px 0 8px">Hub peer status</h3>'
                f'<p style="color:var(--danger-text)">Cannot read <code>{esc(peers_path)}</code>: '
                f'{esc(st["error"])}</p>{reload_form}')

    return (f'<div class="box"><h2>Hub (Ubuntu WireGuard server) setup</h2>'
            f'<p class="muted">Every device dials home with <b>WireGuard</b> '
            f'(needs RouterOS 7.1+). Run <code>sudo bash deploy/install.sh</code> '
            f"on your Ubuntu host — it installs WireGuard, makes the hub key, and "
            f'writes the hub\'s public key + IP where mikromon reads them. The '
            f'<b>Provision</b> tab then generates each router\'s keypair, registers '
            f'it as a peer on the hub, and fills the script automatically — no '
            f'manual steps. For reference, the hub interface looks like:</p>'
            f'<pre style="{_PRE}">{esc(wg)}</pre>'
            f'<p class="muted">After provisioning, the device\'s <b>Host</b> is set '
            f'to its tunnel IP and the API is locked to <code>10.10.0.0/16</code> '
            f'(no public exposure).</p>'
            f'{peer_html}</div>'
            + _wg_repair_box(name, csrf))


def _wg_repair_box(name, csrf) -> str:
    """A button that diagnoses the WireGuard tunnel on the router and self-repairs
    what it safely can, then shows a full report of what it found and fixed."""
    if not csrf:
        return ""
    q = esc(name)
    return (f'<div class="box"><h2>Diagnose &amp; self-repair the tunnel</h2>'
            f'<p class="muted">Checks the WireGuard dial-home tunnel on this '
            f'router — firmware support, the interface, the hub peer, keepalive '
            f'and the last handshake — fixes what it safely can (re-enables a '
            f'disabled interface, restores the keepalive), and reports clearly on '
            f'anything that needs you. The run is recorded in the activity log.</p>'
            f'<form method="POST" action="/device/wg-repair">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="device" value="{q}">'
            f'<div class="actions"><button class="btn" type="submit">'
            f'Diagnose &amp; repair now</button></div></form></div>')


def _note_restart(devices_db, name, window, why, by) -> None:
    """Tell the monitor a router is being restarted from here, so it holds
    that router's alerts while it comes back (restarts.py). `window` is the
    plan's (seconds until the restart begins, seconds until it begins at the
    latest). Never fails the change it follows: at worst somebody gets the
    offline email they would have got before."""
    from . import restarts as _rs
    try:
        now = time.time()
        _rs.plan(_rs.path_for(devices_db), name, start=now + window[0],
                 latest=now + window[1], why=why, by=by, now=now)
    except Exception:  # noqa: BLE001
        log.exception("could not record the restart of %s", name)


def _restart_why(slug, flat) -> str:
    """What restarted the router, as the dashboard and the alert say it."""
    action = (flat or {}).get("update_action", "")
    if slug == "update" and action == "install":
        return "Updated from the dashboard"
    if slug == "update" and action == "download_later":
        return "Restarted for an update planned from the dashboard"
    if slug == "scripts":
        return (f"Restarted by the script "
                f"'{(flat or {}).get('script_name', '')}' from the dashboard")
    return "Rebooted from the dashboard"


def _first(multi, key) -> str:
    """One value of a submitted form, whether it arrived as a list (the
    multi dict) or as a plain string."""
    v = (multi or {}).get(key)
    if isinstance(v, (list, tuple)):
        return str(v[0]) if v else ""
    return str(v or "")


# The update tab's actions that are confirmed in plain words: what the box
# asks, and what the button that sends it says.
_UPDATE_ASK = {
    "install": ("Download and install the update now?", "Yes, update now"),
    "download_later": ("Download the update now and restart later?",
                       "Yes, do that"),
    "cancel_reboot": ("Cancel the planned restart?", "Yes, cancel it"),
    "check": ("Check for a newer RouterOS?", "Yes, check now"),
}


def _update_box(name, csrf, current):
    """Returns (extra_html, extra_actions, lead_html) for the update tab.

    lead_html goes above everything else: when the router says an update is
    available, an "Update now" button that opens the two ways to take it --
    install now (the router restarts straight away) or download now and
    restart at a time picked on the router's own clock. extra_actions are
    injected into the channel form's actions row; extra_html holds the
    reboot box shown below."""
    from .push.features import (clock_datetime, default_restart,
                                firmware_available, update_available,
                                when_text)

    q = esc(name)
    current = current if isinstance(current, dict) else {}
    hidden = (f'<input type="hidden" name="csrf" value="{csrf}">'
              f'<input type="hidden" name="device" value="{q}">'
              f'<input type="hidden" name="feature" value="update">')

    def act(action, label, cls, confirm=""):
        oc = (f' onclick="{confirm_attr(confirm)}"' if confirm else "")
        return (f'<form method="POST" action="/device/push" class="inline">'
                f'{hidden}'
                f'<input type="hidden" name="update_action" value="{action}">'
                f'<button class="btn {cls}" type="submit"{oc}>{label}</button>'
                f'</form>')

    u = current.get("update") or {}
    clock = current.get("clock") or {}
    installed = esc(str(u.get("installed-version") or "?"))
    latest = esc(str(u.get("latest-version") or ""))
    channel = esc(str(u.get("channel") or "stable"))

    # Buttons that live in the top form's actions row
    actions = ""
    if firmware_available(current):
        actions += " " + act("firmware", "Upgrade RouterBOOT firmware", "ghost",
                              confirm="Schedules a firmware upgrade. Continue?")

    if update_available(current):
        at = default_restart(clock)
        now = clock_datetime(clock)
        clock_line = (f'It is {esc(when_text(now, clock))} on the router. '
                      f'The restart happens by this clock.' if now else "")
        if at is not None:
            later = (
                f'<label style="display:block;margin:8px 0">Restart at<br>'
                f'<input type="datetime-local" name="reboot_at" required '
                f'value="{at:%Y-%m-%dT%H:%M}" style="max-width:260px"></label>'
                f'<p class="muted" style="font-size:12px;margin:0 0 10px">'
                f'{clock_line}</p>'
                f'<button class="btn" type="submit">Download now, restart '
                f'later</button>')
        else:
            later = ('<p class="muted" style="margin:8px 0 0">The router\'s '
                     'clock is not set, so it cannot restart at a time of '
                     'day. Set its clock (System &gt; Clock, or NTP), or '
                     'install the update now.</p>')
        lead = (
            '<style>summary.btn{display:inline-block;list-style:none;'
            'cursor:pointer}summary.btn::-webkit-details-marker{display:none}'
            '.upd-opts{display:grid;gap:12px;margin-top:14px;'
            'grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}'
            '.upd-opt{border:1px solid var(--border);border-radius:8px;'
            'padding:14px}.upd-opt h3{margin:0 0 6px;font-size:16px}</style>'
            f'<div class="box" style="border-left:4px solid #2563eb">'
            f'<h2>Update available</h2>'
            f'<p style="margin:0 0 12px">RouterOS <b>{latest}</b> is '
            f'available. This router runs <b>{installed}</b> ({channel} '
            f'channel).</p>'
            f'<details><summary class="btn">Update now</summary>'
            f'<div class="upd-opts">'
            f'<form method="POST" action="/device/push" class="upd-opt">'
            f'{hidden}<input type="hidden" name="update_action" '
            f'value="install">'
            f'<h3>Download and install now</h3>'
            f'<p class="muted" style="margin:0 0 10px">The router downloads '
            f'the update, installs it and restarts straight away. The site '
            f'is offline for about 2–3 minutes.</p>'
            f'<button class="btn" type="submit">Download and install now'
            f'</button></form>'
            f'<form method="POST" action="/device/push" class="upd-opt">'
            f'{hidden}<input type="hidden" name="update_action" '
            f'value="download_later">'
            f'<h3>Download now, restart later</h3>'
            f'<p class="muted" style="margin:0">The download starts now and '
            f'the site stays online. The router restarts at the time you '
            f'pick and installs the update then.</p>{later}</form>'
            f'</div></details></div>')
    else:
        status = esc(str(u.get("status") or ""))
        lead = (f'<div class="box"><h2>RouterOS {installed}</h2>'
                f'<p class="muted" style="margin:0 0 10px">'
                + (f'The router says: {status}.' if status else
                   'The router has not checked for updates yet.')
                + '</p><div class="actions">'
                + act("check", "Check for updates now", "ghost")
                + '</div></div>')

    restart = current.get("restart")
    if restart:
        lead += (f'<div class="box" style="border-left:4px solid #d97706">'
                 f'<h2>Restart planned</h2>'
                 f'<p>The router restarts at <b>'
                 f'{esc(when_text(restart["at"], clock))}</b> by its own '
                 f'clock and installs the downloaded update then. The site is '
                 f'offline for about 2–3 minutes.</p><div class="actions">'
                 + act("cancel_reboot", "Cancel the planned restart", "ghost")
                 + '</div></div>')

    reboot = ('<div class="box"><h2>Reboot</h2><p class="muted">Manually reboot '
              'this router now — it will be offline ~1–2 minutes. Previewed and '
              'confirmed first.</p><div class="actions">'
              + act("reboot", "Reboot router now", "ghost",
                    confirm="Reboot the router now? It will go offline ~1–2 min.")
              + '</div></div>')

    return reboot, actions, lead


def _interfaces_table(current) -> str:
    """A detailed read-only table: each interface's type, status, MAC, MTU, the
    IP(s) on it and its comment — so you can see what every port is and doing."""
    if not isinstance(current, dict):
        current = {"ifaces": current or [], "addrs": []}
    ifaces = current.get("ifaces", [])
    if not ifaces:
        return ('<div class="box"><h2>Interfaces</h2>'
                '<p class="muted">No interfaces read from the router.</p></div>')
    # map interface name -> list of IP addresses configured on it
    ips: dict[str, list] = {}
    for a in current.get("addrs", []):
        ifc = a.get("interface") or a.get("actual-interface")
        if ifc:
            ips.setdefault(ifc, []).append(a.get("address", ""))
    rows = ""
    for r in ifaces:
        nm = r.get("name", "?")
        disabled = as_bool(r.get("disabled"))
        running = as_bool(r.get("running"))
        if disabled:
            state = '<span class="badge warn">disabled</span>'
        elif running:
            state = '<span class="badge ok">up</span>'
        else:
            state = '<span class="badge crit">down</span>'
        addr = ", ".join(x for x in ips.get(nm, []) if x) or "—"
        rows += (f'<tr><td><b>{esc(nm)}</b></td>'
                 f'<td>{esc(str(r.get("type", "?")))}</td>'
                 f'<td>{state}</td>'
                 f'<td class="muted">{esc(str(r.get("mac-address", "—")))}</td>'
                 f'<td class="muted">{esc(str(r.get("mtu", "—")))}</td>'
                 f'<td>{esc(addr)}</td>'
                 f'<td class="muted">{esc(str(r.get("comment", "")))}</td></tr>')
    return (f'<div class="box"><h2>Interfaces ({len(ifaces)})</h2>'
            f'<table><tr><th>Name</th><th>Type</th><th>Status</th><th>MAC</th>'
            f'<th>MTU</th><th>IP address</th><th>Comment</th></tr>{rows}</table>'
            f'<p class="muted">Read-only inventory: physical ports, VLANs, '
            f'bridges, tunnels, etc. — their type, link state and the IPs they '
            f'carry.</p></div>')


def _norm_html(v) -> str:
    return "true" if v in (True, "true") else str(v)


def _wan_is_dialup_type(itype: str) -> bool:
    """True for a dial-up-style interface (PPPoE/PPTP/L2TP/SSTP client) as
    opposed to a plain Ethernet/wireless port — used to group the interface
    picker so it's obvious which entries are "dial up" vs "ethernet port"."""
    t = (itype or "").lower()
    return any(k in t for k in ("pppoe", "pptp", "l2tp", "sstp"))


_WAN_TEST_STYLE = {
    "healthy":   ("#16a34a", "✓ This line works"),
    "attention": ("#d97706", "⚠ This line works, but something around it is wrong"),
    "failed":    ("#dc2626", "✗ Found the problem"),
    "not_run":   ("#d97706", "⚠ The test could not be run"),
}


def _wan_test_box(name, links, csrf) -> str:
    """One "Test this line" button per saved uplink. Separate small forms:
    the uplink editor above is one form, and forms cannot nest."""
    if not links:
        return ""
    rows = ""
    for i, ep in enumerate(links):
        role = "Primary" if i == 0 else f"Backup {i}"
        rows += (f'<tr><td><b>{esc(ep.label(i))}</b><br><span class="muted">'
                 f'{role}</span></td><td><code>{esc(ep.interface or ep.gateway)}'
                 f'</code></td><td style="text-align:right">'
                 f'<form method="POST" action="/device/wan-test" style="margin:0">'
                 f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                 f'<input type="hidden" name="device" value="{esc(name)}">'
                 f'<input type="hidden" name="link" value="{i}">'
                 f'<button class="btn ghost" type="submit">Test this line'
                 f'</button></form></td></tr>')
    return (f'<div class="box" id="wan-test"><h2>Test a line</h2>'
            f'<p class="muted" style="margin:0 0 10px">The router pings the '
            f'internet out of that one line, whichever line it is using at '
            f'the moment. If the line answers while the '
            f'dashboard says it is offline, the router\'s setup for it is '
            f'checked and whatever is wrong is shown. Takes a few seconds. '
            f'For some lines the router is given a temporary route of its own, '
            f'which no other traffic uses, and which is removed again straight '
            f'after; nothing else on the router is changed. Lines are tested '
            f'as saved above.</p>'
            f'<div style="overflow-x:auto"><table><thead><tr><th>Line</th>'
            f'<th>Interface</th><th></th></tr></thead><tbody>{rows}</tbody>'
            f'</table></div></div>')


def _wan_test_report_html(report, label) -> str:
    color, title = _WAN_TEST_STYLE.get(report.get("status"),
                                       ("var(--text-muted)", "Line test"))
    items = []
    for st in report.get("steps", []):
        icon, c = _WG_STEP.get(st.get("level"), ("•", "var(--text-muted)"))
        items.append(f'<li style="margin:6px 0"><span style="color:{c};'
                     f'font-weight:bold">{icon}</span> {esc(st.get("msg", ""))}</li>')
    return (f'<div class="box" style="border-left:4px solid {color}">'
            f'<h2 style="margin-top:0;color:{color}">{esc(label)}: {esc(title)}</h2>'
            f'<ul style="list-style:none;padding:0;margin:0">{"".join(items)}</ul>'
            f'<p class="muted" style="margin:10px 0 0;font-size:12px">A line '
            f'that is limited to some devices by policy routing can behave '
            f'differently for them than for this test.</p></div>')


def _wan_uplink_editor(name, cfg, csrf, ifaces=None, online_ifaces=None,
                       detected_gateways=None, failover_on=False) -> str:
    """Editable WAN uplink list (saved to the device record, not pushed).

    When ifaces is a list of interface dicts (fetched live from the router),
    the interface column renders as a <select> dropdown, grouped into
    "Dial-up" (PPPoE/PPTP/L2TP/SSTP client) and "Ethernet/other" ports, so
    it's clear at a glance which kind of connection each option is instead
    of guessing from a raw RouterOS type name. online_ifaces (interface
    names with a bound DHCP lease, a running PPPoE/L2TP session, or a live
    default route) get flagged and sorted to the top of their group — so
    which physical port the ISP is actually plugged into doesn't have to be
    guessed when setting up a router from scratch (some jobs start the ISP
    on ether1, others on ether5, ...).

    detected_gateways (from push.features.detect_wan_gateways, live router
    data) shows what mikromon would actually use as each line's gateway —
    a manual override (the Gateway column) is optional and only needed when
    detection falls back to routing via the interface itself (no gateway IP
    found from PPP/DHCP) or gets the wrong one."""
    online = online_ifaces or set()
    detected = detected_gateways or {}

    def _iface_field(selected=""):
        if ifaces is None:
            return (f'<input name="link_iface" aria-label="Interface" placeholder="ether1 / lte1" '
                    f'value="{esc(selected)}" style="width:100%">')
        opts = '<option value="">— select interface —</option>'
        names = [i.get("name", "") for i in ifaces]
        if selected and selected not in names:
            opts += f'<option value="{esc(selected)}" selected>{esc(selected)}</option>'

        def _opt(iface):
            iname = iface.get("name", "")
            itype = iface.get("type", "")
            sel = " selected" if iname == selected else ""
            lbl = iname + (f"  ({itype})" if itype and itype != "ether" else "")
            if iname in online:
                lbl += "  \U0001f310 has an active internet connection"
            return f'<option value="{esc(iname)}"{sel}>{esc(lbl)}</option>'

        sorted_ifaces = sorted(
            (i for i in ifaces if i.get("name")),
            key=lambda i: (i.get("name", "") not in online, i.get("name", "")))
        dialup = [i for i in sorted_ifaces if _wan_is_dialup_type(i.get("type", ""))]
        other = [i for i in sorted_ifaces if not _wan_is_dialup_type(i.get("type", ""))]
        if dialup:
            opts += (f'<optgroup label="Dial-up (PPPoE/PPTP/L2TP)">'
                     f'{"".join(_opt(i) for i in dialup)}</optgroup>')
        if other:
            opts += (f'<optgroup label="Ethernet / other ports">'
                     f'{"".join(_opt(i) for i in other)}</optgroup>')
        return f'<select name="link_iface" aria-label="Interface" style="width:100%">{opts}</select>'

    def _type_field(selected=""):
        opts = "".join(
            f'<option value="{v}"{" selected" if v == selected else ""}>{lbl}</option>'
            for v, lbl in (("", "Auto"), ("ppp", "Dial-up (PPPoE)"), ("dhcp", "DHCP / static")))
        return f'<select name="link_type" aria-label="Link type" style="width:100%">{opts}</select>'

    def row(link):
        dist = link.distance if (link and link.distance) else ""
        gw_saved = (link.gateway if link else "") or ""
        gw_detected = detected.get(link.interface, "") if (link and link.interface) else ""
        # Only show the "detected: X" caption when there's a manual override
        # to compare it against — otherwise the (empty) field's own
        # placeholder already shows the detected value, and the caption
        # would just be a redundant repeat of it.
        gw_hint = (f'<div class="muted" style="font-size:11px">detected: '
                   f'{esc(gw_detected)}</div>'
                   if gw_saved and gw_detected and gw_detected != gw_saved else "")
        return (f'<tr>'
                f'<td><input name="link_name" aria-label="ISP name" placeholder="ISP name (Vodacom)" '
                f'value="{esc(link.name if link else "")}" style="width:100%"></td>'
                f'<td>{_iface_field(link.interface if link else "")}</td>'
                f'<td>{_type_field(link.link_type if link else "")}</td>'
                f'<td><input name="link_gw" placeholder="{esc(gw_detected or "auto")}" '
                f'value="{esc(gw_saved)}" aria-label="Gateway" style="width:100%">{gw_hint}</td>'
                f'<td><input name="link_distance" aria-label="Priority (lower is preferred)" type="number" min="1" max="253" '
                f'placeholder="10, 11…" title="Leave blank and the rows '
                f'number themselves 10, 11, 12 down the list. A number you '
                f'type carries the ladder with it — 10 here makes the blanks '
                f'below 11 and 12. Lower wins." '
                f'value="{esc(str(dist))}" style="width:70px"></td>'
                f'<td style="white-space:nowrap">'
                f'<span class="draghandle" draggable="true" title="drag to '
                f'reorder priority" style="cursor:grab;padding:0 6px">&#9776;</span>'
                f'<button type="button" class="btn ghost" title="move up (higher '
                f'priority)" onclick="pushMoveRow(this,-1)">&uarr;</button>'
                f'<button type="button" class="btn ghost" title="move down" '
                f'onclick="pushMoveRow(this,1)">&darr;</button>'
                f'<button type="button" class="btn ghost" title="remove" '
                f'onclick="this.closest(\'tr\').remove()">&times;</button></td></tr>')
    links = list(getattr(cfg.wan, "links", [])) if cfg else []
    body = "".join(row(link) for link in links) + row(None)
    # Was 220 words of grey prose above the table, plus a legend for the
    # globe marker. All of it is one click away on the "?" now -- the
    # marker keeps its own tooltip in the interface dropdown, so the
    # icon stays self-explanatory where it actually appears.
    return (f'<div class="box">'
            f'<h2 style="display:flex;align-items:center;gap:8px">'
            f'WAN uplinks{_help_dot("wan", "WAN uplinks")}</h2>'
            f'<form method="POST" action="/device/wan">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="device" value="{esc(name)}">'
            f'<table class="rowtbl" id="rows-wl"><thead><tr><th>Name</th>'
            f'<th>Interface</th><th>Type</th><th>Gateway</th><th>Distance</th>'
            f'<th>Order</th></tr></thead>'
            f'<tbody>{body}</tbody></table>'
            f'<button type="button" class="btn ghost" onclick="pushAddRow(\'wl\')" '
            f'style="margin-top:6px">+ Add uplink</button>'
            # Failover's current state rides along so the push below
            # reapplies the distances without also flipping failover
            # off -- routes_plan reads an absent fo_enabled as "off".
            f'<input type="hidden" name="fo_enabled" '
            f'value="{"1" if failover_on else ""}">'
            # A hidden field rather than a value on the button: pressing
            # Enter in one of the text boxes submits the form without any
            # button's value, and that used to fall through to the silent
            # record-only path -- the exact behaviour this tab was fixed to
            # stop. Every submission of this form now pushes.
            f'<input type="hidden" name="push" value="1">'
            f'<div class="actions" style="margin-top:12px">'
            # Saving used to write the record and stop there, so a
            # customer who changed a Distance, pressed Save and read
            # "saved" had every reason to think the router had changed.
            # It had not. This saves AND shows what that means on the
            # router -- the same preview the Routes tab gives.
            f'<button class="btn" type="submit">'
            f'Save &amp; apply to router</button></div>'
            f'<p class="muted" style="font-size:12px;margin:8px 0 0">'
            f'You see the exact changes before anything is sent, the same '
            f'as the Routes tab. Your details are saved either way, even if '
            f'the router cannot be reached right now.</p>'
            f'</form><template id="tmpl-wl">{row(None)}</template></div>')


def _safemode_open_api(devices_db, defaults):
    """For the safe-mode watcher: a logged-in read-write session to a router,
    built from its current saved settings. Raises when it cannot be reached
    -- which is itself the answer the watcher is looking for."""
    def open_api(device_name):
        from .config import build_device
        from .devices_store import DevicesStore
        from .push import rw_device
        from .push.api import PushApi
        ds = DevicesStore(devices_db)
        try:
            raw = ds.raw(device_name)
        finally:
            ds.close()
        if raw is None:
            raise RuntimeError("the router is no longer in the device list")
        import dataclasses
        cfg = build_device(raw, defaults)
        # A short timeout: a router that cannot be reached is an answer
        # here, and waiting the usual minute for it would hold up every
        # other change the watcher is settling.
        dev = rw_device(dataclasses.replace(cfg, timeout=min(cfg.timeout, 10)))
        api = PushApi(dev)
        api.connect()
        return api, dev.close
    return open_api


def _safemode_email(entry, event, org_name, when_str, feature_title):
    """(subject, text) telling a company Safe mode undid a change, or that a
    router has not come back from one."""
    dev = entry.get("device", "")
    who = entry.get("user") or "someone"
    if event == "reverted":
        subject = f"Safe mode put {dev} back to its previous settings"
        text = (
            f"A change to {dev} ({feature_title}), made by {who} at "
            f"{when_str}, cut the router off from the dashboard.\n\n"
            f"Safe mode restored the settings it had just before that change "
            f"(backup {entry.get('backup', '')}). The router restarted and can "
            f"be reached again.\n\n"
            f"The change is NOT on the router any more. Look at what it was "
            f"before trying it again: it was the change itself that broke the "
            f"connection.\n\n{entry.get('detail', '')}\n")
    else:
        subject = f"{dev} has not come back after a change"
        text = (
            f"A change to {dev} ({feature_title}), made by {who} at "
            f"{when_str}, could not be confirmed, and the router has not come "
            f"back since.\n\n"
            f"Safe mode should have restored its previous settings and "
            f"restarted it. If it is still not reachable, it may need someone "
            f"on site: check its power and its internet line first.\n\n"
            f"{entry.get('detail', '')}\n")
    return subject, text + f"\n-- {_BRAND}\n"


def _start_safemode(devices_db, defaults, auth, smtp_cfg, push_log_db):
    """Create and start the safe-mode watcher, or None without a device DB."""
    if not devices_db:
        return None
    from .push.safemode import SafeModeTracker

    def on_event(entry, event):
        dev = entry.get("device", "")
        feature = entry.get("feature", "")
        title = (_feature_titles().get(feature) or feature or "a change")
        if push_log_db:
            try:
                from .push import AuditLog
                AuditLog(push_log_db).append(
                    dev, "safe mode", f"{feature}:safemode", "apply",
                    "ok" if event == "confirmed" else "error",
                    {"confirmed": "change confirmed: the router can still be "
                                  "reached and managed",
                     "reverted": "the router put its previous settings back",
                     "lost": "the router has not come back after the change",
                     }.get(event, event),
                    entry.get("detail", ""))
            except Exception:  # noqa: BLE001
                log.exception("safe mode: could not write the activity log")
        if event not in ("reverted", "lost") or auth is None:
            return
        from email.message import EmailMessage

        from .devices_store import DevicesStore
        from .notify.org_email import _smtp_send, effective_smtp
        smtp = effective_smtp(auth, smtp_cfg)
        if not (smtp and getattr(smtp, "host", "")):
            log.warning("safe mode: %s %s, but no mail server is configured",
                        dev, event)
            return
        ds = DevicesStore(devices_db)
        try:
            org_id = ds.org_of(dev)
        finally:
            ds.close()
        if org_id is None:
            return
        to = list(auth.recipients_for_device(org_id, dev))
        who = (entry.get("user") or "").strip()
        if "@" in who and who.lower() not in to:
            to.append(who.lower())
        if not to:
            return
        org = auth.org(org_id) or {}
        subject, text = _safemode_email(
            entry, event, org.get("name", ""),
            time.strftime("%d %b %H:%M",
                          time.localtime(entry.get("armed_at") or 0)),
            title)
        msg = EmailMessage()
        msg["Subject"] = f"{smtp.subject_prefix} {subject}".strip()
        msg["From"] = smtp.from_addr
        msg["To"] = ", ".join(to)
        msg.set_content(text)
        _smtp_send(smtp, msg)
        log.info("safe mode: told %d recipient(s) that %s %s", len(to), dev,
                 event)

    path = os.path.join(os.path.dirname(os.path.abspath(devices_db)),
                        "safemode.json")
    tracker = SafeModeTracker(path, open_api=_safemode_open_api(
        devices_db, defaults), on_event=on_event)
    tracker.start()
    return tracker


def _feature_titles() -> dict:
    """Tab titles by feature slug, for messages that name a change."""
    from .push import FEATURES
    return {k: v.get("title", k) for k, v in FEATURES.items()}


def _safe_apply(pusher, plan, *, slug, device, hub_ip, safe, tracker,
                user="", org_id=None, no_backup=False) -> dict:
    """Send a committed change the safe way, and say what was armed.

    1. Take down any safe-mode timer an earlier, unconfirmed change left, so
       the backup below never contains one (a restored backup carrying a
       live timer would revert again on its own).
    2. Back the router up. No backup, no change -- unless the flash has no
       room for one and the reader said to go ahead without (`no_backup`):
       then there is nothing to go back to, and no Safe mode either.
    3. Arm the timer -- BEFORE the change, so a change that cuts the
       connection while it is being sent is still undone.
    4. Send the change. If it fails part-way, apply() has rolled back what it
       could; the timer is then taken down again, unless the failure took the
       connection with it, in which case it is left to do its job.

    Returns {"backup", "token", "mode", "no_backup"} ("token" is "" without
    safe mode; "no_backup" is True when it went out without a backup).
    Raises PushError with a message that says whether anything changed.
    """
    from .push import PushError

    armed = _safe_arm(pusher, slug=slug, hub_ip=hub_ip,
                      safe=safe, tracker=tracker, no_backup=no_backup)
    safe, backup = bool(armed["token"]), armed["backup"]
    token, mode = armed["token"], armed["mode"]
    try:
        pusher.apply(plan, feature=slug)  # logs its own outcome
    except PushError as exc:
        if not safe:
            raise
        try:
            pusher.apply(pusher.plan_disarm_revert(token=token),
                         feature=slug + ":arm-revert")
        except PushError:
            # The failure took the connection with it. Whatever half of the
            # change landed is exactly what the timer is for: let it run, and
            # watch for the router coming back.
            tracker.register(device=device, feature=slug, backup=backup,
                             token=token, user=user, mode=mode,
                             org_id=org_id)
            raise PushError(f"{exc} — the connection dropped while the change "
                            f"was being sent, so Safe mode will put the "
                            f"previous settings back within about a "
                            f"minute.") from None
        raise
    if safe:
        tracker.register(device=device, feature=slug, backup=backup,
                         token=token, user=user, mode=mode, org_id=org_id)
    return armed


def _safe_arm(pusher, *, slug, hub_ip, safe, tracker, no_backup=False) -> dict:
    """Steps 1-3 of _safe_apply: clear old timers, back up, arm a new one.

    Separate for the one writer that does not send a Plan (the WireGuard
    self-repair), which arms first and then decides for itself whether
    anything changed. Returns {"backup", "token", "mode", "no_backup"};
    "token" is "" when no timer was armed. The caller registers the token
    with the watcher once something has actually been sent.

    `no_backup` only matters when the flash is full (FlashFullError): the
    change then goes out with no backup and no Safe mode, since the timer
    works by loading that backup. With room on the flash a backup is made
    as always.
    """
    from .push import FlashFullError, PushError
    from .push.safemode import new_token

    # A timer nobody is watching reverts every change two minutes later, good
    # or bad. Without the watcher there is no safe mode.
    safe = bool(safe) and tracker is not None
    backup = f"before-{slug}-{time.strftime('%Y%m%d-%H%M%S')}"
    if safe:
        try:
            pusher.apply(pusher.plan_disarm_revert(), feature=slug + ":arm-revert")
        except PushError as exc:
            raise PushError(f"Could not prepare Safe mode ({exc}). Nothing was "
                            f"changed.") from None
    try:
        pusher.apply(pusher.plan_backup(backup), feature=slug + ":backup")
    except FlashFullError as exc:
        if not no_backup:
            raise FlashFullError(
                f"Could not create the safety backup before applying ({exc}) "
                f"Nothing was changed.") from None
        log.warning("%s: %s sent WITHOUT a safety backup, as asked: the "
                    "router's flash has no room for one (%s)",
                    pusher.cfg.name, slug, exc)
        if pusher.audit:
            pusher.audit.append(pusher.cfg.name, pusher.user, slug + ":backup",
                                "apply", "skipped",
                                "sent without a safety backup: the flash is "
                                "full, and this change cannot be undone",
                                str(exc))
        return {"backup": "", "token": "", "mode": "", "no_backup": True}
    except PushError as exc:
        raise PushError(f"Could not create the safety backup before applying "
                        f"({exc}). Nothing was changed — free up flash space or "
                        f"check the router, then retry.") from None
    token, mode = "", ""
    if safe:
        # The ping test is only used when the router demonstrably passes it
        # now. One that cannot reach the hub before the change (or could not
        # be asked) would fail it after every change, good or bad.
        reach = _router_reaches_hub(pusher.api, hub_ip)
        mode = "ping" if reach is True else "login"
        token = new_token()
        # The name RouterOS saved it under: small routers keep it in their
        # flash/ folder, where the bare name would load nothing.
        load_name = pusher.find_backup(backup) or backup
        try:
            pusher.apply(pusher.plan_arm_revert(
                load_name, seconds=_SAFE_CHECK_SECONDS, hub_ip=hub_ip,
                token=token, ping_check=(mode == "ping")),
                feature=slug + ":arm-revert")
        except PushError as exc:
            raise PushError(f"Could not arm Safe mode on the router ({exc}). "
                            f"Nothing was changed. Untick Safe mode to send it "
                            f"without the safety net.") from None
    return {"backup": backup, "token": token, "mode": mode, "no_backup": False}


def _router_reaches_hub(api, hub_ip):
    """Can the router ping the hub right now? True / False, or None when it
    could not be asked. Decides how the safe-mode timer checks: a router that
    cannot reach the hub BEFORE a change would fail a ping test after every
    change, so for that one the server's login is the only check."""
    dev = getattr(api, "device", None)
    if dev is None or not hub_ip or not hasattr(dev, "ping"):
        return None
    loss = dev.ping(hub_ip, count=2)
    if loss is None:
        return None
    return loss < 100


def _render_confirm_page(name, user, slug, backup, hub_ip, csrf, token="",
                         mode="ping") -> str:
    """Shown right after a change goes out with Safe mode on.

    Nothing on it needs pressing. It follows the watcher (push/safemode.py)
    live: the router checks it can still reach the hub about a minute after
    the change, the server then logs in to confirm, and the page says which
    of "kept", "put back" or "not back yet" it came to. A countdown that just
    ran out and said "reload in a minute" left people guessing, and guessing
    is when they press things.
    """
    from .push.safemode import CHECK_SECONDS
    q = quote(name)
    how = (f"pings this server (<code>{esc(hub_ip)}</code>), and then this "
           f"server logs in to it"
           if mode == "ping" else
           "is logged in to again by this server (it could not ping the hub "
           "before the change either, so the login is the test)")
    inner = (
        f'<div class="wrap" style="max-width:760px">'
        f'<div class="box" id="smbox" style="border-left:4px solid var(--accent)">'
        f'<h1 style="margin-top:0">Change sent to {esc(name)}</h1>'
        f'<p style="margin:0 0 10px">Safe mode is watching it. About '
        f'{CHECK_SECONDS} seconds after the change the router {how}.</p>'
        f'<ul style="margin:0 0 14px"><li>Both work: the change is kept.</li>'
        f'<li>Either fails: the router restores the settings it had just '
        f'before the change (<code>{esc(backup)}</code>) and restarts. No '
        f'site visit, and you are told by email.</li></ul>'
        f'<div style="background:var(--surface-2);border-radius:8px;'
        f'padding:12px 14px;margin:0 0 14px" aria-live="polite">'
        f'<div id="smhead" style="font-weight:700;font-size:16px">'
        f'Watching the change</div>'
        f'<div id="smdetail" class="muted" style="font-size:13px;'
        f'margin-top:4px">Starting…</div></div>'
        f'<form method="POST" action="/device/confirm" class="actions" '
        f'id="smkeep">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="device" value="{esc(name)}">'
        f'<input type="hidden" name="feature" value="{esc(slug)}">'
        f'<button class="btn ghost" type="submit">Keep it now (skip the '
        f'check)</button>'
        f'<a class="btn" href="/device?name={q}&tab={slug}">Back to the tab</a>'
        f'</form></div></div>'
        # "</" escaped: a device name is typed by a customer, and a raw one
        # inside a script tag could close it.
        f'<script>window.MM_SAFEMODE={{name:'
        f'{json.dumps(name).replace("</", "<" + chr(92) + "/")},'
        f'token:{json.dumps(token)}}};</script>'
        f'{_CONFIRM_JS}')
    return _page(name + " · Change sent", _header(user, "/dashboard") + inner)


_CONFIRM_JS = """
<script>
 (function(){
   var cfg=window.MM_SAFEMODE; if(!cfg) return;
   var head=document.getElementById('smhead'),
       detail=document.getElementById('smdetail'),
       box=document.getElementById('smbox'),
       keep=document.getElementById('smkeep');
   var colour={confirmed:'var(--success)',reverted:'var(--danger)',
               lost:'var(--danger)',superseded:'var(--text-faint)'};
   var done=false;
   function poll(){
     if(done) return;
     fetch('/device/safemode-status?name='+encodeURIComponent(cfg.name)+
           '&token='+encodeURIComponent(cfg.token),{credentials:'same-origin'})
       .then(function(r){return r.json();})
       .then(function(s){
         if(s.state==='none'){ setTimeout(poll,3000); return; }
         head.textContent=s.headline; detail.textContent=s.detail;
         if(colour[s.state]){
           done=true; box.style.borderLeftColor=colour[s.state];
           var b=keep.querySelector('button'); if(b) b.style.display='none';
           return;
         }
         setTimeout(poll,3000);
       })
       .catch(function(){ setTimeout(poll,5000); });
   }
   poll();
 })();
</script>"""


def _render_temp_login_page(name, user, username, password, address, minutes) -> str:
    """Shown ONCE, right after a temporary login is created OR regenerated
    (Remote access tab) — the connection details to hand to the person.
    Never a redirect: the password would end up in the URL, browser history
    and access logs. RouterOS never lets a password be read back, so if this
    page is lost, the fix is the "Regenerate password" button on the Remote
    access tab (see _remote_regenerate_box / _device_remote_regenerate_post),
    which lands back on this same page with a fresh password."""
    q = quote(name)
    addr_shown = address or "<this router's address>"
    conn_lines = "\n".join(
        f"{svc} — {addr_shown}:{port}"
        for svc, port in (("WinBox", "8291"), ("SSH", "22"), ("WebFig", "80")))
    addr_warning = ("" if address else
                   '<p style="color:var(--danger-text)">No tunnel IP or configured host '
                   'found for this router — look up its address on the '
                   'Devices page.</p>')
    inner = (
        f'<div class="wrap" style="max-width:760px">'
        f'<div class="box" style="border-left:4px solid #16a34a">'
        f'<h1 style="margin-top:0">Temporary login created for {esc(name)}</h1>'
        f'<p><b>Copy these now</b> — RouterOS never lets the password be read '
        f'back, so this is the only time it\'s shown as-is. It expires '
        f'automatically in about <b>{minutes} minutes</b>, or revoke it early '
        f'from this tab. If you miss it, go back to the Remote access tab '
        f'and click <b>Regenerate password</b> for this login to get a fresh '
        f'one shown the same way.</p>'
        f'<table style="margin:10px 0">'
        f'<tr><td class="muted">Username</td><td><code>{esc(username)}</code></td></tr>'
        f'<tr><td class="muted">Password</td><td><code>{esc(password)}</code></td></tr>'
        f'<tr><td class="muted">Connect to</td>'
        f'<td><pre style="{_PRE}">{esc(conn_lines)}</pre></td></tr>'
        f'</table>{addr_warning}'
        f'<p class="muted">The person still needs network reachability to '
        f'this address (already on the hub\'s tunnel network, or the same '
        f'LAN) — this login alone doesn\'t provide that.</p>'
        f'<a class="btn" href="/device?name={q}&tab=remote">Done</a>'
        f'</div></div>')
    return _page(name + " · Temporary login", _header(user, "/dashboard") + inner)


def _friendly_push_error(error: str) -> str:
    """Translate a few known raw RouterOS error signatures into a plain
    explanation + fix instead of just the technical error text. Returns ""
    when nothing matches, so the caller falls back to the generic box."""
    if "not allowed by device-mode" in error.lower():
        return (
            '<b>This router has RouterOS’s "Device Mode" security feature '
            'turned on.</b> It blocks adding scheduler entries or scripts '
            'over the API/Winbox unless someone physically confirms it at '
            'the router itself — added after real attacks where a '
            'compromised router got a backdoor installed remotely this way. '
            'mikromon can’t work around this remotely; someone needs to '
            'be physically at <b>this router</b> to fix it (one-time, per '
            'device):'
            '<ol style="margin:8px 0 0 20px">'
            '<li>Connect (Winbox or terminal) and run: '
            '<code>/system/device-mode/update scheduler=yes</code></li>'
            '<li>Power-cycle the router (unplug/replug) within a few '
            'minutes — that power cycle is the physical confirmation '
            'RouterOS requires; it can’t be done over the network.</li>'
            '<li>Reconnect and run <code>/system/device-mode/print</code> '
            'to confirm <code>scheduler: yes</code> now shows.</li>'
            '</ol>After that, this works on this router going forward. '
            'Safe mode needs this too: its safety timer is a scheduler '
            'entry, so until Device Mode allows them a change can only be '
            'sent with Safe mode unticked on the preview, unprotected.')
    # The router answered fine; it is its storage that is full. "Could not
    # reach the router" would send somebody off to check the connection.
    if "Not enough free flash on the router" in error:
        detail = error[error.index("Not enough free flash"):]
        detail = detail.split(") Nothing was changed.")[0].rstrip(")")
        return ('<b>Nothing was changed: the router\'s storage is too full '
                'for the safety backup that is taken before every change.</b>'
                f'<br><span class="muted">{esc(detail)}</span>')
    # A refused plan (push.api.PlanRefused): the router was read fine, and
    # saying "could not reach the router" above a list of reasons would send
    # somebody off to check the wrong thing.
    if error.startswith("Nothing was sent to the router."):
        reasons = [r for r in error.split("\n")[1:] if r.strip()]
        return ('<b>Nothing was sent to the router.</b> Fix these and '
                'preview again:<ul style="margin:6px 0 0 20px">'
                + "".join(f"<li>{esc(r)}</li>" for r in reasons)
                + "</ul>")
    return ""


def _no_backup_offer(name, slug, csrf, submitted, confirm_action) -> str:
    """The way on when the flash has no room for the safety backup: send the
    same change again without one -- only once the reader has ticked that
    they understand it cannot be undone. Safe mode goes with the backup (its
    timer restores that file), so it is dropped from the resubmitted form."""
    q = quote(name)
    hidden = _hidden_from_multi(
        submitted, skip=("csrf", "apply", "safe_revert", "no_backup"),
        device=name, feature=slug)
    return (
        f'<div class="box" style="border-left:4px solid var(--danger)">'
        f'<h2>Send it without a backup?</h2>'
        f'<p>The router has no room left for a backup, so this change can '
        f'only go out without one.</p>'
        f'<p style="color:var(--danger-text)"><b>&#9888; Warning:</b> if this '
        f'change breaks the router, it <b>cannot be returned to a previous '
        f'backup</b>: there is not enough space on it to save one. Safe mode '
        f'cannot protect it either, because Safe mode works by restoring that '
        f'backup. A router that is cut off may need someone on site to bring '
        f'it back.</p>'
        f'<p class="muted">The safer way is to free up space first: Backups '
        f'tab &rarr; Check for space to free, then apply the change again.</p>'
        f'<form method="POST" action="{esc(confirm_action)}">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="apply" value="1">'
        f'<input type="hidden" name="no_backup" value="1">'
        f'{hidden}'
        f'<label class="chk" style="display:flex;margin:10px 0">'
        f'<input type="checkbox" name="no_backup_ok" value="1" required> '
        f'I understand there will be no backup to go back to if this goes '
        f'wrong</label>'
        f'<div class="actions">'
        f'<button class="btn red" type="submit">Send without a backup</button>'
        f'<a class="btn" href="/device?name={q}&tab=backups">Free up space '
        f'first</a>'
        f'<a class="btn ghost" href="/device?name={q}&tab={esc(slug)}">'
        f'Cancel</a></div></form></div>')


def _render_feature_tab(name, user, slug, feature, csrf, *, summary_lines=None,
                        fields=None, preview=None, submitted=None, error="",
                        msg="", recent=None, facts=None, unmanaged=None,
                        confirm_action="/device/push", cfg=None,
                        extra_html="", extra_actions="", report_html="",
                        wan_ifaces=None, online_ifaces=None,
                        detected_gateways=None, can_manage=None,
                        failover_on=False, seen_tips=None,
                        lead_html="", offer_no_backup=False) -> str:
    if can_manage is None:
        can_manage = AuthStore.is_admin(user or {})
    tabbar = _device_tabbar(name, slug, can_manage, csrf)
    q = quote(name)
    banner = (f'<div class="box" style="border-left:4px solid #16a34a">{esc(msg)}'
              f'</div>' if msg else "")
    _friendly = _friendly_push_error(error) if error else ""
    err = (f'<div class="box" style="border-left:4px solid #dc2626">'
           + (_friendly if _friendly else
              f'<b>Could not reach the router:</b> {esc(error)}<br>'
              f'<span class="muted">See the activity log below for the full '
              f'error. Check the host and the read-write push user on the '
              f'Devices page.</span>')
           + '</div>' if error else "")
    if offer_no_backup and submitted and can_manage:
        err += _no_backup_offer(name, slug, csrf, submitted, confirm_action)

    if preview is not None and slug == "remote":
        # This tab needs to work for someone who's never seen RouterOS: no
        # raw diff, no "Safe mode" checkbox (irrelevant — creating/removing a
        # login has nothing to do with hub reachability). Just plain language.
        from .push.features import _REMOTE_DEFAULT_MINUTES
        creating = next((o for o in preview.ops
                        if o.path == ("user",) and o.action == "add"), None)
        revoking = [o for o in preview.ops
                   if o.path == ("user",) and o.action == "remove"]
        if creating:
            msg_line = (f'Create temporary access for '
                       f'<b>{esc(creating.params.get("name", ""))}</b>? It '
                       f'stops working on its own in '
                       f'{_REMOTE_DEFAULT_MINUTES} minutes.')
        elif revoking:
            who = ", ".join(esc(o.desc.split("'")[1]) for o in revoking
                            if "'" in o.desc)
            msg_line = f'Cut off access for <b>{who or "the selected person"}</b> now?'
        else:
            msg_line = "Apply this change?"
        body = (f'<div class="box"><h2>{msg_line}</h2>'
                f'<form method="POST" action="{confirm_action}">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="apply" value="1">'
                f'{_hidden_from_multi(submitted or {}, device=name, feature=slug)}'
                f'<div class="actions">'
                f'<button class="btn" type="submit">Yes, do it</button>'
                f'<a class="btn ghost" href="/device?name={q}&tab={slug}">Cancel'
                f'</a></div></form></div>')
    elif (preview is not None and slug == "update"
          and _first(submitted, "update_action") in _UPDATE_ASK):
        # Updating is the one change here that takes the whole site offline,
        # so it is asked in plain words -- what happens, and when -- rather
        # than as a diff of scheduler rows.
        ask, yes = _UPDATE_ASK[_first(submitted, "update_action")]
        if preview.empty:
            body = (f'<div class="box"><h2>Nothing to do</h2>'
                    f'<p>There is no planned restart on this router.</p>'
                    f'<div class="actions"><a class="btn ghost" '
                    f'href="/device?name={q}&tab={slug}">Back</a></div></div>')
        else:
            steps = "".join(f'<li>{esc(op.desc[:1].upper() + op.desc[1:])}'
                            f'</li>' for op in preview.ops
                            if not op.desc.startswith("remove the earlier"))
            body = (f'<div class="box"><h2>{ask}</h2>'
                    f'<ul style="margin:0 0 12px 18px">{steps}</ul>'
                    f'<form method="POST" action="{confirm_action}">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    f'<input type="hidden" name="apply" value="1">'
                    f'{_hidden_from_multi(submitted or {}, device=name, feature=slug)}'
                    f'<div class="actions">'
                    f'<button class="btn" type="submit">{yes}</button>'
                    f'<a class="btn ghost" href="/device?name={q}&tab={slug}">'
                    f'Cancel</a></div></form></div>')
    elif preview is not None:
        # Safe mode (commit-confirm): offered for changes that could lock you
        # out. Not for 'update' (its reboot is intentional and would fight the
        # revert), and left unticked for a script that restarts the router:
        # the timer can fire while it boots and restore the backup, a second
        # restart.
        restarts = getattr(preview, "restarts", False)
        why_off = ('<div class="muted" style="margin:-4px 0 10px">Left off '
                   'because this script restarts the router: Safe mode could '
                   'find it still starting up and put the previous settings '
                   'back, which restarts it a second time.</div>'
                   if restarts else "")
        safe = ("" if slug == "update" else
                f'<label class="chk" style="display:block;margin:10px 0">'
                f'<input type="checkbox" name="safe_revert" value="1"'
                f'{"" if restarts else " checked"}> '
                f'<b>Safe mode</b> — a backup is taken and a safety timer is '
                f'set on the router <i>before</i> the change is sent. About '
                f'{_SAFE_CHECK_SECONDS} seconds later the router checks it can '
                f'still reach the hub and the server checks it can still log '
                f'in. If either fails, the router <b>puts its previous settings '
                f'back by itself</b> and restarts. Protects against locking '
                f'yourself out.</label>{why_off}')
        body = (f'<div class="box"><h2>Dry run — nothing has been written yet</h2>'
                f'<pre style="background:var(--surface-2);color:var(--text);border:1px solid var(--border);padding:12px;border-radius:8px;'
                f'white-space:pre-wrap">{esc(preview.diff_text())}</pre>'
                f'<form method="POST" action="{confirm_action}">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="apply" value="1">'
                f'{_hidden_from_multi(submitted or {}, device=name, feature=slug)}'
                f'{safe}'
                f'<div class="actions">'
                f'<button class="btn" type="submit">Confirm &amp; apply to the '
                f'router</button>'
                f'<a class="btn ghost" href="/device?name={q}&tab={slug}">Cancel'
                f'</a></div></form></div>')
    elif error:
        # A failed *live read* of the router (e.g. this tab's own settings)
        # must not also hide unrelated controls that don't need live router
        # data to render — the NextDNS.io enable/disable box in particular
        # (see _feature_tab_page, which hoists it out of the live-read try
        # block for exactly this reason).
        body = extra_html + _adopt_box(name, slug, feature, csrf, unmanaged)
    else:
        if summary_lines:
            sm = "".join(f'<li>{esc(s)}</li>' for s in summary_lines)
            state = (f'<div class="box"><h2>Current (managed by {esc(_BRAND)})</h2>'
                     f'<ul style="margin:0 0 0 18px">{sm}</ul></div>')
        else:
            state = ""
        if fields is not None and slug == "tunnel":
            # VPN grouping (make-main/add-member/remove-member/stop-main,
            # in extra_html) already pushes routes automatically — this tab
            # has nothing left to fill in, so a Preview/Apply button here
            # would only confuse people into thinking they need to click it.
            # (The DNS tab's own NextDNS panels, also extra_html, push their
            # own changes immediately too, same reasoning — that tab has no
            # "form" registered at all anymore, so fields is always None
            # there and it never reaches this branch in the first place.)
            ff = "".join(_field_html(d) for d in fields)
            form = (f'<div class="box"><h2>{esc(feature["title"])}</h2>'
                    f'<div class="fields">{ff}</div></div>')
        elif fields is not None:
            instant = slug not in _INSTANT_TOGGLE_OFF
            if not instant:
                fields = [{**d, "no_instant": True}
                          if d.get("type") == "toggle" else d
                          for d in fields]
            ff = "".join(_field_html(d) for d in fields)
            preview_btn = ('<button class="btn ghost" type="submit">'
                           'Preview changes (just show me)</button>'
                           if instant else
                           # The update tab's form only holds the channel;
                           # updating itself is the Update now box above.
                           '<button class="btn ghost" type="submit">Change '
                           'channel</button>' if slug == "update" else
                           '<button class="btn" type="submit">Preview changes '
                           '(dry-run)</button>')
            note = ('<p class="muted" style="font-size:12px;margin:10px 0 0">'
                    'Switches take effect as soon as you flip them &mdash; a '
                    'backup is taken first and the router puts itself back if '
                    'the change cuts it off. Preview only shows you what '
                    'would happen; it changes nothing.</p>' if instant else "")
            form = (f'<div class="box"><h2>{esc(feature["title"])}</h2>'
                    f'<form method="POST" action="/device/push" '
                    f'data-mm-instant-form="{"1" if instant else ""}">'
                    f'<input type="hidden" name="csrf" value="{csrf}">'
                    f'<input type="hidden" name="device" value="{esc(name)}">'
                    f'<input type="hidden" name="feature" value="{esc(slug)}">'
                    f'<div class="fields">{ff}</div>'
                    f'<div class="actions" style="margin-top:14px">{preview_btn}'
                    f'{extra_actions}</div>{note}</form></div>')
        else:
            form = ""  # read-only feature (e.g. Interfaces)
        body = (lead_html + form + state + extra_html
                + _adopt_box(name, slug, feature, csrf, unmanaged))

    # The SD-WAN tab gets an inline WAN-uplink editor (device metadata, so it
    # works even when the router is unreachable). Hidden during the confirm step.
    wan_editor = (_wan_uplink_editor(name, cfg, csrf, ifaces=wan_ifaces,
                                     online_ifaces=online_ifaces,
                                     detected_gateways=detected_gateways,
                                     failover_on=failover_on)
                  + _wan_test_box(name, list(cfg.wan.links), csrf)
                  if slug == "wan" and preview is None else "")
    logbox = _recent_log_box(recent or [], device=name)
    # What this tab is FOR now lives in the guide, one click away on the "?".
    # What stays here is the subset that is only useful at the moment of
    # action -- "include this server's IP or you lock yourself out" is no use
    # on a help page nobody has open.
    _w = guide_tabs.ONPAGE_WARNINGS.get(slug, "")
    intro = (f'<div class="fwarn" style="margin:-2px 0 14px">&#9888; {esc(_w)}'
             f'</div>' if _w else "")
    inner = (f'<div class="wrap" style="max-width:1100px">'
             f'<h1>{esc(name)} &middot; {esc(feature["title"])}</h1>{tabbar}'
             f'{_first_visit_tip(slug, user, csrf, seen_tips)}{intro}'
             f'{_facts_strip(facts or {})}{banner}{err}{report_html}'
             f'{wan_editor}{body}{logbox}'
             f'<p class="muted">These engines are experimental — every push is '
             f'dry-run-first and logged above so you can see exactly what the '
             f'router accepted or rejected.</p>'
             f'<p><a href="/device?name={q}">&larr; overview</a></p></div>')
    return _page(name + " · " + feature["title"],
                 _header(user, "/dashboard") + inner + _FEATURE_JS)


def _render_logs(user, push_rows, alert_rows) -> str:
    inner = (f'<div class="wrap" style="max-width:1100px"><h1>Activity log</h1>'
             f'<p class="muted">Every config-push (preview, apply, success and '
             f'failure) and every WAN/reachability alert (problem and recovery) '
             f'across all devices, newest first. Expand a push row for the full '
             f'diff and any error.</p>'
             f'{_activity_timeline_box(push_rows, alert_rows, device=None)}</div>')
    return _page("Activity log", _header(user, "/logs") + inner)


def _device_cap_text(used: int, limit: int) -> str:
    """'Your package allows N devices and you have M.' -- said the same way
    on the Devices page and on the page a refused add lands on."""
    return (f'Your package allows {limit} device{"" if limit == 1 else "s"} '
            f'and you have {used}.')


def _render_upgrade_wall(user, used: int, limit: int) -> str:
    """Where adding a device past the package's cap lands."""
    inner = (
        '<div class="wrap"><h1>Upgrade your package</h1>'
        '<div class="box" style="text-align:center;padding:40px 24px">'
        '<div style="font-size:48px;margin-bottom:16px">&#128274;</div>'
        '<h2 style="margin-top:0">You are at your device limit</h2>'
        f'<p class="muted">{_device_cap_text(used, limit)} Upgrade your '
        f'package to add more devices. The device was not added.</p>'
        '<p style="margin-top:24px">'
        '<a class="btn" href="/billing">Upgrade package</a> '
        '<a class="btn ghost" href="/devices">Back to devices</a>'
        '</p></div></div>')
    return _page("Upgrade your package", _header(user, "/devices") + inner)


def _render_devices(store, csrf, user, edit_name=None, msg="",
                    all_devs=None, org_count: int = 0, org_total: int = 0,
                    device_limit: int = 0, error: str = "",
                    extra_html: str = "") -> str:
    """The Devices page. `device_limit` is the company's packet cap, 0 for
    none; at the cap, the Add button becomes the way to a bigger packet."""
    if store is None:
        return _page("Devices", _header(user, "/devices") + '<div class="wrap">'
                     '<h1>Devices</h1><div class="box">Device management is not '
                     'enabled. Set <code>devices_db:</code> in the config.</div></div>')
    pre = (store.raw(edit_name) or {}) if edit_name else {}
    wan = pre.get("wan") or {}

    # Build inventory-style rows with live state merged in
    devs_by_name = {d["device"]: d for d in (all_devs or [])}
    _org_id = (user or {}).get("org_id")
    _db_names = (set(store.names_for_org(_org_id)) if _org_id is not None
                 else set(store.names()))
    all_names = sorted(_db_names | set(devs_by_name.keys()),
                       key=lambda x: x.lower())
    trows = ""
    for n in all_names:
        d = devs_by_name.get(n, {})
        f = d.get("facts") or {}
        sev = ("warn" if d.get("restarting") else
               _severity(d) if d else "crit")
        dot = {"ok": "#16a34a", "warn": "#d97706",
               "crit": "#dc2626"}.get(sev, "#dc2626")
        ver = f.get("version", "—")
        old = ver[:1] in ("5", "6")
        ver_html = (esc(ver) + (
            f' <a class="up" href="/device?name={quote(n)}&tab=update">'
            f'upgrade</a>' if old else ""))
        host = f.get("host") or (store.raw(n) or {}).get("host", "—")
        badge_lbl = ("online" if d.get("up") else
                     "restarting" if d.get("restarting") else "offline")
        upd = f.get("update_available")
        if upd is True:
            upd_html = '<span class="badge warn">Yes</span>'
        elif upd is False:
            upd_html = '<span class="muted">No</span>'
        else:
            upd_html = '<span class="muted">—</span>'
        trows += (
            f'<tr>'
            f'<td><span class="dot" style="background:{dot}"></span> '
            f'<a href="/device?name={quote(n)}"><b>{esc(n)}</b></a></td>'
            f'<td>{esc(f.get("model", "—"))}</td>'
            f'<td>{ver_html}</td>'
            f'<td class="muted">{esc(f.get("serial", "—"))}</td>'
            f'<td class="muted">{esc(host)}</td>'
            f'<td>{upd_html}</td>'
            f'<td><span class="badge {sev}">{badge_lbl}</span></td>'
            f'<td><div class="actions">'
            f'<a class="btn ghost" href="/device?name={quote(n)}">Open</a>'
            f'<a class="btn ghost" href="/devices?edit={quote(n)}" '
            f'onclick="event.preventDefault();'
            f'fetch(\'/devices?edit={quote(n)}\').then(r=>r.text()).then(function(h){{'
            f'var p=new DOMParser().parseFromString(h,\'text/html\');'
            f'var src=p.getElementById(\'edit-modal\');'
            f'var dst=document.getElementById(\'edit-modal\');'
            f'if(src&&dst){{dst.innerHTML=src.innerHTML;}}'
            f'document.getElementById(\'edit-modal\').classList.add(\'open\');}})">Edit</a>'
            f'{_mini_form("/devices/test", csrf, n, "Test", "btn ghost")}'
            f'{_mini_form("/devices/delete", csrf, n, "Delete", "btn red", n)}'
            f'</div></td>'
            f'</tr>')
    if not trows:
        trows = ('<tr><td colspan="8" class="muted" style="padding:16px">No devices '
                 'yet — click <b>Add device</b> to get started.</td></tr>')

    sources_sel = set(pre.get("client_count_sources") or ["bridge", "wireless"])
    src_boxes = "".join(
        f'<label><input type="checkbox" name="sources" value="{s}"'
        f'{" checked" if s in sources_sel else ""}> {s}</label>'
        for s in _CLIENT_SOURCES)
    checks_pre = pre.get("checks") or {}
    chk_boxes = "".join(
        f'<label><input type="checkbox" name="checks" value="{k}"'
        f'{" checked" if checks_pre.get(k, DEFAULT_CHECKS[k]) else ""}> {k}</label>'
        for k in DEFAULT_CHECKS)

    def v(key, d=""):
        return esc(pre.get(key, d))

    def field(label, inner_html, full=False):
        cls = "f full" if full else "f"
        return f'<div class="{cls}"><label class="f">{label}</label>{inner_html}</div>'

    fields = (
        field("Name", f'<input name="name" value="{v("name")}">')
        + field("Host / IP <span class='muted'>(leave BLANK to provision over "
                "the tunnel — no public IP; you'll get a script to paste and the "
                "device syncs itself. Only fill this for a directly-reachable "
                "router.)</span>",
                f'<input name="host" placeholder="leave blank to provision" '
                f'value="{v("host")}">')
        + field(f"API port <span class='muted'>(how {esc(_BRAND)} connects to monitor "
                "this router — blank = 8728, or 8729 with API-SSL)</span>",
                f'<input name="api_port" placeholder="8728" '
                f'value="{esc(str(pre.get("api_port", 8728)))}">')
        + field("API timeout <span class='muted'>(seconds; raise for slow boxes "
                "/ long scripts)</span>", f'<input name="timeout" '
                f'value="{esc(str(pre.get("timeout", 60)))}">')
        # No username/password here — the provisioning script creates the login
        # for you. (Existing creds are preserved untouched when you edit.)
        + field("Location <span class='muted'>(suburb and city, e.g. "
                "Umhlanga, Durban — the AI monitor looks for outages and "
                "load-shedding here when a line drops)</span>",
                f'<input name="location" maxlength="120" '
                f'placeholder="e.g. Umhlanga, Durban" value="{v("location")}">')
        + field("Security",
                f'<div class="chkrow">'
                f'<label class="chk"><input type="checkbox" name="use_ssl"'
                f'{" checked" if pre.get("use_ssl") else ""}> API-SSL</label>'
                f'<label class="chk"><input type="checkbox" name="verify_ssl"'
                f'{" checked" if pre.get("verify_ssl") else ""}> verify cert</label>'
                f'</div>')
        + field("WAN uplinks <span class='muted'>(top = highest priority; "
                "add as many as the router has)</span>",
                _wan_editor(wan.get("links") or []), full=True)
        + field("LAN subnets <span class='muted'>(comma-separated)</span>",
                f'<input name="lan_subnets" '
                f'value="{esc(",".join(pre.get("lan_subnets") or []))}">', full=True)
        + field("Monitor interfaces <span class='muted'>(comma; blank = auto)</span>",
                f'<input name="monitor_interfaces" '
                f'value="{esc(",".join(pre.get("monitor_interfaces") or []))}">',
                full=True)
        + field("Client-count sources",
                f'<div class="chips">{src_boxes}</div>', full=True)
        + field("Enabled checks", f'<div class="chips">{chk_boxes}</div>', full=True))

    msg_html = _flash(msg, error) + extra_html

    def _device_modal(modal_id, title, form_action, original_name, submit_lbl,
                      form_fields, intro=""):
        close_js = f"document.getElementById('{modal_id}').classList.remove('open')"
        return (
            f'<div id="{modal_id}" class="modal-backdrop">'
            f'<div class="modal">'
            f'<button class="modal-close" type="button" '
            f'onclick="{close_js}">&times;</button>'
            f'<h2>{title}</h2>'
            f'{intro}'
            f'<form method="POST" action="{form_action}">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="original_name" value="{esc(original_name)}">'
            f'<div class="fields">{form_fields}</div>'
            f'<div class="actions" style="margin-top:16px">'
            f'<button class="btn" type="submit">{submit_lbl}</button>'
            f'<button type="button" class="btn ghost" onclick="{close_js}">Cancel</button>'
            f'</div></form></div></div>')

    add_intro = ('<p class="muted" style="margin-top:0">Enter a <b>name</b> and click '
                 '<b>Add device</b> — you\'ll be taken to the Provision tab to generate '
                 'a script or connect directly.</p>')

    sources_add = set(["bridge", "wireless"])
    src_add = "".join(
        f'<label><input type="checkbox" name="sources" value="{s}"'
        f'{" checked" if s in sources_add else ""}> {s}</label>'
        for s in _CLIENT_SOURCES)
    chk_add = "".join(
        f'<label><input type="checkbox" name="checks" value="{k}"'
        f'{" checked" if DEFAULT_CHECKS[k] else ""}> {k}</label>'
        for k in DEFAULT_CHECKS)

    def vv(key, d="", p=None):
        return esc((p or {}).get(key, d))

    def field_add(label, inner_html, full=False):
        cls = "f full" if full else "f"
        return f'<div class="{cls}"><label class="f">{label}</label>{inner_html}</div>'

    add_fields = (
        field_add("Name", '<input name="name" value="">')
        + field_add("Host / IP <span class='muted'>(leave BLANK to provision over the tunnel)</span>",
                    '<input name="host" placeholder="leave blank to provision" value="">')
        + field_add("API port <span class='muted'>(blank = 8728)</span>",
                    '<input name="api_port" placeholder="8728" value="8728">')
        + field_add("API timeout <span class='muted'>(seconds)</span>",
                    '<input name="timeout" value="60">')
        + field_add("Security",
                    '<div class="chkrow"><label class="chk"><input type="checkbox" '
                    'name="use_ssl"> API-SSL</label><label class="chk"><input type="checkbox" '
                    'name="verify_ssl"> verify cert</label></div>')
        + field_add("WAN uplinks", _wan_editor([]), full=True)
        + field_add("LAN subnets <span class='muted'>(comma-separated)</span>",
                    '<input name="lan_subnets" value="">', full=True)
        + field_add("Monitor interfaces <span class='muted'>(comma; blank = auto)</span>",
                    '<input name="monitor_interfaces" value="">', full=True)
        + field_add("Client-count sources", f'<div class="chips">{src_add}</div>', full=True)
        + field_add("Enabled checks", f'<div class="chips">{chk_add}</div>', full=True))

    # At the packet's cap the add form is not rendered at all, so there is
    # nothing to fill in only to be refused at the end of it.
    at_limit = bool(device_limit) and org_total >= device_limit
    add_modal = ("" if at_limit else
                 _device_modal("add-modal", "Add a device", "/devices/save",
                               "", "Add device", add_fields, add_intro))
    edit_modal = _device_modal("edit-modal",
                               f"Edit: {esc(edit_name)}" if edit_name else "Edit device",
                               "/devices/save", edit_name or "",
                               "Save changes", fields)

    add_btn = (f'<a class="btn" href="/billing">Upgrade package</a>'
               if at_limit else
               f'<button class="btn" type="button" '
               f'onclick="document.getElementById(\'add-modal\')'
               f'.classList.add(\'open\')">Add device</button>')
    inv_table = (
        f'<div class="box">'
        f'<div style="display:flex;align-items:center;gap:12px;margin-bottom:12px">'
        f'<input id="iq" aria-label="Search devices" '
        f'placeholder="Search by name, model, version, serial…" '
        f'style="flex:1" onkeyup="invFilter()">'
        f'{add_btn}</div>'
        f'<table id="invt" style="width:100%">'
        f'<tr><th>Name</th><th>Model</th><th>RouterOS</th><th>Serial</th>'
        f'<th>Host / IP</th><th>Update available</th><th>Status</th><th>Actions</th></tr>'
        f'{trows}</table></div>')

    auto_open = ('<script>document.getElementById("edit-modal")'
                 '.classList.add("open");</script>') if edit_name else ""

    inv_js = ('<script>'
              'function invFilter(){var t=document.getElementById("iq")'
              '.value.toLowerCase();document.querySelectorAll("#invt tr").forEach('
              'function(r,i){if(i===0)return;r.style.display='
              'r.textContent.toLowerCase().indexOf(t)>=0?"":"none";});}'
              'document.addEventListener("click",function(e){'
              '["add-modal","edit-modal"].forEach(function(id){'
              'var m=document.getElementById(id);'
              'if(m&&e.target===m)m.classList.remove("open");});});'
              '</script>')

    plan_banner = ""
    if at_limit:
        plan_banner = (
            f'<div class="box" style="border-left:4px solid #d97706">'
            f'<b>You are at your device limit.</b> '
            f'{_device_cap_text(org_total, device_limit)} Upgrade your '
            f'package to add more devices. '
            f'<a href="/billing">Upgrade package &rarr;</a></div>')

    # Show active vs total count when there are waiting (never-connected) devices.
    count_note = ""
    if org_total > org_count:
        count_note = (f'<p class="muted" style="margin:0 0 12px">'
                      f'{org_count} active / {org_total} total '
                      f'({org_total - org_count} waiting for first connection)</p>')

    inner = (f'<div class="wrap" style="max-width:1200px"><h1>Devices</h1>'
             f'{msg_html}{plan_banner}{count_note}{inv_table}</div>'
             f'{add_modal}{edit_modal}{auto_open}')
    return _page("Devices", _header(user, "/devices") + inner + _WAN_JS + inv_js)


def _wan_link_row(idx, ep=None) -> str:
    ep = ep or {}
    dist = ep.get("distance") or ""
    return (f'<div class="wanrow"><span class="prio">{idx + 1}</span>'
            f'<input name="link_name" aria-label="ISP name" placeholder="ISP name (e.g. Vodacom)" '
            f'value="{esc(ep.get("name", ""))}">'
            f'<input name="link_iface" aria-label="Interface" placeholder="interface (ether1, lte1…)" '
            f'value="{esc(ep.get("interface", ""))}">'
            f'<input name="link_distance" aria-label="Priority (lower is preferred)" type="number" min="1" max="253" '
            f'placeholder="10, 11…" title="Route distance (optional). Blank '
            f'rows number themselves 10, 11, 12 down the list; lower wins." '
            f'style="width:70px" '
            f'value="{esc(str(dist))}">'
            f'<button type="button" class="btn ghost wandel" '
            f'onclick="this.parentNode.remove();wanReindex()">&times;</button></div>')


def _wan_editor(links) -> str:
    rows = list(links) or [{}, {}]  # start with two rows for a new device
    body = "".join(_wan_link_row(i, ep) for i, ep in enumerate(rows))
    return (f'<div id="wanlinks">{body}</div>'
            f'<button type="button" class="btn ghost" onclick="wanAdd()" '
            f'style="margin-top:4px">+ Add WAN link</button>'
            f'<template id="wantmpl">{_wan_link_row(0, {})}</template>')


_WAN_JS = """
<script>
 function wanReindex(){
   var i=1; document.querySelectorAll('#wanlinks .wanrow .prio')
     .forEach(function(p){p.textContent=i++;});
 }
 function wanAdd(){
   var t=document.getElementById('wantmpl');
   document.getElementById('wanlinks').appendChild(t.content.cloneNode(true));
   wanReindex();
 }
</script>"""


def _mini_form(action, csrf, name, label, cls, confirm=None) -> str:
    onsub = (f' onsubmit="{confirm_attr(f"Delete {confirm}?")}"'
             if confirm else "")
    return (f'<form class="inline" method="POST" action="{action}"{onsub}>'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="name" value="{esc(name)}">'
            f'<button class="{cls}" type="submit">{label}</button></form>')


def _clear_stale_offline(state_file, name) -> bool:
    """A successful hand-run connection test proves the device is up, so stop
    showing it as offline.

    The engine debounces reachability -- two consecutive good polls before a
    router counts as recovered -- which is right for unattended polling and
    wrong here. Someone who has just fixed a router, pressed Test and been
    told SUCCESS should not go on reading "offline" on the same screen for
    another two minutes; that contradiction is what makes a dashboard stop
    being believed. Confirmed live: a router was reachable, its test passed,
    and the inventory still called it offline.

    This is not bypassing the debounce, it is satisfying it: an operator
    pressing Test IS a confirmed observation of the same thing the probe
    measures, and a more direct one. Only ever clears a stale problem -- it
    never marks anything down, so a test cannot manufacture a false healthy
    state for a device it did not actually reach.
    """
    if not state_file:
        return False
    try:
        from .state import StateStore

        st = StateStore(state_file).load()
        cond = (st.data.get("devices", {}).get(name, {})
                .get("conditions", {}).get("reachability"))
        if not cond or cond.get("status") != "problem":
            return False
        cond["status"] = "ok"
        cond["since"] = time.time()
        cond["pending"] = None
        cond["pending_n"] = 0
        st.save()
        return True
    except Exception:  # noqa: BLE001 — a test result must never fail on this
        log.exception("could not clear stale offline state for %s", name)
        return False


def _render_test_result(name, ok, detail, user) -> str:
    color = "#16a34a" if ok else "#dc2626"
    inner = (f'<div class="wrap"><h1>Connection test: {esc(name)}</h1>'
             f'<div class="box"><p style="color:{color};font-weight:700">'
             f'{"SUCCESS" if ok else "FAILED"}</p><pre>{esc(detail)}</pre></div>'
             f'<p><a href="/devices">&larr; back to devices</a></p></div>')
    return _page("Test", _header(user, "/devices") + inner)


def _prom_label(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _render_prometheus(store, allowed=None) -> str:
    lines = []
    for device, metric, label, value, _ts in store.all_latest():
        if allowed is not None and device not in allowed:
            continue
        name = "mikromon_" + _PROM_SAFE.sub("_", metric)
        labels = (f'device="{_prom_label(device)}"'
                  + (f',name="{_prom_label(label)}"' if label else ""))
        lines.append(f"{name}{{{labels}}} {value}")
    return "\n".join(lines) + "\n"


# ============================ sessions =====================================
class SessionManager:
    def __init__(self):
        self._s: dict[str, dict] = {}
        self._p: dict[str, dict] = {}     # password right, code still to come

    def create(self, login: str) -> str:
        token = secrets.token_urlsafe(32)
        self._s[token] = {"login": login, "expires": time.time() + _SESSION_TTL,
                          "csrf": secrets.token_urlsafe(16)}
        return token

    def get(self, token: str):
        s = self._s.get(token or "")
        if not s:
            return None
        if s["expires"] < time.time():
            self._s.pop(token, None)
            return None
        s["expires"] = time.time() + _SESSION_TTL  # sliding window
        return s

    def destroy(self, token: str) -> None:
        self._s.pop(token or "", None)

    def destroy_others(self, logins, keep: str) -> int:
        """Sign one person out everywhere but here (`keep`), after their
        password changes. `logins` is every name they can sign in with.
        Returns how many sessions ended."""
        names = {n for n in logins if n}
        gone = [t for t, s in list(self._s.items())
                if t != keep and s.get("login") in names]
        for t in gone:
            self._s.pop(t, None)
        return len(gone)

    # Signed in with the password, waiting for the code from the phone.
    # Not a session: only POST /login/2fa takes one of these.
    def begin_2fa(self, login: str) -> str:
        now = time.time()
        self._p = {k: v for k, v in self._p.items() if v["expires"] > now}
        token = secrets.token_urlsafe(32)
        self._p[token] = {"login": login, "expires": now + _TWOFA_TTL,
                          "tries": 0}
        return token

    def get_2fa(self, token: str):
        p = self._p.get(token or "")
        if p and p["expires"] < time.time():
            self._p.pop(token, None)
            return None
        return p

    def end_2fa(self, token: str) -> None:
        self._p.pop(token or "", None)


# ============================ HTTP handler =================================
# A form post is a few KB; only these two take a file. Anything bigger is
# refused before it is read, so nobody can make the server hold gigabytes
# in memory by claiming a long body on the login page.
MAX_FORM_BYTES = 2 * 1024 * 1024
_UPLOAD_PATHS = frozenset({"/superadmin/backup/restore-upload",
                           "/superadmin/invoice-template"})


# ---- Wi-Fi sidecars --------------------------------------------------------
# Both features keep their own SQLite file beside devices.db (or beside the
# state file on older installs). They are opened per request, like the other
# sidecar stores: a long-lived web handler must not hold a connection that a
# background sync also writes.
def _wifi_sidecar_path(base, filename: str) -> str:
    root = os.path.dirname(os.path.abspath(base)) if base else os.getcwd()
    return os.path.join(root, filename)


def _capsman_connect(cfg):
    """A read-write RouterOS connection for a CAPsMAN action.

    Kept at module scope so the HTTP tests can stand in for a router: every
    route goes through this one seam, rather than reaching for librouteros
    directly in a dozen places.
    """
    from .push.api import PushApi
    from .push.runner import rw_device
    return PushApi(rw_device(cfg)).connect()


def _wifi_connect(cfg):
    """The same seam for provisioning a guest hotspot."""
    return _capsman_connect(cfg)


def _capsman_error_text(value) -> str:
    """Keep a router error readable but bounded; the renderer escapes it."""
    text = str(value or "")
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    return text[:1000]


def _wifi_enabled(row) -> bool:
    return str((row or {}).get("enabled", 1)).lower() in (
        "1", "on", "yes", "true")


def _wifi_flag(flat, key, default=0) -> int:
    raw = flat.get(key)
    if raw is None:
        return int(default)
    return 1 if str(raw).strip().lower() in ("1", "on", "yes", "true") else 0


def _wifi_clean_base(value) -> str:
    """A public URL safe to print in an attribute, or '' if it is not one.

    A Host header is ordinary input, not a trusted constant: quotes and
    whitespace must never survive into the portal preview's href.
    """
    text = str(value or "").strip()
    if not text or any(ch.isspace() or ch in "\"'<>" or ord(ch) < 32
                       for ch in text):
        return ""
    return text.rstrip("/")


def make_handler(metrics_db, state_file, auth: AuthStore | None,
                 sessions: SessionManager, secure_cookies=False,
                 metrics_token=None, devices_db=None, defaults=None,
                 push_log_db=None, access_cfg=None, billing_cfg=None,
                 smtp_cfg=None, config_path=None, alert_log_db=None,
                 rate_limit=True, admin_2fa=True, telegram_cfg=None,
                 provision_fetch_insecure=False):
    """`admin_2fa=False` lets the tests sign in as the platform admin
    without first setting up two-factor sign-in, which the website
    otherwise insists on for that account."""
    from .webguard import WebGuard
    # Requests per second per visitor (see webguard.py). The server's own
    # requests -- local tools, the tests -- are never limited.
    guard = WebGuard() if rate_limit else None
    defaults = defaults or {}
    access_cfg = access_cfg or {}
    billing_cfg = billing_cfg or {}
    from .backup import backups_dir_for
    backups_dir = backups_dir_for(config_path=config_path, devices_db=devices_db)
    billing = None
    # Where the last published rate is kept, so a restart does not lose it
    # and a provider outage does not stop a customer paying.
    try:
        from . import fxrate as _fx_mod
        _fx_mod.CACHE_PATH = os.path.join(
            os.path.dirname(os.path.abspath(devices_db)) if devices_db
            else os.getcwd(), "fxrate.json")
    except Exception:  # noqa: BLE001
        log.exception("could not set the exchange-rate cache path")

    if billing_cfg.get("db"):
        from .billing import BillingStore
        billing = BillingStore(billing_cfg["db"])
        # Renewal invoicing and payment reconciliation run here rather
        # than from cron: they need this same open database, and a
        # second process writing it is a race worth not having.
        if auth is not None:
            try:
                from . import billing_runner

                def _send_invoice(org_id, order_id, plan, amount, currency,
                                  period_end, due_days):
                    """Email one renewal invoice, carrying its pay link."""
                    from .notify.org_email import effective_smtp
                    link = billing_runner.pay_link(auth, order_id, _public_base(auth))
                    # Resolved per send, like every other mail this server
                    # writes: the relay set in Platform admin wins over
                    # config.yaml. This named a variable that does not exist
                    # in this scope, so every renewal invoice was raised and
                    # then failed to send with a NameError the runner logged
                    # and nobody saw.
                    _email_renewal(auth, effective_smtp(auth, smtp_cfg),
                                   org_id, order_id, plan, amount, currency,
                                   period_end, due_days, link,
                                   billing=billing)

                def _send_lapsed(order):
                    from .notify.org_email import effective_smtp
                    _email_upgrade_lapsed(
                        auth, effective_smtp(auth, smtp_cfg), order)

                def _send_reminder(org_id, stage):
                    """Chase an unpaid renewal with the link that pays it."""
                    from .notify.org_email import effective_smtp
                    return _email_reminder(
                        auth, billing, effective_smtp(auth, smtp_cfg), org_id,
                        stage, _public_base(auth))

                billing_runner.start(billing, auth, send=_send_invoice,
                                     lapsed_upgrade=_send_lapsed,
                                     remind=_send_reminder)
            except Exception:  # noqa: BLE001 - dashboard still starts
                log.exception("could not start the billing runner")
    # Safe mode's server half (push/safemode.py): logs back in after a change
    # to confirm it, and notices when a router had to put itself back.
    safemode = _start_safemode(devices_db, defaults, auth, smtp_cfg,
                               push_log_db)
    # The antivirus agents on customers' PCs (edr.py): their keys and what
    # they report. Beside devices.db; absent on a server without one.
    edr_store = None
    from . import edr as _edr
    if _edr.ENABLED and devices_db and auth is not None:
        try:
            from .edr import EdrStore, edr_path, start_feed_thread
            edr_store = EdrStore(edr_path(devices_db))
            # MalwareBazaar, once a key is saved on the Antivirus page.
            start_feed_thread(edr_store, auth)
        except Exception:  # noqa: BLE001 - the dashboard still starts
            log.exception("could not open the antivirus store")
    # Reports per company: two a second, bursts of 200. Generous for any real
    # office, and a ceiling on what a leaked key can write.
    from .webguard import TokenBuckets
    edr_limit = TokenBuckets(2.0, 200)
    # A public guest portal has no session to throttle it. Five attempts per
    # portal per address, refilling slowly: enough for a person to correct a
    # mistyped email, not enough to turn the splash page into a lead flood.
    portal_limit = TokenBuckets(0.2, 5)
    # The sign-up form's time stamp: signed with a key made at start-up, so a
    # bot cannot make one up. A form from before a restart is simply asked
    # to be filled in again.
    _stamp_key = secrets.token_bytes(32)

    def _signup_stamp(now: float | None = None) -> str:
        t = str(int(time.time() if now is None else now))
        mac = hmac.new(_stamp_key, t.encode(), "sha256").hexdigest()[:24]
        return f"{t}.{mac}"

    def _signup_looks_automated(flat: dict, now: float | None = None) -> str:
        """"" for a person; "trap" when the hidden field was filled in;
        otherwise why the time stamp was refused. People take more than a
        few seconds to fill in five fields; a page left open over two hours
        is asked to be filled in again rather than trusted."""
        if (flat.get("website") or "").strip():
            return "trap"
        t, _, mac = (flat.get("form_stamp") or "").partition(".")
        if not t.isdigit() or not hmac.compare_digest(
                mac, hmac.new(_stamp_key, t.encode(), "sha256").hexdigest()[:24]):
            return "no valid time stamp"
        age = (time.time() if now is None else now) - int(t)
        if age < _SIGNUP_MIN_SECONDS:
            return "sent too quickly"
        if age > 2 * 3600:
            return "page open too long"
        return ""

    # Wrong two-factor codes: {(login, address group): [times]} and
    # {login: [times]} (see _TWOFA_ADDR_MAX). Shared by every request thread.
    _twofa_fails: dict = {}
    _twofa_lock = threading.Lock()
    # One line test per router at a time (see _device_wan_test_post).
    _wan_tests: dict = {}
    _wan_tests_lock = threading.Lock()
    _pf_merchant_id = billing_cfg.get("payfast_merchant_id", "")
    _pf_merchant_key = billing_cfg.get("payfast_merchant_key", "")
    _pf_passphrase = billing_cfg.get("payfast_passphrase", "")
    _pf_sandbox = bool(billing_cfg.get("sandbox", False))

    class Handler(BaseHTTPRequestHandler):
        server_version = "mikromon"
        sys_version = ""

        def version_string(self):
            return self.server_version  # no Python version on show
        # An idle keep-alive or a stalled client gives its thread back after
        # this long instead of holding it for ever.
        timeout = 60

        def log_message(self, *_):
            pass

        def parse_request(self):
            """Every request passes here first: refused before any page is
            built if its sender is over the limit, or if it claims a body
            too big to be a form."""
            if not super().parse_request():
                return False
            path = urlparse(self.path).path
            wait = (guard.check(self.client_address[0], self.headers,
                                self.command, path) if guard else 0)
            if wait:
                return self._refuse(429, "Too many requests. Please wait "
                                         f"{wait} seconds and try again.",
                                    {"Retry-After": str(wait)})
            raw = (self.headers.get("Content-Length") or "0").strip()
            if not raw.isdigit():
                return self._refuse(400, "Bad Content-Length.")
            if int(raw) > MAX_FORM_BYTES and path not in _UPLOAD_PATHS:
                return self._refuse(413, "That request is too large.")
            return True

        def _refuse(self, code, text, headers=None):
            data = (text + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(data)
                except OSError:
                    pass
            return False

        # ---- low-level helpers ----
        def _send(self, code, body, ctype="text/plain; charset=utf-8", headers=None):
            # Inject grace-period banner into HTML responses when set. A
            # plain "<body>" match stopped firing once the sidebar redesign
            # started giving the tag its own attribute (<body class=
            # "has-sidebar">) — match any <body ...> opening tag instead.
            if (isinstance(body, str) and "text/html" in ctype
                    and getattr(self, "_grace_banner", "")):
                body = re.sub(r"<body[^>]*>",
                              lambda m: m.group(0) + self._grace_banner,
                              body, count=1)
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_HEAD(self):
            # Uptime monitors, link checkers and `curl -I` ask with HEAD, and
            # were answered 501. It is a GET without the body: everything
            # that writes a body looks at self.command first.
            self.do_GET()

        def do_PUT(self):
            return self._company_api_method("PUT")

        def do_PATCH(self):
            return self._company_api_method("PATCH")

        def do_DELETE(self):
            return self._company_api_method("DELETE")

        def _company_api_method(self, method):
            from .web_api import is_company_api_path
            path = urlparse(self.path).path
            if is_company_api_path(path):
                return self._company_api(method)
            return self._send(405, "method not allowed")

        def _serve_seo(self, path):
            """robots.txt, the sitemap and llms.txt, with this server's own
            address in them."""
            from . import web_seo
            base = _public_base(auth).rstrip("/") or (
                ("https" if self._is_https() else "http") + "://"
                + self.headers.get("Host", "localhost"))
            text = {"/robots.txt": web_seo.robots_txt,
                    "/sitemap.xml": web_seo.sitemap_xml,
                    "/llms.txt": lambda b: web_seo.llms_txt(b, _BRAND),
                    }[path](base)
            return self._send(200, text, web_seo.SEO_TYPES[path])

        def _not_found(self, user):
            """A way back for a person; plain text for a program."""
            if self.path.startswith("/api/"):
                return self._send(404, "not found")
            return self._send(404, _page("Page not found", _header(user, "") + (
                '<div class="wrap"><div class="box"><h1>Page not found</h1>'
                '<p>That address does not lead anywhere here. The link may '
                'be old, or a router may have been renamed.</p>'
                '<a class="btn" href="/dashboard">Back to the dashboard</a>'
                '</div></div>')), "text/html; charset=utf-8")

        def _send_file(self, code, path, ctype, headers=None):
            """Stream a file from disk in chunks rather than reading it
            fully into memory first — important for anything that could be
            large (e.g. the superadmin server-backup download), so serving
            it can't spike memory enough to get the process OOM-killed."""
            size = os.path.getsize(path)
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(size))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                with open(path, "rb") as fh:
                    shutil.copyfileobj(fh, self.wfile, length=1024 * 1024)

        def _redirect(self, location, headers=None, *, external=False,
                      code=303):
            location = safe_location(location, external=external)
            self.send_response(code)
            self.send_header("Location", location)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()

        def _is_https(self) -> bool:
            """Should the links on this page say https?

            Yes if the config says this server has TLS, and also yes if THIS
            request arrived over it -- which nginx states outright. Trusting
            the flag alone is how a correctly-certificated server hands out
            http:// links: install.sh leaves the flag false whenever the
            certificate was not yet in place on the first run, and nothing
            ever turns it back on.
            """
            return bool(secure_cookies) or self._request_is_https()

        def _request_is_https(self) -> bool:
            """mikromon itself never terminates TLS — install.sh's domain
            setup puts nginx in front for that, which always adds
            X-Forwarded-Proto. So this is the only reliable way to tell
            whether THIS particular request arrived over HTTPS (via the
            domain, through nginx) or plain HTTP (e.g. straight to the
            IP:8080, bypassing nginx entirely) — see _cookie_header."""
            return self.headers.get(
                "X-Forwarded-Proto", "").strip().lower() == "https"

        def _cookie_header(self, token, clear=False):
            attrs = f"{_COOKIE}={'' if clear else token}; HttpOnly; SameSite=Lax; Path=/"
            attrs += "; Max-Age=0" if clear else ""
            # secure_cookies (config) says "this server HAS HTTPS available at
            # all"; whether THIS cookie gets marked Secure also depends on
            # whether THIS request actually used it. A single global Secure
            # flag would make login via the server's own IP:8080 permanently
            # impossible even when a domain+HTTPS is also configured — the
            # browser silently refuses to send a Secure cookie back over
            # plain HTTP, which looks exactly like an endless login loop.
            # Requiring both keeps a plain-IP-only server (secure_cookies
            # never true) unaffected either way.
            if secure_cookies and self._request_is_https():
                attrs += "; Secure"
            return {"Set-Cookie": attrs}

        def _token(self):
            raw = self.headers.get("Cookie")
            if not raw:
                return None
            try:
                return SimpleCookie(raw)[_COOKIE].value
            except KeyError:
                return None

        def _session(self):
            return sessions.get(self._token())

        def _user(self):
            s = self._session()
            if not s:
                return None
            user = auth.get_user(s["login"])
            if user:
                user["org_name"] = auth.org_name(user.get("org_id"))
            else:
                # The login was deleted (its company removed, or taken off
                # the team) while this session was open. End the session:
                # left alive, /login saw a session and sent the browser to
                # /dashboard, which saw no user and sent it back -- for ever.
                sessions.destroy(self._token())
            return user

        def _form(self):
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length).decode("utf-8") if length else ""
            return {k: v[-1] for k, v in parse_qs(body, keep_blank_values=True).items()}, \
                   parse_qs(body, keep_blank_values=True)

        def _store(self):
            return MetricsStore(metrics_db)

        # ---- GET ----
        def do_GET(self):
            url = urlparse(self.path)
            path = url.path
            if path == "/health":
                return self._send(200, "ok")
            # The one-line install: a router fetching its script, once.
            if path.startswith("/provision/s/"):
                tok = _prov_link.token_from_path(path)
                if (not self._is_https() and self.client_address[0]
                        not in ("127.0.0.1", "::1")):
                    return self._send(403, "HTTPS required")
                hub_file = _hub_path(devices_db)
                hub = _hub_load(hub_file)
                script = _prov_link.take_script(hub, tok) if tok else None
                if tok:
                    _hub_save(hub_file, hub)
                if script is None:
                    return self._send(404, "not found")
                return self._send(200, script, "text/plain; charset=utf-8",
                                  headers={"Cache-Control": "no-store"})

            # Paying an invoice by card, from the link on the invoice. No
            # session: a customer who has to remember a password to pay
            # takes the bank transfer instead, and the bank transfer is the
            # one that needs a person at our end reading a statement.
            if path == "/pay":
                return self._serve_pay(url)

            # What crawlers and link previews read: they have no session.
            if path in ("/robots.txt", "/sitemap.xml", "/llms.txt"):
                return self._serve_seo(path)
            if path == "/og.jpg":
                from .web_seo import OG_IMAGE_FILE
                if not os.path.isfile(OG_IMAGE_FILE):
                    return self._send(404, "not found")
                return self._send_file(200, OG_IMAGE_FILE, "image/jpeg",
                                       {"Cache-Control": "public, max-age=86400"})

            # The artwork is served before any auth check: the landing page
            # and the login page both need it, and neither has a session.
            if path in ("/favicon.svg", "/favicon.ico", "/logo", "/logo.svg"):
                from . import brand as _brand
                root = os.path.dirname(os.path.abspath(devices_db)) \
                    if devices_db else ""
                if path.startswith("/favicon"):
                    ctype, blob = _brand.favicon_bytes()
                else:
                    ctype, blob = _brand.logo_bytes(root)
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(blob)))
                # Long enough to stop a refetch on every page, short enough
                # that replacing logo.svg shows up the same day.
                self.send_header("Cache-Control", "public, max-age=3600")
                self.end_headers()
                try:
                    self.wfile.write(b"" if self.command == "HEAD" else blob)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            # Terms & Conditions: public, so they can be read before signing
            # up or paying -- which is when they are agreed to.
            if path == "/terms":
                from .web_terms import render_terms
                contact = None
                try:
                    contact = auth.get_billing_contact() if auth else None
                except Exception:  # noqa: BLE001 - terms without a name
                    contact = None
                return self._send(200, render_terms(contact),
                                  "text/html; charset=utf-8")

            # The branded guest portal is public: a hotspot redirects a guest
            # here before they have (or can) log in to the dashboard. /guest/
            # is the URL the backend's login.html override emits; /portal/ is
            # the stable public address operators hand out.
            if path.startswith(("/portal/", "/guest/")):
                bits = path.strip("/").split("/")
                if len(bits) == 2:
                    slug = unquote(bits[1])
                    from . import guest_wifi as W
                    store = self._guest_wifi_store()
                    try:
                        portal = store.get_portal_by_slug(slug)
                    finally:
                        store.close()
                    if portal is None or not _wifi_enabled(portal):
                        return self._send(404, "not found")
                    q = parse_qs(url.query)
                    values = {k: q.get(k, [""])[0] for k in (
                        "link-login-only", "link-orig", "mac", "ip")}
                    values = {"link_login_only": values["link-login-only"],
                              "link_orig": values["link-orig"],
                              "client_mac": values["mac"],
                              "client_ip": values["ip"]}
                    try:
                        html = W.render_splash_html(portal, **values)
                    except W.GuestWifiError as exc:
                        # A malformed MAC/IP in the query must not turn the
                        # splash into a 500; show the reason and an empty field.
                        values["client_mac"] = ""
                        values["client_ip"] = ""
                        html = W.render_splash_html(
                            portal, error=str(exc), **values)
                    return self._send(
                        200, html, "text/html; charset=utf-8",
                        {"Cache-Control": "no-store"})

            # Also reachable directly for previewing the landing page in
            # isolation — the real entry point is "/" below.
            if path == "/landing":
                from .web_landing import render_landing
                return self._send(200, render_landing(
                    self._ai_on(), self._ai_news(),
                    _public_base(auth).rstrip("/")),
                                  "text/html; charset=utf-8")

            # "/" is the public marketing page (SaaS mode only — self-hosted/
            # no-auth installs keep "/" as the dashboard, handled below).
            # Someone already signed in gets sent straight to their dashboard
            # instead of the pitch, same as the /login and /signup guards.
            if path == "/" and auth is not None:
                if self._session():
                    return self._redirect("/dashboard")
                from .web_landing import render_landing
                return self._send(200, render_landing(
                    self._ai_on(), self._ai_news(),
                    _public_base(auth).rstrip("/")),
                                  "text/html; charset=utf-8")

            # No auth configured -> open dashboard (back-compat / demo without auth).
            if auth is None:
                store = self._store()
                ds = self._devstore()
                managed = ds is not None
                known = _visible_device_names(store, _load_state(state_file), ds)
                if ds:
                    ds.close()
                store.close()
                # Even with auth off, the devices DB stays authoritative in
                # web-managed mode so orphans never leak onto the open dashboard.
                allowed = sorted(known) if managed else None
                return self._serve_data(path, url, user=None, allowed=allowed)

            # The shared threat list, for antivirus agents. No session: the
            # company's agent key is the authority, as for their reports.
            if path == "/api/v1/edr/threats":
                return self._serve_edr_threats(url)

            # Company REST API: the caller's API key is the authority, not a
            # browser session. Bound to the key's company on every request.
            from .web_api import is_company_api_path
            if is_company_api_path(path):
                return self._company_api("GET")

            # "Choose your region" — other independent mikromon deployments a
            # visitor can jump to, superadmin-configured (Platform admin).
            # Public: shown before anyone's logged in, same as /signup/login.
            if path == "/regions":
                go = parse_qs(url.query).get("go", ["signup"])[0]
                return self._send(200, _render_region_picker(
                    auth.get_regions(), go, this_url="."),
                    "text/html; charset=utf-8")

            # Open self-signup: anyone can create a company account.
            if path == "/signup":
                if self._session():
                    return self._redirect("/dashboard")
                err = parse_qs(url.query).get("error", [""])[0]
                return self._send(200, _render_signup(
                    err, has_regions=bool(auth.get_regions()),
                    confirm_email=auth.count_users() > 0,
                    form_stamp=_signup_stamp()),
                    "text/html; charset=utf-8", {"Cache-Control": "no-store"})
            if path == "/signup/verify":
                if self._session():
                    return self._redirect("/dashboard")
                return self._signup_verify_page(url.query)
            # With no accounts yet, send first-time visitors to sign up.
            if auth.count_users() == 0 and path not in (
                    "/login", "/forgot", "/forgot/reset"):
                return self._redirect("/signup")

            if path == "/forgot":
                if self._session():
                    return self._redirect("/dashboard")
                err = parse_qs(url.query).get("error", [""])[0]
                return self._send(200, _render_forgot(err),
                    "text/html; charset=utf-8",
                    {"Cache-Control": "no-store"})
            if path == "/forgot/reset":
                if self._session():
                    return self._redirect("/dashboard")
                t = parse_qs(url.query).get("t", [""])[0]
                if not t or auth.pending_password_reset(t) is None:
                    return self._send(200, _render_forgot_invalid(),
                        "text/html; charset=utf-8",
                        {"Referrer-Policy": "no-referrer",
                         "Cache-Control": "no-store"})
                return self._send(200, _render_forgot_reset(t),
                    "text/html; charset=utf-8",
                    {"Referrer-Policy": "no-referrer",
                     "Cache-Control": "no-store"})
            if path == "/login":
                if self._session():
                    return self._redirect("/dashboard")
                q = parse_qs(url.query)
                err = {"1": "Invalid email or password.",
                       "2": "That sign-in took too long. Enter your password "
                            "again.",
                       "3": "Too many wrong codes. Enter your password "
                            "again."}.get(
                    q.get("error", [""])[0], "")
                notice = ("Your password has been updated. Sign in with "
                          "the new one."
                          if q.get("reset", [""])[0] == "1" else "")
                return self._send(200, _render_login(
                    err, has_regions=bool(auth.get_regions()), notice=notice),
                    "text/html; charset=utf-8")
            if path == "/logout":
                sessions.destroy(self._token())
                return self._redirect("/login", self._cookie_header("", clear=True))
            if path == "/metrics":
                return self._serve_metrics(url)

            user = self._user()
            if not user:
                if path.startswith("/api/"):
                    return self._send(401, '{"error":"unauthorized"}',
                                      "application/json")
                return self._redirect("/login")

            # Two-factor sign-in: platform admins, and everyone in a company
            # that asks for it, set it up before anything else opens. Ahead
            # of the billing guard, which would otherwise send a locked
            # company's member from the set-up page to /billing and back.
            if path == "/account/2fa":
                return self._account_2fa_page(user)
            if self._needs_2fa_setup(user):
                if path.startswith("/api/"):
                    return self._send(
                        403, '{"error":"two_factor_setup_required"}',
                        "application/json")
                return self._redirect("/account/2fa")

            # Billing guard: inject grace banner or redirect locked orgs.
            if billing:
                user = dict(user)
                user["_show_billing"] = True
                org_id = user.get("org_id")
            # Platform staff are never locked out by billing. The panel that
            # restores a suspended company sits behind this guard, so locking
            # a superadmin out of it takes the recovery path down along with
            # the thing it recovers -- and then nobody can undo it from the
            # UI at all. Their own company lapsing a trial was enough to
            # trigger it, long before there was a suspend button.
            if billing and not user.get("is_superadmin"):
                if billing.is_locked(org_id):
                    # An API caller is a script, not a person: bouncing it to
                    # an HTML billing page means it quietly parses a login
                    # form as data. 402 says the real reason in a way a
                    # client can act on.
                    if path.startswith("/api/"):
                        return self._send(
                            402,
                            '{"error":"account_suspended",'
                            '"detail":"This account is suspended pending '
                            'payment. Contact billing to restore access."}',
                            "application/json")
                    # The invoice too: a suspended company asking for it
                    # again needs to see what it owes, and where to pay.
                    if path not in ("/billing", "/billing/invoice",
                                    "/billing/invoice.pdf",
                                    "/billing/payslip.pdf"):
                        return self._redirect("/billing")
                elif billing.in_grace_period(org_id):
                    self._grace_banner = _grace_banner_html(
                        billing.days_left_in_grace(org_id),
                        auth.get_billing_contact() if auth else None)

            # Antivirus is in the sidebar of a company that uses the agent,
            # and nowhere else: a link to an empty page would be offering a
            # feature the company does not have. Platform admins have their
            # own page for every company's PCs.
            if (edr_store is not None and AuthStore.is_owner(user)
                    and not user.get("is_superadmin")
                    and edr_store.in_use(user.get("org_id"))):
                user = dict(user)
                user["_show_antivirus"] = True
            if path == "/antivirus":
                return self._serve_company_antivirus(user)
            if path == "/superadmin/antivirus/setup.exe":
                return self._serve_antivirus_setup(user)

            if path == "/superadmin/invoice-template":
                return self._serve_invoice_template(url, user)
            if path == "/superadmin/test-invoice":
                return self._serve_test_invoice(url, user)
            if path == "/billing/invoice":
                return self._serve_invoice(url, user)
            if path == "/billing/invoice.pdf":
                return self._serve_invoice_pdf(url, user)
            if path == "/billing/payslip.pdf":
                return self._serve_payslip_pdf(url, user)
            if path == "/billing":
                return self._serve_billing(url, user)
            if path == "/superadmin":
                return self._serve_superadmin(url, user)
            if path == "/superadmin/antivirus":
                return self._serve_antivirus(url, user)
            if path == "/superadmin/antivirus/isolate":
                return self._serve_isolate(url, user)
            if path == "/superadmin/backup/download":
                name = parse_qs(url.query).get("name", [""])[0]
                return self._serve_superadmin_backup_download(user, name)
            if path == "/device/backup/download":
                q = parse_qs(url.query)
                return self._device_backup_download(
                    user, q.get("device", [""])[0], q.get("file", [""])[0])
            if path == "/superadmin/diagnostics/download":
                return self._serve_superadmin_diagnostics_download(user)
            if path == "/account":
                q = parse_qs(url.query)
                org_data = auth.org(user["org_id"]) if auth else None
                # Owners see their packet and can move up from here; the
                # count is what makes "you are nearly full" honest.
                _own = AuthStore.is_owner(user)
                _csrf = self._session()["csrf"]
                return self._send(200, _render_account(
                    user, _csrf,
                    msg=q.get("ok", [""])[0], error=q.get("error", [""])[0],
                    org=org_data,
                    bill=(billing.get(user["org_id"])
                          if billing and _own else None),
                    device_count=(self._org_device_count(user["org_id"])
                                  if _own else 0),
                    yoco_on=self._yoco_live(),
                    twofa=self._twofa_view(user),
                    telegram_html=(_org_telegram.settings_box(
                        auth, user["org_id"], _csrf, telegram_cfg)
                        if auth and _own else ""),
                    api_html=(_api_keys_box(
                        user, _csrf,
                        auth.list_api_keys(user["org_id"]) if auth else [],
                        _public_base(auth).rstrip("/") or (
                            ("https" if self._is_https() else "http")
                            + "://" + (self.headers.get("Host")
                                       or "localhost")))
                        if auth and _own else "")),
                    "text/html; charset=utf-8")
            if path == "/guide":
                return self._send(200, _render_guide(user),
                                  "text/html; charset=utf-8")
            if path == "/admin":
                return self._serve_admin(user)
            if path == "/devices":
                return self._serve_devices(url, user)
            if path == "/device/guest-wifi/leads.csv":
                return self._device_guest_leads_csv(url, user)
            # The old top-level links predate per-router tabs. Keep them as
            # bookmarks: a manageable router lands on its own tab, everything
            # else lands on the dashboard instead of an org-wide page that no
            # longer exists.
            if path in ("/guest-wifi", "/capsman"):
                dev = parse_qs(url.query).get("device", [""])[0]
                tab = "guest-wifi" if path == "/guest-wifi" else "capsman"
                if dev and self._can_manage_device(user, dev):
                    return self._redirect(
                        f"/device?name={quote(dev)}&tab={tab}", code=302)
                return self._redirect("/dashboard", code=302)
            if path == "/logs":
                return self._serve_logs(user)

            store = self._store()
            ds = self._devstore()
            # Web-managed: return only this org's devices. YAML mode: all known.
            known = _visible_device_names(store, _load_state(state_file), ds,
                                          user["org_id"])
            if ds:
                ds.close()
            store.close()
            # allowed_devices adds anything another company has shared with
            # this person -- those are not in `known`, which is scoped to
            # their own org by design.
            allowed = AuthStore.allowed_devices(user, sorted(known))
            return self._serve_data(path, url, user=user, allowed=allowed)

        def _serve_data(self, path, url, user, allowed):
            store = self._store()
            try:
                state = _load_state(state_file)
                if path in ("/", "/dashboard"):
                    # "/" only reaches here in no-auth (self-hosted) mode —
                    # with auth configured, do_GET intercepts "/" earlier as
                    # the public landing page and sends logged-in visitors to
                    # /dashboard instead (see do_GET).
                    _sess = self._session()
                    _ig = {}
                    _ds = self._devstore()
                    if _ds is not None:
                        try:
                            for _n in (allowed if allowed is not None
                                       else _ds.names()):
                                _raw = _ds.raw(_n) or {}
                                _keys = _raw.get("ignored_suggestions") or []
                                if _keys:
                                    _ig[_n] = list(_keys)
                        finally:
                            _ds.close()
                    return self._send(200, _render_dashboard(
                        store, state, user, allowed,
                        csrf=(_sess["csrf"] if _sess else ""),
                        ignored=_ig,
                        seen_tips=(auth.seen_tips(user["login"])
                                   if auth else set()),
                        events=self._recent_account_events(allowed),
                        incidents=self._open_incidents()),
                        "text/html; charset=utf-8")
                # if path == "/inventory":
                #     return self._send(200, _render_inventory(store, state, user,
                #                       allowed), "text/html; charset=utf-8")
                if path == "/device/safemode-status":
                    # Polled by the page shown after a change (_CONFIRM_JS).
                    q = parse_qs(url.query)
                    dev = q.get("name", [""])[0]
                    if not self._can_manage_device(user, dev):
                        return self._send(403, "forbidden")
                    from .push.safemode import describe
                    entry = (safemode.status(dev, q.get("token", [""])[0]
                                             or None) if safemode else None)
                    return self._send(200, json.dumps(describe(entry)),
                                      "application/json")
                if path == "/device":
                    q = parse_qs(url.query)
                    dev = q.get("name", [""])[0]
                    ds = self._devstore()
                    known = _visible_device_names(
                        store, state, ds,
                        user["org_id"] if user else None)
                    if ds:
                        ds.close()
                    # A router shared from another company is deliberately
                    # not in `known` -- that list is scoped to this person's
                    # own org. `allowed` is the one that already accounts for
                    # shares, so it decides, and 404 stays for a name that
                    # exists nowhere.
                    shared_here = AuthStore.shared_with(user, dev) is not None
                    if dev not in known and not shared_here:
                        return self._send(404, "no such device")
                    if allowed is not None and dev not in allowed:
                        return self._send(403, "forbidden")
                    # Full device management for the owner AND any member the
                    # device is allocated to (they already passed the visibility
                    # gate above, so on this page viewing == managing).
                    can_manage = self._can_manage_device(user, dev)
                    tab = q.get("tab", [""])[0]
                    if tab in ("capsman", "guest-wifi"):
                        if not can_manage:
                            return self._send(403, "forbidden")
                        flash = q.get("ok", [""])[0]
                        error = q.get("error", [""])[0]
                        if tab == "capsman":
                            return self._device_capsman_page(
                                dev, user, flash=flash, error=error,
                                edit_ssid=q.get("edit_ssid", [""])[0])
                        return self._device_guest_wifi_page(
                            dev, user, flash=flash, error=error,
                            search=q.get("search", [""])[0])
                    if tab == "backups":
                        if not can_manage:
                            return self._send(403, "forbidden")
                        return self._device_backups_page(
                            dev, user, msg=q.get("msg", [""])[0],
                            scan=q.get("scan", [""])[0] == "1",
                            made=q.get("made", [""])[0])
                    if tab == "tempaccess":
                        if not can_manage:
                            return self._send(403, "forbidden")
                        return self._device_tempaccess_page(
                            dev, user, creds=None,
                            msg=q.get("msg", [""])[0],
                            error=q.get("error", [""])[0])
                    if tab == "provision":
                        if not can_manage:
                            return self._send(403, "forbidden")
                        return self._device_provision_page(
                            dev, user, msg=q.get("msg", [""])[0])
                    if tab == "share":
                        # Owner-only, and only for a router their OWN
                        # company holds. A guest who was given management
                        # of a shared router must not be able to pass it
                        # on -- access that spreads without the owner
                        # knowing is access nobody can revoke.
                        if not AuthStore.is_owner(user or {}):
                            return self._send(403, "forbidden")
                        if AuthStore.shared_with(user, dev) is not None:
                            return self._send(403, "forbidden")
                        return self._device_share_page(
                            dev, user, msg=q.get("ok", [""])[0],
                            error=q.get("error", [""])[0])
                    if tab:
                        from .push import FEATURES
                        if tab in FEATURES:
                            return self._feature_tab_page(
                                dev, user, tab, msg=q.get("msg", [""])[0],
                                error=q.get("error", [""])[0])
                    sess = self._session()
                    csrf = sess["csrf"] if sess else ""
                    # Diagnosis inputs: when did this device last change, and how
                    # many OTHER devices are down right now (wider-outage signal).
                    last_change = None
                    al = self._auditlog()
                    if al is not None:
                        last_change = al.last_change(dev)[0]
                    others_down = sum(
                        1 for dd in _all_devices(store, state, allowed)
                        if dd.get("device") != dev and not dd.get("up", True))
                    access_html = (self._access_box_html(
                        dev, csrf, staff=bool(user.get("is_superadmin")))
                                  if can_manage else "")
                    notice = (_safemode_notice(safemode.status(dev))
                              if safemode is not None and can_manage else "")
                    ai_html, inc_open = self._ai_box_for(dev, state, csrf,
                                                         can_manage)
                    return self._send(200, _render_device(store, state, dev, user,
                                      csrf, last_change=last_change,
                                      others_down=others_down,
                                      access_html=access_html,
                                      can_manage=can_manage,
                                      notice_html=notice, ai_html=ai_html,
                                      incident_open=inc_open),
                                      "text/html; charset=utf-8")
                if path == "/api/devices":
                    return self._send(200, json.dumps(
                        _all_devices(store, state, allowed), indent=2),
                        "application/json")
                if path == "/api/series":
                    q = parse_qs(url.query)
                    dev = q.get("device", [""])[0]
                    if allowed is not None and dev not in allowed:
                        return self._send(403, '{"error":"forbidden"}',
                                          "application/json")
                    rows = store.series(dev, q.get("metric", [""])[0],
                                        label=q.get("label", [""])[0],
                                        since=float(q.get("since",
                                                    [time.time() - 3600])[0]))
                    return self._send(200, json.dumps(
                        [{"ts": t, "value": v} for t, v in rows]),
                        "application/json")
                if path == "/metrics":  # only reached when auth is None
                    return self._send(200, _render_prometheus(store, allowed))
                return self._not_found(user)
            finally:
                store.close()

        def _serve_metrics(self, url):
            token = (parse_qs(url.query).get("token", [""])[0]
                     or self.headers.get("Authorization", "").removeprefix("Bearer "))
            ok = metrics_token and secrets.compare_digest(token, metrics_token)
            if not ok:
                user = self._user()
                if not AuthStore.is_admin(user or {}):
                    return self._send(401, "unauthorized\n",
                                      headers={"WWW-Authenticate": "Bearer"})
            store = self._store()
            try:
                return self._send(200, _render_prometheus(store, None))
            finally:
                store.close()

        def _serve_admin(self, user):
            if not AuthStore.is_admin(user):
                return self._send(403, "forbidden")
            ds = self._devstore()
            if ds is not None:
                known = ds.names_for_org(user["org_id"])
                ds.close()
            else:
                store = self._store()
                known = _known_devices(store, _load_state(state_file))
                store.close()
            q = parse_qs(urlparse(self.path).query)
            csrf = self._session()["csrf"]
            rw_box = ""
            if devices_db:
                hub = _hub_load(_hub_path(devices_db))
                rw_box = _roadwarrior_box(devices_db, hub, user["org_id"], csrf)
            return self._send(200, _render_admin(
                auth, known, csrf, user,
                msg=q.get("ok", [""])[0], error=q.get("error", [""])[0],
                roadwarrior_box=rw_box),
                "text/html; charset=utf-8")

        def _device_cap(self, user) -> int:
            """The most devices this user's company may have; 0 = no cap.

            No cap without billing on this server, and none for the platform
            superadmin, whose own company has no packet -- capping it at the
            free tier would lock the operator out of their own platform.
            """
            if not billing or not user or user.get("is_superadmin"):
                return 0
            org_id = user.get("org_id")
            if org_id is None:
                return 0
            try:
                return int(billing.device_limit(int(org_id)) or 0)
            except Exception:  # noqa: BLE001
                # A billing database that cannot be read is our fault, not
                # the customer's: log it, and do not block their devices.
                log.exception("could not read the device cap for org %s",
                              org_id)
                return 0

        def _org_device_count(self, org_id) -> int:
            """How many routers this company has. 0 if we cannot tell.

            Used wherever a page says "N of M devices in use" -- a wrong
            number here is worse than none, so a failure counts as unknown
            rather than guessing.
            """
            if not devices_db:
                return 0
            try:
                from .devices_store import DevicesStore as _DS
                _dsb = _DS(devices_db)
                try:
                    return len(_dsb.names_for_org(org_id))
                finally:
                    _dsb.close()
            except Exception:  # noqa: BLE001
                log.exception("could not count devices for org %s", org_id)
                return 0

        def _yoco_live(self) -> bool:
            """Both keys present. One alone cannot complete a payment."""
            y = auth.get_yoco() if auth else {}
            return bool(y.get("secret_key") and y.get("webhook_secret"))

        def _serve_billing(self, url, user):
            if not AuthStore.is_admin(user):
                return self._send(403, "forbidden")
            q = parse_qs(url.query)
            bill = billing.get(user["org_id"]) if billing else None
            contact = auth.get_billing_contact() if auth else None
            # The renewal invoice a company that has fallen behind still
            # owes, in full (billing.outstanding_renewal): shown, and paid,
            # the same way from every page.
            owed = billing.outstanding_renewal(user["org_id"]) if billing else None
            if billing and billing.is_locked(user["org_id"]):
                return self._send(200, _render_locked(
                    user, contact,
                    manual=billing.is_suspended(user["org_id"]),
                    csrf=self._session()["csrf"],
                    yoco_on=self._yoco_live(),
                    bill=bill,
                    org_name=(auth.org_name(user["org_id"])
                              if auth else ""), owed=owed,
                    msg=q.get("ok", [""])[0], error=q.get("error", [""])[0]),
                                  "text/html; charset=utf-8")
            pf_enabled = bool(_pf_merchant_id and _pf_merchant_key)
            # The page marks the packet that fits, which needs the real
            # count -- a recommendation based on nothing would be worse than
            # none, since the customer would trust it.
            dev_count = self._org_device_count(user["org_id"])
            # Card payment needs BOTH keys. With only the secret key we
            # could charge a customer and never hear that they paid,
            # which is worse than not offering the button at all.
            yoco_on = self._yoco_live()
            if billing:
                # The runner withdraws them every quarter hour; doing it here
                # as well means this page is never the one that is behind.
                try:
                    billing.lapse_upgrades()
                except Exception:  # noqa: BLE001
                    log.exception("could not lapse old upgrade invoices")
            orders = billing.orders_for_org(user["org_id"]) if billing else []
            # An unpaid upgrade invoice is paid from here as well as from its
            # email -- whoever pressed Change now is looking at this page.
            if yoco_on:
                from . import billing_runner
                base = _public_base(auth) or self._request_base()
                for o in orders:
                    if ((o.get("kind") == "upgrade"
                         or (owed and o["id"] == owed["id"]))
                            and o.get("status") not in (
                                "paid", "cancelled", "lapsed", "replaced")):
                        o["pay_link"] = billing_runner.pay_link(
                            auth, int(o["id"]), base)
            if owed:
                owed = next((o for o in orders if o["id"] == owed["id"]), owed)
            return self._send(200, _render_billing(
                user, bill, pf_enabled, self._session()["csrf"],
                msg=q.get("ok", [""])[0], error=q.get("error", [""])[0],
                contact=contact, device_count=dev_count,
                yoco_on=yoco_on, orders=orders, owed=owed),
                "text/html; charset=utf-8")

        def _serve_superadmin(self, url, user):
            if not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            q = parse_qs(url.query)
            orgs = auth.list_orgs_summary() if auth else []
            rows = []
            known_set: set = set()
            _ds = None
            if devices_db:
                try:
                    ms = self._store()
                    try:
                        known_set = set(_known_devices(ms,
                                                       _load_state(state_file)))
                    finally:
                        if ms:
                            ms.close()
                    from .devices_store import DevicesStore as _DS
                    _ds = _DS(devices_db)
                except Exception:
                    log.exception("superadmin: could not load device inventory")
            try:
                for org in orgs:
                    oid = org["id"]
                    bill = billing.get(oid) if billing else None
                    # Resolve billing_status so the render sees "grace"/"trial"/etc
                    if billing and bill:
                        status = billing.billing_status(oid)
                        bill = dict(bill)
                        bill["status"] = status
                    dev_count = 0
                    active_count = 0
                    if _ds is not None:
                        try:
                            org_names = set(_ds.names_for_org(oid))
                            dev_count = len(org_names)
                            active_count = sum(1 for n in org_names
                                               if n in known_set)
                        except Exception:
                            pass
                    has_sa = False
                    try:
                        has_sa = auth.org_has_superadmin(oid) if auth else False
                    except Exception:  # noqa: BLE001
                        pass
                    rows.append({**org, "bill": bill, "device_count": dev_count,
                                 "active_count": active_count,
                                 "has_superadmin": has_sa})
            finally:
                if _ds is not None:
                    _ds.close()
            open_quotes = []
            if billing:
                try:
                    open_quotes = billing.quote_requests()
                except Exception:
                    log.exception("superadmin: could not load quote requests")
            from .backup import list_backups
            backups = list_backups(backups_dir)
            from .email_settings import public_settings
            from .notify.org_email import effective_smtp
            saved_smtp = auth.get_smtp() if auth else None
            smtp_live = effective_smtp(auth, smtp_cfg) if auth else smtp_cfg
            smtp_settings = public_settings(saved_smtp, smtp_cfg)
            smtp_settings["test_to"] = (user.get("email") or "")
            hub_ip = hub_port = hub_pubkey_cur = ""
            router_count = 0
            if devices_db:
                hub_for_sa = _hub_load(_hub_path(devices_db))
                hub_ip = hub_for_sa.get("hub_ip", "")
                hub_port = str(hub_for_sa.get("listen_port", "") or "51820")
                hub_pubkey_cur = hub_for_sa.get("hub_pubkey", "")
                router_count = len(hub_for_sa.get("leases_meta") or {})
            _tunnel_rows, _tunnel_err = _tunnel_panel(devices_db)
            # Before the self-check, so the two agree: this request is
            # itself the evidence of where customers reach this server.
            _pay_base = _learn_public_base(
                auth, self.headers.get("Host", ""),
                self._is_https())
            _selfcheck = _server_selfcheck(
                devices_db, metrics_db, access_cfg, smtp_live,
                _RETENTION_DAYS_DEFAULT,
                config_path=config_path or "",
                runner_status=_billing_status() if billing else None,
                billing_db=billing_cfg.get("db", "") if billing else "",
                card_ready=_card_ready(auth) if billing else None,
                pay_base=_pay_base if billing else None)
            _up, _owed = _billing_lists(billing, auth)
            return self._send(200, _render_superadmin(
                user, rows, backups, self._session()["csrf"],
                upcoming=_up, outstanding=_owed,
                msg=q.get("ok", [""])[0],
                error=q.get("error", [""])[0],
                smtp=smtp_settings, billing_on=billing is not None,
                telegram_html=_web_telegram.settings_box(
                    auth.get_setting("telegram") if auth else None,
                    self._session()["csrf"],
                    _web_telegram.source(auth, telegram_cfg),
                    _web_telegram.covered_company(auth)),
                billing_contact=auth.get_billing_contact() if auth else None,
                runner_status=_billing_status() if billing else None,
                hub_ip=hub_ip, hub_port=hub_port, router_count=router_count,
                hub_pubkey=hub_pubkey_cur,
                regions=auth.get_regions() if auth else [],
                nextdns=auth.get_nextdns() if auth else {},
                quotes=open_quotes,
                tunnel_rows=_tunnel_rows, tunnel_err=_tunnel_err,
                selfcheck=_selfcheck,
                ai_html=self._ai_settings_html(),
                yoco=auth.get_yoco() if auth else {},
                public_base=_pay_base,
                dormant=(billing.all_dormant() if billing else []),
                offsite=self._offsite_view(),
                invoice_template_on=bool(_invoice_tpl.load()),
                invoice_template_warnings=_invoice_tpl.check(
                    _invoice_tpl.load()) if _invoice_tpl.load() else (),
                yoco_hook_url=(
                    ("https" if self._is_https() else "http") + "://"
                    + self.headers.get("Host", "")
                    + "/billing/yoco-webhook")),
                "text/html; charset=utf-8")

        def _backup_paths(self):
            from .backup import backup_paths
            return backup_paths(
                config_path=config_path, auth_db=auth.path if auth else None,
                devices_db=devices_db, metrics_db=metrics_db,
                push_log_db=push_log_db,
                billing_db=billing_cfg.get("db"),
                state_file=state_file,
                access_grants_file=access_cfg.get("grants_file"),
                alert_log_db=alert_log_db)

        def _serve_superadmin_backup_download(self, user, name):
            """Superadmin-only: download a previously-created backup archive
            by name. Only a bare, already-listed filename is accepted (see
            backup.is_safe_backup_name) so a crafted name can never read a
            file outside the backups directory."""
            if not user or not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            from .backup import is_safe_backup_name
            if not is_safe_backup_name(name):
                return self._send(400, "invalid backup name")
            path = os.path.join(backups_dir, name)
            if not os.path.isfile(path):
                return self._send(404, "no such backup")
            return self._send_file(200, path, "application/gzip",
                                   headers={"Content-Disposition":
                                            f'attachment; filename="{name}"'})

        def _serve_superadmin_diagnostics_download(self, user):
            """Superadmin-only: a plain-text dump of every device's live
            monitoring state (which checks are enabled, cached facts, the
            latest 'up' sample, and the full conditions dict) across every
            company on this server. Meant to be downloaded and handed to
            support/an assistant when the person running the server can't
            SSH in themselves — a substitute for asking them to type
            diagnostic commands into a web terminal."""
            if not user or not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            report = _build_diagnostics_report(
                auth, devices_db, state_file, metrics_db, defaults)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            return self._send(200, report, "text/plain; charset=utf-8",
                              headers={"Content-Disposition":
                                       f'attachment; filename="mikromon-diagnostics-{stamp}.txt"'})

        def _post_superadmin_billing(self, user):
            """Superadmin-only: manually assign a company's plan (device cap) —
            used when a client pays off-platform and we grant them a package."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if billing is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Billing is not enabled on this server."))
            try:
                org_id = int(flat.get("org_id", "0"))
            except (ValueError, TypeError):
                org_id = 0
            plan = flat.get("plan", "")
            try:
                if plan == "free":
                    billing.set_free(org_id)
                elif plan == "unlimited":
                    billing.set_unlimited(org_id)
                else:
                    billing.set_plan(org_id, plan)
            except Exception as exc:  # noqa: BLE001
                return self._redirect("/superadmin?error=" + quote(str(exc)))
            return self._redirect("/superadmin?ok=" +
                                  quote("Company plan updated."))

        def _post_paid_until(self, user):
            """Superadmin-only: correct a company's paid-up date (a 28th).

            Suspending and restoring never touch the date, and assigning a
            plan keeps a future one on purpose, so an account given a month
            too many had no way back from the panel.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if billing is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Billing is not enabled on this server."))
            try:
                org_id = int(flat.get("org_id", "0"))
            except (ValueError, TypeError):
                org_id = 0
            raw = (flat.get("date") or "").strip()
            if not org_id or not raw:
                return self._redirect("/superadmin?error=" + quote(
                    "Pick the date this company is paid up to."))
            try:
                end = billing.set_paid_until(
                    org_id, time.mktime(time.strptime(raw, "%Y-%m-%d")))
            except (ValueError, OverflowError) as exc:
                return self._redirect("/superadmin?error=" + quote(str(exc)))
            name = ""
            try:
                name = auth.org_name(org_id) if auth else ""
            except Exception:  # noqa: BLE001
                pass
            when = time.strftime("%d %b %Y", time.localtime(end))
            log.info("org %s (%s) paid-up date set to %s by superadmin %s",
                     org_id, name or "?", when, user.get("email", "?"))
            return self._redirect("/superadmin?ok=" + quote(
                f"{name or f'Company {org_id}'} is now paid up to {when}."))

        def _post_superadmin_delete_org(self, user):
            """Superadmin-only: delete a company for good. Only one that is
            suspended, has no router that ever reported in, holds no
            platform admin and is not the superadmin's own -- all checked
            here, whatever the page offered. Its logins, its devices that
            never connected, its Personal VPN peers and its billing status
            go; paid invoices stay as the record of money received."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            try:
                org_id = int(flat.get("org_id", "0"))
            except (ValueError, TypeError):
                org_id = 0
            name = (auth.org_name(org_id) if auth and org_id else "") or ""

            def refuse(why):
                return self._redirect("/superadmin?error=" + quote(why))

            if not org_id or not name:
                return refuse("Unknown company.")
            if org_id == user.get("org_id") or auth.org_has_superadmin(org_id):
                return refuse("That company holds a platform admin account "
                              "and cannot be deleted.")
            if billing is None or not billing.is_suspended(org_id):
                return refuse(f"{name} is not suspended. Only a suspended "
                              f"company can be deleted.")
            ds = self._devstore()
            try:
                names = list(ds.names_for_org(org_id)) if ds else []
                ms = self._store()
                try:
                    known = set(_known_devices(ms, _load_state(state_file)))
                finally:
                    if ms:
                        ms.close()
                active = [n for n in names if n in known]
                if active:
                    return refuse(
                        f"{name} still has {len(active)} device(s) that have "
                        f"reported in ({', '.join(sorted(active)[:3])}). "
                        f"Only a company with no active devices can be "
                        f"deleted.")
                for n in names:
                    self._shared_release(n)
                    ds.delete(n)
                    self._purge_device_data(n)
                    auth.drop_shares_for_device(n)
            finally:
                if ds:
                    ds.close()
            # Personal VPN peers of its people: tunnels into the hub that
            # nobody should still hold once their logins are gone.
            if devices_db:
                hub_file = _hub_path(devices_db)
                hub = _hub_load(hub_file)
                rws = hub.get("roadwarriors") or {}
                gone = [k for k, rw in rws.items()
                        if int((rw or {}).get("org_id") or 0) == org_id]
                if gone:
                    for k in gone:
                        rws.pop(k, None)
                    _hub_save(hub_file, hub)
                    _write_wg_peers(hub.get("wg_peers") or _WG_PEERS_DEFAULT,
                                    _hub_wg_leases(hub))
            emails = auth.delete_org(org_id)
            kept = billing.delete_org(org_id)
            # Its antivirus key would otherwise go on letting PCs report for
            # a company that no longer exists.
            if edr_store is not None:
                edr_store.purge_org(org_id)
            log.info("org %s (%s) DELETED by superadmin %s: %d login(s), %d "
                     "never-connected device(s); %d paid order(s) kept",
                     org_id, name, user.get("email", "?"), len(emails),
                     len(names), kept)
            return self._redirect("/superadmin?ok=" + quote(
                f"Deleted {name}: {len(emails)} login(s)"
                + (f" and {len(names)} device(s) that never connected"
                   if names else "")
                + " removed."
                + (f" Its {kept} paid invoice(s) are kept." if kept else "")))

        def _offsite_view(self):
            """Off-site backup settings and the last run, for Platform admin."""
            if auth is None:
                return None
            from . import offsite
            return {"settings": auth.get_setting("offsite") or {},
                    "status": offsite.read_status(os.path.dirname(
                        os.path.abspath(devices_db or auth.path)))}

        # ---- the antivirus agents on customers' PCs (edr.py) ----------------
        def _post_edr_alert(self):
            """An antivirus agent reporting what it found on a PC.

            Public, like /provision/join: the PC has no session. The bearer
            key is the authority, and it only ever speaks for its own
            company. Answers JSON the agent acts on: 200 taken; 401 key not
            known and 429 slow down (it keeps the report and tries again);
            400 unreadable and 413 too big (it drops it)."""
            from .edr import MAX_BODY, EventError, parse_event

            def answer(code, data, headers=None):
                return self._send(code, json.dumps(data), "application/json",
                                  headers)

            if edr_store is None:
                return answer(404, {"error": "antivirus_not_enabled"})
            # The key is checked before the body is read, so a caller without
            # one cannot make the server read anything.
            authz = self.headers.get("Authorization", "")
            key = authz[7:].strip() if authz[:7].lower() == "bearer " else ""
            org_id = edr_store.org_for_key(key) if key else None
            if org_id is None or auth.org(org_id) is None:
                return answer(401, {"error": "unknown_key"})
            length = int(self.headers.get("Content-Length", 0) or 0)
            if length > MAX_BODY:
                return answer(413, {"error": "too_large"})
            wait = edr_limit.take(str(org_id))
            if wait:
                return answer(429, {"error": "slow_down"},
                              {"Retry-After": str(max(1, int(wait + 0.999)))})
            raw = self.rfile.read(length) if length else b""
            try:
                ev = parse_event(json.loads(raw.decode("utf-8") or "null"))
            except (ValueError, EventError) as exc:
                return answer(400, {"error": "bad_event", "detail": str(exc)})
            from .webguard import WebGuard
            public_ip = WebGuard.client_ip(self.client_address[0],
                                           self.headers) or ""
            out = edr_store.record(org_id, ev, public_ip)
            if out["email"]:
                self._edr_email(out["id"], out["held"])
            return answer(200, {"ok": True})

        def _serve_edr_threats(self, url):
            """GET /api/v1/edr/threats?since=N: what changed on the shared
            threat list since the agent last asked, for its company's PCs.
            Paged; the agent asks again while `more` is true."""
            from .edr import SYNC_PAGE

            def answer(code, data, headers=None):
                return self._send(code, json.dumps(data), "application/json",
                                  headers)
            if edr_store is None:
                return answer(404, {"error": "antivirus_not_enabled"})
            authz = self.headers.get("Authorization", "")
            key = authz[7:].strip() if authz[:7].lower() == "bearer " else ""
            org_id = edr_store.org_for_key(key) if key else None
            if org_id is None or auth.org(org_id) is None:
                return answer(401, {"error": "unknown_key"})
            wait = edr_limit.take(str(org_id))
            if wait:
                return answer(429, {"error": "slow_down"},
                              {"Retry-After": str(max(1, int(wait + 0.999)))})
            since = parse_qs(url.query).get("since", ["0"])[0]
            items, rev, more = edr_store.threats_since(org_id, since,
                                                       SYNC_PAGE)
            return answer(200, {"rev": rev, "more": more, "items": items})

        def _edr_email(self, event_id, held) -> None:
            """Email the support team on a background thread: the agent is
            waiting for its answer, and a slow mail server must not make it
            give up and send the same report again."""
            from .edr import send_alert_email
            page = _public_base(auth)
            page = page.rstrip("/") + "/superadmin/antivirus" if page else ""

            def send():
                try:
                    send_alert_email(auth, smtp_cfg, edr_store, event_id, held,
                                     page)
                except Exception:  # noqa: BLE001
                    log.exception("antivirus alert %s: email failed", event_id)
            import threading
            threading.Thread(target=send, name="mikromon-edr-mail",
                             daemon=True).start()

        def _serve_antivirus(self, url, user):
            """Platform -> Antivirus: what the agents reported, who is told,
            and each company's key. Platform admins only: it shows every
            company's PCs."""
            if not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            if edr_store is None:
                return self._send(404, "The antivirus store is not enabled "
                                       "on this server (no devices_db).")
            from .edr import SETTING_FEED_KEY, SETUP_FILE, saved_recipients
            from .web_edr import render_antivirus
            q = parse_qs(url.query)
            events = edr_store.recent(100)
            return self._send(200, render_antivirus(
                user, self._session()["csrf"],
                orgs=auth.list_orgs_summary(), keys=edr_store.keys(),
                agents=edr_store.agents(), events=events,
                saved=saved_recipients(auth),
                fallback=auth.superadmin_emails(),
                isolations=edr_store.isolations(),
                msg=q.get("ok", [""])[0], error=q.get("error", [""])[0],
                base_url=self._antivirus_base(),
                setup_ready=os.path.isfile(SETUP_FILE),
                threats={
                    "counts": edr_store.threat_counts(),
                    "pending": edr_store.pending_threats(),
                    "recent": edr_store.recent_threats(),
                    "verdicts": edr_store.threats_for(
                        e.get("sha256") for e in events),
                    "feed_key": bool(auth.get_setting(SETTING_FEED_KEY)),
                    "feed": {k: edr_store.meta(k) for k in (
                        "feed_ok", "feed_tried", "feed_error", "feed_added",
                        "feed_seen")}}),
                "text/html; charset=utf-8")

        def _antivirus_base(self) -> str:
            """The address agents report to: this server as the public
            sees it."""
            return _public_base(auth) or (
                ("https" if self._is_https() else "http") + "://"
                + self.headers.get("Host", ""))

        def _serve_antivirus_setup(self, user):
            """The Windows setup, for the support team who hold the keys.
            Nothing secret is in it -- it asks for the key when it runs."""
            if not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            from .edr import SETUP_FILE, SETUP_NAME
            if edr_store is None or not os.path.isfile(SETUP_FILE):
                return self._send(404, "The Windows setup is not on this "
                                       "server. Build it with "
                                       "agent/build_windows.py.")
            return self._send_file(
                200, SETUP_FILE, "application/vnd.microsoft.portable-executable",
                headers={"Content-Disposition":
                         f'attachment; filename="{SETUP_NAME}"',
                         "Cache-Control": "no-store"})

        def _serve_company_antivirus(self, user):
            """A company's own antivirus page: what the agents on its PCs
            reported. Read-only -- the support team holds the keys and acts
            on the alerts -- and only ever the owner's own company."""
            if edr_store is None:
                return self._send(404, "not found")
            if not AuthStore.is_owner(user):
                return self._send(403, "forbidden")
            from .web_edr import render_company_antivirus
            org_id = user.get("org_id")
            return self._send(200, render_company_antivirus(
                user, org_name=user.get("org_name", ""),
                agents=edr_store.agents(org_id),
                events=edr_store.recent(100, org_id),
                isolations=edr_store.isolations(org_id)),
                "text/html; charset=utf-8")

        def _org_routers(self, org_id) -> list:
            """The company's routers, by name: where one of its PCs can be
            isolated."""
            ds = self._devstore()
            if ds is None:
                return []
            try:
                return list(ds.names_for_org(org_id))
            finally:
                ds.close()

        def _edr_pc(self, org_raw, agent_id):
            """(org_id, the PC's row or None) from a form or a link."""
            try:
                org_id = int(org_raw or 0)
            except (TypeError, ValueError):
                org_id = 0
            return org_id, edr_store.agent(org_id, agent_id or "")

        def _serve_isolate(self, url, user):
            """Platform -> Antivirus -> Isolate: choose the router."""
            if not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            if edr_store is None:
                return self._send(404, "not found")
            q = parse_qs(url.query)
            org_id, agent = self._edr_pc(q.get("org", [""])[0],
                                         q.get("agent", [""])[0])
            if agent is None:
                return self._redirect("/superadmin/antivirus?error=" + quote(
                    "That PC has not reported here, or is no longer listed."))
            return self._isolate_form(user, org_id, agent)

        def _isolate_form(self, user, org_id, agent, *, ip="", device="",
                          error=""):
            from .web_edr import render_isolate_form
            return self._send(200, render_isolate_form(
                user, self._session()["csrf"], org_id=org_id,
                org_name=auth.org_name(org_id) or "", agent=agent,
                routers=self._org_routers(org_id), ip=ip, device=device,
                error=error), "text/html; charset=utf-8")

        def _post_isolate(self, user):
            """Cut a PC off the network at its router: a preview of exactly
            what is sent first, and only on the second step is it sent."""
            flat, refused = self._antivirus_form(user)
            if flat is None:
                return refused
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .push.isolate import (IsolateError, check_ip,
                                       clear_connections, connection_ids,
                                       isolate_plan, on_router_network)
            from .web_edr import render_isolate_preview
            org_id, agent = self._edr_pc(flat.get("org"), flat.get("agent"))
            if agent is None:
                return self._redirect("/superadmin/antivirus?error=" + quote(
                    "That PC has not reported here, or is no longer listed."))
            device = flat.get("device", "")
            ip = flat.get("ip", "")

            def again(error):
                return self._isolate_form(user, org_id, agent, ip=ip,
                                          device=device, error=error)
            if device not in self._org_routers(org_id):
                return again("Choose one of the company's routers.")
            try:
                ip = check_ip(ip)
            except IsolateError as exc:
                return again(str(exc))
            raw = self._device_raw(device)
            if raw is None:
                return again(f"{device} is not in EasyMikroTik any more.")
            cfg = build_device(raw, defaults)
            pc = agent.get("hostname") or agent["agent_id"]
            hub_host = urlparse(_public_base(auth)).hostname or ""
            uname = user.get("login", "")
            apply = flat.get("step") == "apply"
            audit = self._auditlog()
            dev = rw_device(cfg)
            api = PushApi(dev)
            try:
                api.connect()
                plan = isolate_plan(cfg.name, api, ip=ip,
                                    agent_id=agent["agent_id"], label=pc,
                                    hub_host=hub_host)
                Pusher(cfg, api, dry_run=not apply, audit=audit,
                       user=uname).apply(plan, feature="isolate")
                if not apply:
                    try:
                        open_now = len(connection_ids(api, ip))
                    except PushError:
                        open_now = 0
                    return self._send(200, render_isolate_preview(
                        user, self._session()["csrf"], org_id=org_id,
                        org_name=auth.org_name(org_id) or "", agent=agent,
                        device=device, ip=ip, diff=plan.diff_text(),
                        on_network=on_router_network(api, ip),
                        connections=open_now, hub_host=hub_host),
                        "text/html; charset=utf-8")
                cleared = clear_connections(api, ip)
            except (DeviceError, PushError, IsolateError) as exc:
                return again(f"{exc}" if apply else
                             f"Could not read {device}, so nothing was sent: "
                             f"{exc}")
            finally:
                dev.close()
                if audit:
                    audit.close()
            edr_store.set_isolated(org_id, agent["agent_id"], device, ip,
                                   uname)
            log.info("antivirus: %s (%s) at org %s isolated on %s by %s", pc,
                     ip, org_id, device, uname)
            return self._redirect("/superadmin/antivirus?ok=" + quote(
                f"{pc} is cut off the network at {device}"
                + (f", and its {cleared} open connection"
                   f"{'' if cleared == 1 else 's'} cleared." if cleared
                   else ".")))

        def _post_release(self, user):
            """Let an isolated PC back on: remove what isolating added."""
            flat, refused = self._antivirus_form(user)
            if flat is None:
                return refused
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .push.isolate import LIST, release_plan
            back = "/superadmin/antivirus"
            org_id, agent = self._edr_pc(flat.get("org"), flat.get("agent"))
            agent_id = flat.get("agent", "")
            pc = (agent or {}).get("hostname") or agent_id
            iso = edr_store.isolations(org_id).get((org_id, agent_id))
            if iso is None:
                return self._redirect(back + "?ok=" + quote(
                    f"{pc} was not isolated."))
            raw = self._device_raw(iso["device"])
            if raw is None:
                edr_store.clear_isolated(org_id, agent_id)
                return self._redirect(back + "?error=" + quote(
                    f"{iso['device']} is no longer in EasyMikroTik, so nothing "
                    f"could be sent to it, and {pc} is no longer listed as "
                    f"isolated. If that router is still in use, remove "
                    f"{iso['ip']} from its address list {LIST} by hand."))
            cfg = build_device(raw, defaults)
            audit = self._auditlog()
            dev = rw_device(cfg)
            api = PushApi(dev)
            try:
                api.connect()
                plan = release_plan(cfg.name, api, agent_id=agent_id, label=pc)
                Pusher(cfg, api, dry_run=False, audit=audit,
                       user=user.get("login", "")).apply(plan,
                                                        feature="isolate")
            except (DeviceError, PushError) as exc:
                return self._redirect(back + "?error=" + quote(
                    f"Could not release {pc} on {iso['device']}: {exc}. It is "
                    f"still isolated."))
            finally:
                dev.close()
                if audit:
                    audit.close()
            edr_store.clear_isolated(org_id, agent_id)
            log.info("antivirus: %s at org %s released on %s by %s", pc,
                     org_id, iso["device"], user.get("login", ""))
            return self._redirect(back + "?ok=" + quote(
                f"{pc} can use the network again."))

        def _antivirus_form(self, user):
            """(form, None) for a superadmin with a valid CSRF token, else
            (None, the refusal already sent)."""
            if not (user and user.get("is_superadmin")):
                return None, self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return None, self._send(400, "bad csrf token")
            if edr_store is None:
                return None, self._send(404, "antivirus not enabled")
            return flat, None

        def _post_antivirus_recipients(self, user):
            """Who the support team's alert emails go to."""
            flat, refused = self._antivirus_form(user)
            if flat is None:
                return refused
            from .edr import SETTING_RECIPIENTS, parse_recipients
            back = "/superadmin/antivirus"
            try:
                emails = parse_recipients(flat.get("recipients", ""))
            except ValueError as exc:
                return self._redirect(back + "?error=" + quote(str(exc)))
            auth.set_setting(SETTING_RECIPIENTS, emails)
            return self._redirect(back + "?ok=" + quote(
                "Saved. Antivirus alerts go to " + ", ".join(emails) + "."
                if emails else
                "Saved. With no addresses set, antivirus alerts go to the "
                "platform admins."))

        def _post_antivirus_threat(self, user):
            """The support team's word on a file, for every company's PCs:
            block it, call it safe (agents free it from quarantine), take it
            off the list, or add one by its fingerprint."""
            flat, refused = self._antivirus_form(user)
            if flat is None:
                return refused
            back = "/superadmin/antivirus"
            verdict = {"block": "malicious", "add": "malicious",
                       "safe": "safe", "remove": "removed"}.get(
                flat.get("action", ""))
            if verdict is None:
                return self._redirect(back + "?error=" + quote(
                    "Unknown action."))
            try:
                entry = edr_store.set_verdict(
                    flat.get("sha256", ""), verdict,
                    user.get("email", "") or "support",
                    name=flat.get("name", ""))
            except ValueError as exc:
                return self._redirect(back + "?error=" + quote(str(exc)))
            log.info("antivirus: %s marked %s by %s", entry["sha256"],
                     verdict, user.get("email", "?"))
            short = entry["sha256"][:12]
            return self._redirect(back + "?ok=" + quote({
                "malicious": f"{short}... is blocked on every PC. Agents "
                             f"pick it up within 15 minutes.",
                "safe": f"{short}... is marked safe. Agents stop flagging "
                        f"it, and put it back where they had quarantined "
                        f"it, within 15 minutes.",
                "removed": f"{short}... is off the list.",
            }[verdict]))

        def _post_antivirus_feed(self, user):
            """The MalwareBazaar feed: save or remove the abuse.ch key, or
            import now rather than waiting for the next timed one."""
            flat, refused = self._antivirus_form(user)
            if flat is None:
                return refused
            from .edr import SETTING_FEED_KEY, run_feed
            back = "/superadmin/antivirus"
            action = flat.get("action", "")
            if action == "clear":
                auth.set_setting(SETTING_FEED_KEY, "")
                return self._redirect(back + "?ok=" + quote(
                    "The feed is off. What it added stays until it ages "
                    "off."))
            if action == "save":
                key = flat.get("key", "").strip()
                if not key or len(key) > 200 or any(c.isspace() for c in key):
                    return self._redirect(back + "?error=" + quote(
                        "Paste the Auth-Key from auth.abuse.ch."))
                auth.set_setting(SETTING_FEED_KEY, key)
            elif action != "import":
                return self._redirect(back + "?error=" + quote(
                    "Unknown action."))
            ok, message = run_feed(edr_store, auth)
            return self._redirect(back + ("?ok=" if ok else "?error=")
                                  + quote(message))

        def _post_antivirus_key(self, user):
            """Make (or replace) a company's agent key, or remove it. A new
            key is shown once, on the page this returns, and never again."""
            flat, refused = self._antivirus_form(user)
            if flat is None:
                return refused
            back = "/superadmin/antivirus"
            try:
                org_id = int(flat.get("org_id", "0"))
            except (TypeError, ValueError):
                org_id = 0
            name = auth.org_name(org_id) if org_id else ""
            if not name:
                return self._redirect(back + "?error=" + quote(
                    "Unknown company."))
            if flat.get("action") == "revoke":
                edr_store.revoke_key(org_id)
                log.info("antivirus key for org %s removed by %s", org_id,
                         user.get("email", "?"))
                return self._redirect(back + "?ok=" + quote(
                    f"{name}'s key is removed. Its PCs can no longer report."))
            replaced = org_id in edr_store.keys()
            key = edr_store.new_key(org_id)
            log.info("antivirus key for org %s %s by %s", org_id,
                     "replaced" if replaced else "made",
                     user.get("email", "?"))
            from .edr import SETUP_FILE
            from .web_edr import render_new_key
            return self._send(200, render_new_key(
                user, name, key, self._antivirus_base(), replaced,
                setup_ready=os.path.isfile(SETUP_FILE)),
                              "text/html; charset=utf-8",
                              {"Cache-Control": "no-store"})

        def _post_superadmin_offsite(self, user):
            """Platform admin -> Off-site backups: save, test the upload,
            make a key pair, or back up now."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            from . import offsite
            back = "/superadmin"
            s = dict(auth.get_setting("offsite") or {})
            for k in ("bucket", "region", "prefix", "access_key", "endpoint",
                      "recipient"):
                if k in flat:
                    s[k] = (flat.get(k) or "").strip()
            if (flat.get("secret_key") or "").strip():
                s["secret_key"] = flat["secret_key"].strip()
            s["enabled"] = flat.get("enabled") == "1"
            action = flat.get("action") or "save"
            if s.get("recipient"):
                try:
                    offsite.parse_recipient(s["recipient"])
                except ValueError as exc:
                    return self._redirect(back + "?error=" + quote(
                        f"The encryption key is not valid: {exc}.")
                        + "#offsite")
            if action == "genkey":
                identity, recipient = offsite.generate_identity()
                s["recipient"] = recipient
                auth.set_setting("offsite", s)
                log.info("off-site backup key pair made by %s",
                         user.get("email", "?"))
                return self._send(200, _page("Backup key", _header(
                    user, "/superadmin") + '<div class="wrap">'
                    + _render_offsite_key(identity, recipient, sess["csrf"])
                    + '</div>'), "text/html; charset=utf-8",
                    {"Cache-Control": "no-store"})
            auth.set_setting("offsite", s)
            if action == "test":
                problem = offsite.test_upload(s)
                if problem:
                    return self._redirect(back + "?error=" + quote(
                        f"Saved, but the test upload failed: {problem}")
                        + "#offsite")
                return self._redirect(back + "?ok=" + quote(
                    "Saved, and a test file reached the storage.")
                    + "#offsite")
            if action == "runnow":
                problem = offsite.settings_problem(s)
                if problem or not s.get("enabled"):
                    return self._redirect(back + "?error=" + quote(
                        problem or "Switch on Back up every night first.")
                        + "#offsite")
                try:
                    offsite.request_run(os.path.dirname(os.path.abspath(
                        devices_db or auth.path)))
                except OSError as exc:
                    return self._redirect(back + "?error=" + quote(
                        f"Could not start it: {exc}") + "#offsite")
                return self._redirect(back + "?ok=" + quote(
                    "Backup started. The result shows here in a minute or "
                    "two (refresh).") + "#offsite")
            return self._redirect(back + "?ok=" + quote(
                "Off-site backup settings saved.") + "#offsite")

        def _post_superadmin_suspend(self, user, restore: bool = False):
            """Superadmin-only: cut a company off for non-payment, or let them
            back in once they have paid.

            The plan and device cap are left untouched either way, so a
            customer who pays is working again on the next click rather than
            waiting for someone to rebuild their account from memory.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if billing is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Billing is not enabled on this server."))
            try:
                org_id = int(flat.get("org_id", "0"))
            except (ValueError, TypeError):
                org_id = 0
            if not org_id:
                return self._redirect("/superadmin?error=" + quote("Unknown company."))
            # Platform staff are exempt from the billing lockout, so marking
            # their company suspended would set a status nothing honours --
            # the badge would say Suspended while they carried on working.
            # Refuse it rather than display a state that is not true.
            if not restore and auth is not None:
                try:
                    staff_org = auth.org_has_superadmin(org_id)
                except Exception:  # noqa: BLE001
                    staff_org = org_id == user.get("org_id")
                if staff_org:
                    return self._redirect("/superadmin?error=" + quote(
                        "That company holds a platform admin account, which "
                        "is exempt from billing lockout — suspending it "
                        "would show a status that has no effect."))
            name = ""
            try:
                name = auth.org_name(org_id) if auth else ""
            except Exception:  # noqa: BLE001
                pass
            try:
                if restore:
                    billing.unsuspend(org_id)
                else:
                    billing.suspend(org_id)
            except Exception as exc:  # noqa: BLE001
                return self._redirect("/superadmin?error=" + quote(str(exc)))
            log.info("org %s (%s) %s by superadmin %s", org_id, name or "?",
                     "restored" if restore else "SUSPENDED",
                     user.get("email", "?"))
            what = ("Access restored for " if restore
                    else "Suspended — access and alerts stopped for ")
            return self._redirect("/superadmin?ok=" +
                                  quote(what + (name or f"org {org_id}") + "."))

        def _ai_settings_html(self) -> str:
            """Platform admin -> AI monitor box, with the last day's usage."""
            if auth is None:
                return ""
            import importlib.util
            from .web_ai import ai_settings_box
            usage = {}
            st = self._incidents()
            if st is not None:
                try:
                    usage = st.ai_usage(time.time() - 86400)
                finally:
                    st.close()
            return ai_settings_box(
                auth.get_ai(), usage, self._session()["csrf"],
                sdk_ok=importlib.util.find_spec("anthropic") is not None)

        def _post_superadmin_ai(self, user):
            """Superadmin-only: the AI monitor's settings. A blank key keeps
            the saved one (the field is masked, like the SMTP password)."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if auth is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Auth store is not enabled."))

            def num(key, lo, hi, default):
                try:
                    return max(lo, min(hi, int(flat.get(key) or default)))
                except (TypeError, ValueError):
                    return default

            old = auth.get_ai()
            from .aimonitor import GEMINI_MODEL, _MODEL_ID
            model = (flat.get("gemini_model") or "").strip() or GEMINI_MODEL
            if not _MODEL_ID.match(model):
                return self._redirect("/superadmin?error=" + quote(
                    f"'{model}' is not a Gemini model name.") + "#ai")
            cfg = {
                "enabled": flat.get("enabled") == "1",
                "provider": (flat.get("provider")
                             if flat.get("provider") in ("news", "gemini",
                                                         "claude")
                             else "news"),
                "gemini_api_key": (flat.get("gemini_api_key") or "").strip()
                                  or old.get("gemini_api_key", ""),
                "gemini_model": model,
                "api_key": (flat.get("api_key") or "").strip()
                           or old.get("api_key", ""),
                "web_search": flat.get("web_search") == "1",
                "max_searches": num("max_searches", 1, 8, 3),
                "daily_limit": num("daily_limit", 0, 1000, 40),
                "country": (flat.get("country") or "").strip().upper()[:2],
                "timezone": (flat.get("timezone") or "").strip()[:60],
            }
            auth.set_ai(cfg)
            if flat.get("test") == "1":
                from .aimonitor import test_ai
                problem = test_ai(cfg)
                if problem:
                    return self._redirect("/superadmin?error=" + quote(
                        "AI settings saved, but the test failed: " + problem)
                        + "#ai")
                return self._redirect("/superadmin?ok=" + quote(
                    "AI settings saved, and Google News can be read from "
                    "this server." if cfg["provider"] == "news" else
                    "AI settings saved, and the key works.") + "#ai")
            has_key = (cfg["provider"] == "news"
                       or bool(cfg["api_key"] if cfg["provider"] == "claude"
                               else cfg["gemini_api_key"]))
            return self._redirect("/superadmin?ok=" + quote(
                "AI settings saved." + ("" if cfg["enabled"] or not has_key
                                        else " The online check is still "
                                             "switched off: tick it to use it."))
                + "#ai")

        def _post_superadmin_smtp(self, user):
            """Superadmin-only: save the platform mail server in the DB so
            email works without editing config.yaml. Blank password keeps
            the stored one (the field is masked)."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if auth is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Auth store is not enabled."))
            from .email_settings import parse_form
            existing = auth.get_setting("smtp")
            existing = existing if isinstance(existing, dict) else {}
            cfg = parse_form(flat, existing)
            # First save of values that were only in config.yaml: a blank
            # password field must keep the YAML password, not wipe it.
            if (not cfg.get("password") and smtp_cfg
                    and getattr(smtp_cfg, "password", "")
                    and not existing.get("password")):
                cfg["password"] = smtp_cfg.password
            auth.set_smtp(cfg)
            return self._redirect("/superadmin?ok=" +
                                  quote("Email settings saved.") + "#email")

        def _post_superadmin_smtp_test(self, user):
            """Superadmin-only: send a test message with the live mail
            settings (Platform admin, else config.yaml)."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            from .email_settings import friendly_smtp_error
            from .notify.org_email import effective_smtp, send_test_email
            smtp = effective_smtp(auth, smtp_cfg) if auth else smtp_cfg
            if not smtp or not getattr(smtp, "host", ""):
                return self._redirect("/superadmin?error=" + quote(
                    "Save your email settings first: host, port, username "
                    "and password.") + "#email")
            to = (flat.get("test_to") or user.get("email") or "").strip()
            if not to or "@" not in to:
                return self._redirect("/superadmin?error=" + quote(
                    "Enter the address the test email should go to.")
                    + "#email")
            try:
                send_test_email(smtp, [to], "Platform",
                                smtp.subject_prefix or "[EasyMikrotik]")
            except Exception as exc:  # noqa: BLE001
                log.warning("platform test email failed: %s",
                            type(exc).__name__)
                return self._redirect("/superadmin?error=" + quote(
                    friendly_smtp_error(
                        exc, getattr(smtp, "password", "") or ""))
                    + "#email")
            return self._redirect("/superadmin?ok=" + quote(
                f"Test email sent to {to}.") + "#email")

        def _post_superadmin_telegram(self, user, path):
            """Superadmin-only: save the Telegram alert settings, or send a
            test message with whatever is in effect (DB, else config.yaml)."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if auth is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Auth store is not enabled."))
            if path.endswith("-test"):
                ok, text = _web_telegram.send_test(auth, telegram_cfg)
            else:
                ok, text = True, _web_telegram.save_from_form(
                    auth, flat, org_id=(user or {}).get("org_id"))
            return self._redirect("/superadmin?" + ("ok=" if ok else "error=")
                                  + quote(text))

        def _post_change_plan(self, user):
            """A company changing its own packet.

            Two routes, and they are different decisions rather than two
            buttons for one:

              * at the next renewal -- costs nothing, takes effect on the
                28th. The only route for a downgrade, because nothing is
                refunded and what they have paid for runs its course.
              * now -- the difference for the days remaining is invoiced,
                and the bigger packet arrives when that invoice is PAID.
                Not when it is asked for: a device cap that rises on a click
                is a cap that rises for anyone who clicks.
            """
            if not user:
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if billing is None:
                return self._redirect("/billing?error=" +
                                      quote("Billing is not enabled here."))
            if user.get("role") not in ("owner", "admin"):
                return self._redirect("/billing?error=" + quote(
                    "Only an owner or admin can change the packet."))
            org_id = int(user.get("org_id") or 0)

            from .billing import (plan_by_name, upgrade_quote, money,
                                  BILLING_DAY, BILLING_CURRENCY,
                                  UPGRADE_HOLD_DAYS)

            if flat.get("withdraw"):
                try:
                    oid = int(flat.get("withdraw") or 0)
                except (TypeError, ValueError):
                    oid = 0
                o = billing.order(oid) if oid else None
                if (not o or int(o.get("org_id") or 0) != org_id
                        or o.get("kind") != "upgrade"):
                    return self._redirect("/billing?error=" + quote(
                        "That upgrade request was not found."))
                if o.get("status") == "paid":
                    return self._redirect("/billing?error=" + quote(
                        "That upgrade is already paid, so it stays."))
                billing.withdraw_order(oid, "cancelled")
                log.info("org %s withdrew upgrade invoice %s", org_id, oid)
                return self._redirect("/billing?ok=" + quote(
                    "Upgrade request cancelled. Nothing is owed for it, and "
                    "your packet has not changed."))

            if flat.get("cancel"):
                billing.cancel_plan_change(org_id)
                return self._redirect("/billing?ok=" + quote(
                    "Packet change cancelled. Nothing will change."))

            plan = plan_by_name((flat.get("plan") or "").strip())
            if plan is None:
                return self._redirect("/billing?error=" +
                                      quote("Unknown packet."))
            row = billing.get(org_id) or {}
            current = plan_by_name(row.get("plan") or "")
            period_end = float(row.get("current_period_end") or 0.0)
            if not period_end:
                return self._redirect("/billing?error=" + quote(
                    "This company has no renewal date yet, so there is "
                    "nothing to pro-rate against. Ask us to set the packet."))
            # A paid month that has already run out leaves no days to
            # charge the difference for -- and so priced every upgrade at
            # nothing and switched it on, setting the account Active again
            # on the way. The renewal comes first.
            if period_end <= time.time():
                return self._redirect("/billing?error=" + quote(
                    "Your paid month ended on " + time.strftime(
                        "%d %B %Y", time.localtime(period_end))
                    + ". Pay the renewal invoice first; then you can change "
                      "packet."))

            # A packet smaller than what is in use would lock devices the
            # customer is actively monitoring, and they would find out by
            # being unable to work rather than by being told.
            in_use = self._org_device_count(org_id) if devices_db else 0
            if plan["devices"] and in_use > plan["devices"]:
                return self._redirect("/billing?error=" + quote(
                    f"{plan['label']} is smaller than the {in_use} devices "
                    f"you are monitoring. Remove devices first, or pick a "
                    f"bigger packet."))

            quote_ = upgrade_quote(current, plan, period_end)
            when = (flat.get("when") or "renewal").strip()

            if quote_["kind"] == "same":
                return self._redirect("/billing?ok=" + quote(
                    "That is the packet you are already on."))

            if when != "now" or quote_["kind"] == "downgrade":
                # A downgrade can only ever go this way.
                billing.schedule_plan_change(org_id, plan["name"], period_end)
                on = time.strftime("%d %B %Y", time.localtime(period_end))
                return self._redirect("/billing?ok=" + quote(
                    f"Booked: you move to {plan['label']} on {on}. Nothing "
                    f"is owed now, and nothing changes before then."))

            # Upgrade now: an invoice for the difference over the days left,
            # raised here like every other invoice since invoicing moved off
            # Zoho -- this still called the provider that went with it, so
            # the button failed with nothing but a 502. Paid by card from its
            # link, or by transfer; paying it moves the packet
            # (apply_paid_order sees kind="upgrade") and the renewal date
            # stays where it is.
            amount = float(quote_["due_now"])
            cur = str(quote_.get("currency") or BILLING_CURRENCY)
            if amount <= 0:
                self._send_repriced(billing.apply_upgrade(org_id, plan["name"]))
                return self._redirect("/billing?ok=" + quote(
                    f"Moved to {plan['label']}. There was nothing left in "
                    f"this month to charge for."))
            from . import billing_runner
            from .billing import payment_reference
            from .notify.org_email import effective_smtp
            days = int(round(quote_["days_left"]))
            # Pressed twice, the second press finds the first invoice rather
            # than raising another one to be paid twice. A request for a
            # DIFFERENT packet replaces the one waiting: one upgrade at a
            # time, so a change of mind never leaves two invoices to pay.
            order_id = self._open_upgrade_order(org_id, plan["name"])
            for o in billing.orders_for_org(org_id, limit=10):
                if (o.get("kind") == "upgrade" and int(o["id"]) != (order_id or 0)
                        and o.get("status") not in ("paid", "cancelled",
                                                    "lapsed")):
                    billing.withdraw_order(int(o["id"]), "cancelled")
            if order_id is None:
                order_id = billing.create_order(
                    org_id, plan["name"], int(round(amount * 100)), months=1,
                    currency=cur, provider="yoco", kind="upgrade",
                    due=time.time() + UPGRADE_HOLD_DAYS * 86400)
            link = billing_runner.pay_link(
                auth, order_id, _public_base(auth) or self._request_base())
            try:
                sent = _email_renewal(
                    auth, effective_smtp(auth, smtp_cfg), org_id, order_id,
                    plan, amount, cur, period_end, UPGRADE_HOLD_DAYS, link,
                    kind="upgrade", days=days, billing=billing)
            except Exception:  # noqa: BLE001 - the invoice exists either way
                log.exception("upgrade: could not email org %s", org_id)
                sent = []
            org_name = auth.org_name(org_id) if auth else ""
            return self._redirect("/billing?ok=" + quote(
                f"Invoice for {money(amount, cur)} raised"
                + (f" and emailed to {', '.join(sent)}" if sent else "")
                + f". Pay it within {UPGRADE_HOLD_DAYS} days"
                f"{', below or from the email' if sent else ''}: you move to "
                f"{plan['label']} the moment it is paid, and your renewal "
                f"date does not change. By bank transfer, quote "
                f"{payment_reference(org_id, org_name)}. Not paid in time, "
                f"the request lapses and you stay on your packet."))

        def _send_repriced(self, replaced) -> None:
            """Email the renewal invoices an upgrade re-priced, each saying
            which one it replaces. On a background thread: the caller may be
            a payment webhook, whose acknowledgement must not wait on a mail
            server."""
            if not replaced or auth is None:
                return
            import threading

            from . import billing_runner
            from .billing import plan_by_name
            from .billing_runner import _DEFAULT_DUE_DAYS
            from .notify.org_email import effective_smtp
            base = _public_base(auth) or self._request_base()

            def send():
                smtp = effective_smtp(auth, smtp_cfg)
                for old, new_id in replaced:
                    new = billing.order(int(new_id)) or {}
                    plan = plan_by_name(new.get("plan") or "")
                    was = plan_by_name(old.get("plan") or "")
                    if plan is None:
                        log.warning("re-priced renewal %s is not on a listed "
                                    "packet; not emailed", new_id)
                        continue
                    try:
                        _email_renewal(
                            auth, smtp, int(new["org_id"]), int(new_id), plan,
                            (new.get("amount_cents") or 0) / 100,
                            new.get("currency") or "USD",
                            float(new.get("due") or 0), _DEFAULT_DUE_DAYS,
                            billing_runner.pay_link(auth, int(new_id), base),
                            replaces=(was or {}).get("label")
                            or old.get("plan") or "your old packet",
                            billing=billing)
                    except Exception:  # noqa: BLE001
                        log.exception("could not email re-priced renewal %s",
                                      new_id)
            threading.Thread(target=send, daemon=True).start()

        def _open_upgrade_order(self, org_id, plan_name):
            """The upgrade invoice for this packet still waiting to be paid,
            if there is one."""
            from .billing import upgrade_lapses_at
            for o in billing.orders_for_org(org_id, limit=10):
                if (o.get("kind") == "upgrade"
                        and o.get("status") not in ("paid", "cancelled",
                                                    "lapsed")
                        and o.get("plan") == plan_name
                        and time.time() < upgrade_lapses_at(o)):
                    return int(o["id"])
            return None

        def _request_base(self) -> str:
            """This request's own scheme and host, for a link when no
            public address is set in Platform admin."""
            host = self.headers.get("Host", "")
            return (("https" if self._is_https() else "http") + "://" + host
                    if host else "")

        def _post_invoice_template(self, user):
            """Replace the invoice design, or go back to the built-in one.

            Multipart, because the generic urlencoded form cannot carry a
            file. Warnings are kept on the redirect rather than swallowed:
            a template that mentions VAT is usable and still wrong for this
            business, and saying so afterwards is too late to be useful.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            from . import invoice_template as tpl

            ctype = self.headers.get("Content-Type", "")
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(length) if length else b""
            sess = self._session()
            if "multipart/form-data" in ctype:
                fields = parse_multipart_form(ctype, raw)
                csrf = fields.get("csrf", b"").decode("utf-8", "replace")
                data = fields.get("template") or b""
                drop = bool(fields.get("remove"))
            else:
                flat = {k: v[-1] for k, v in
                        parse_qs(raw.decode("utf-8", "replace"),
                                 keep_blank_values=True).items()}
                csrf = flat.get("csrf", "")
                data, drop = b"", bool(flat.get("remove"))
            if sess is None or csrf != sess["csrf"]:
                return self._send(400, "bad csrf token")

            if drop:
                tpl.remove()
                log.info("invoice template removed by %s",
                         user.get("email", "?"))
                return self._redirect("/superadmin?ok=" + quote(
                    "Back to the built-in invoice."))
            try:
                notes = tpl.save(data)
            except tpl.TemplateError as exc:
                return self._redirect("/superadmin?error=" + quote(str(exc)))
            log.info("invoice template uploaded by %s (%d warning(s))",
                     user.get("email", "?"), len(notes))
            msg = "Your invoice design is in use. The preview shows it."
            if notes:
                msg += " " + " ".join(notes)
            return self._redirect("/superadmin?ok=" + quote(msg))

        def _post_funds_hold(self, user):
            """Record that a suspended company says it is waiting on funds.

            The one answer that makes removing an account the wrong move, so
            it has to be an answer somebody can give on their behalf when
            they reply to the letter.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if billing is None:
                return self._redirect("/superadmin?error=" + quote(
                    "Billing is not enabled."))
            try:
                org_id = int(flat.get("org") or 0)
            except (TypeError, ValueError):
                org_id = 0
            if not org_id:
                return self._redirect("/superadmin?error=" + quote(
                    "No company was named."))
            until = billing.set_funds_hold(org_id)
            log.info("funds hold set for org %s by %s", org_id,
                     user.get("email", "?"))
            from .billing import FUNDS_HOLD_DAYS
            return self._redirect("/superadmin?ok=" + quote(
                f"Left alone for {int(FUNDS_HOLD_DAYS)} days, until "
                f"{time.strftime('%d %b %Y', time.localtime(until))}. They "
                f"will not be asked again before then."))

        def _post_quoted_plan(self, user):
            """Record what a quoted company agreed to pay, and invoice it.

            Above the last packet there is no ladder price. Saving the
            agreed figure used to switch the company on and then wait for
            the daily renewal run, which only invoices in the week before
            the 28th — so the invoice never went out when the quote was
            set, and the paid-up date was pulled back to the next 28th,
            the pro-rata stub. An existing customer is invoiced the full
            agreed month. Only a company that has never paid is pro rata.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if billing is None:
                return self._redirect("/superadmin?error=" + quote(
                    "Billing is not enabled."))
            try:
                org_id = int(flat.get("org") or 0)
                devices = int(float(flat.get("devices") or 0))
                price = float(flat.get("price") or 0)
            except (TypeError, ValueError):
                return self._redirect("/superadmin?error=" + quote(
                    "The device count and price both have to be numbers."))
            if not org_id:
                return self._redirect("/superadmin?error=" + quote(
                    "No company was named."))
            from .billing import (BILLING_CURRENCY, BILLING_DAY, money,
                                  plan_for)
            from .billing_runner import _DEFAULT_DUE_DAYS, pay_link
            from .notify.org_email import effective_smtp
            try:
                spec = billing.quote_invoice_spec(org_id, price)
                billing.set_quoted_plan(org_id, devices, price,
                                        period_end=spec["period_end"])
                order_id = billing.raise_quote_invoice(org_id, spec)
            except ValueError as exc:
                return self._redirect("/superadmin?error=" + quote(str(exc)))
            log.info("quoted plan set for org %s: %s devices at %.2f/month "
                     "by %s; invoice %s for %.2f", org_id,
                     devices or "unlimited", price, user.get("email", "?"),
                     order_id, spec["amount"])
            plan = plan_for(billing.get(org_id) or {}) or {
                "label": "Agreed plan", "devices": devices, "price": price}
            price_line = ""
            if spec["prorata"]:
                days = int(spec["days"])
                price_line = (
                    f"  {money(spec['amount'])} pro rata for {days} "
                    f"day{'' if days == 1 else 's'} to the {BILLING_DAY}th, "
                    f"then {money(spec['full'])} a month")
            sent = []
            try:
                link = pay_link(auth, order_id, _public_base(auth))
                sent = _email_renewal(
                    auth, effective_smtp(auth, smtp_cfg), org_id, order_id,
                    plan, spec["amount"], BILLING_CURRENCY,
                    spec["period_end"], _DEFAULT_DUE_DAYS, link,
                    billing=billing, price_line=price_line)
            except Exception:  # noqa: BLE001 - the invoice exists either way
                log.exception("quoted plan: could not email org %s", org_id)
            what = (f"{money(spec['amount'])} pro rata for {spec['days']} "
                    f"day{'' if spec['days'] == 1 else 's'}"
                    if spec["prorata"] else
                    f"{money(spec['amount'])} for the full month")
            mailed = (f" Invoice emailed to {', '.join(sent)}."
                      if sent else
                      " The invoice is raised; it could not be emailed "
                      "(no mail server, or the company has no owner address).")
            return self._redirect("/superadmin?ok=" + quote(
                f"That company is on {devices or 'unlimited'} devices at "
                f"{money(price)} a month. Invoice for {what}.{mailed}"))

        def _post_pay_base(self, user):
            """Set the address invoices link to, by hand.

            It normally records itself. This is for the case where it
            learned the wrong one -- a server reached on two names, say --
            because an invoice already sent cannot be corrected.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            base = (flat.get("base") or "").strip().rstrip("/")
            if base and not base.startswith(("http://", "https://")):
                base = "https://" + base
            host = base.split("://", 1)[-1].split("/")[0] if base else ""
            if base and not _usable_public_host(host):
                return self._redirect("/superadmin?error=" + quote(
                    "That address would not work from outside this network. "
                    "Use the public domain name customers browse to."))
            try:
                auth.set_setting("public_base_url", base)
            except Exception:  # noqa: BLE001
                log.exception("could not save the public address")
                return self._redirect("/superadmin?error=" + quote(
                    "Could not save that."))
            log.info("pay links now use %s (set by %s)", base or "(nothing)",
                     user.get("email", "?"))
            return self._redirect("/superadmin?ok=" + quote(
                f"Invoices will link to {base}/pay." if base
                else "Cleared. Invoices will go out with no pay link."))

        def _post_mark_paid(self, user):
            """Superadmin: record a bank transfer against an invoice.

            The card path never reaches here -- Yoco's webhook records
            itself. This is for somebody who paid by EFT anyway, which
            nothing can detect because the money lands where this server
            cannot see it.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if billing is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Billing is not enabled."))
            from .billing_runner import BillingError, mark_paid
            try:
                note = mark_paid(billing, auth, int(flat.get("order") or 0),
                                 on_replaced=self._send_repriced)
            except (BillingError, ValueError, TypeError) as exc:
                return self._redirect("/superadmin?error=" + quote(str(exc)))
            if note:
                return self._redirect("/superadmin?ok=" + quote(note))
            log.info("payment recorded for order %s by %s",
                     flat.get("order"), user.get("email", "?"))
            try:
                # An EFT is invisible to Yoco's webhook, so this is the only
                # chance to send the same receipt + payslip a card gets.
                self._email_invoice(billing.order(int(flat.get("order") or 0)))
            except Exception:  # noqa: BLE001 - the payment is already recorded
                log.exception("could not email the invoice for order %s",
                              flat.get("order"))
            return self._redirect("/superadmin?ok=" + quote(
                "Payment recorded, and that packet carries on."))

        def _post_billing_run(self, user):
            """Superadmin-only: run the billing pass right now."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            from .billing_runner import run_once
            raised, applied = run_once(billing, auth, force_raise=True)
            return self._redirect("/superadmin?ok=" + quote(
                f"Billing run finished: {raised} invoice(s) raised, "
                f"{applied} payment(s) applied."))

        def _post_superadmin_yoco(self, user):
            """Superadmin-only: the two Yoco keys that switch card payment on.

            A blank box keeps whatever is already saved. Re-saving this panel
            to change one field must not silently wipe a key and stop every
            payment -- that failure looks like Yoco being down, and would be
            hunted for in the wrong place.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if auth is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Auth store is not enabled."))
            cur = dict(auth.get_yoco() or {})
            if flat.get("register"):
                # Registering is API-only -- it cannot be done from the
                # Yoco portal -- and the signing secret is returned once
                # and never again. Doing it here means it is written
                # straight to settings instead of being copied by hand.
                from .yoco import register_webhook, YocoError
                host = self.headers.get("Host", "")
                hook_url = (("https" if self._is_https() else "http")
                            + "://" + host + "/billing/yoco-webhook")
                try:
                    res = register_webhook(cur.get("secret_key", ""),
                                           hook_url)
                except YocoError as exc:
                    return self._redirect("/superadmin?error="
                                          + quote(str(exc)))
                cur["webhook_secret"] = res["secret"]
                cur["webhook_id"] = str(res.get("id") or "")
                auth.set_yoco(cur)
                log.info("Yoco webhook registered by %s: %s",
                         user.get("email", "?"), hook_url)
                return self._redirect("/superadmin?ok=" + quote(
                    "Card payment is on. Yoco will now tell this "
                    "server about every payment, and packets switch "
                    "on by themselves."))
            if flat.get("clear"):
                auth.set_yoco({})
                log.warning("Yoco keys cleared by %s", user.get("email", "?"))
                return self._redirect("/superadmin?ok=" + quote(
                    "Card payment turned off. Companies will pay by EFT."))
            for field in ("secret_key", "webhook_secret"):
                val = (flat.get(field) or "").strip()
                if val:
                    cur[field] = val
            auth.set_yoco(cur)
            done = bool(cur.get("secret_key") and cur.get("webhook_secret"))
            return self._redirect("/superadmin?ok=" + quote(
                "Yoco settings saved. Card payment is on."
                if done else
                "Yoco settings saved. Add the other key to switch card "
                "payment on."))

        def _post_superadmin_billing_contact(self, user):
            """Superadmin-only: set who a trial-expired/locked company should
            email to arrange payment and reactivation."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if auth is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Auth store is not enabled."))
            cfg = {
                "name": flat.get("name", "").strip(),
                "email": flat.get("email", "").strip(),
                # Where EFT customers send the money. Optional -- a deployment
                # taking card payments only never fills these in, and the
                # billing page then shows the reference alone.
                "bank_name": flat.get("bank_name", "").strip(),
                "bank_account": flat.get("bank_account", "").strip(),
                "bank_holder": flat.get("bank_holder", "").strip(),
                "bank_branch": flat.get("bank_branch", "").strip(),
            }
            auth.set_billing_contact(cfg)
            return self._redirect("/superadmin?ok=" +
                                  quote("Billing contact saved."))

        def _post_superadmin_regions(self, user):
            """Superadmin-only: save the list of other independent mikromon
            deployments (e.g. one per geographic region) a visitor can pick
            between on the signup/login page, for latency. Each region is a
            fully separate install with its own accounts and data — this
            just lets people find the right one."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if auth is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Auth store is not enabled."))
            regions = _parse_regions_text(flat.get("regions", ""))
            auth.set_regions(regions)
            return self._redirect("/superadmin?ok=" +
                                  quote(f"Saved {len(regions)} region(s)."))

        def _post_superadmin_nextdns(self, user):
            """Superadmin-only: save the platform's NextDNS.io API key (and
            optional template profile to clone from) used to auto-create a
            per-router NextDNS profile from each device's NextDNS tab. Blank
            api_key field keeps the stored one (masked, like SMTP)."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if auth is None:
                return self._redirect("/superadmin?error=" +
                                      quote("Auth store is not enabled."))
            key = flat.get("api_key", "")
            cfg = {
                "api_key": key or auth.get_nextdns().get("api_key", ""),
                "template_profile": flat.get("template_profile", "").strip(),
            }
            auth.set_nextdns(cfg)
            return self._redirect("/superadmin?ok=" +
                                  quote("NextDNS settings saved."))

        def _post_superadmin_hub_endpoint(self, user):
            """Superadmin-only: change the address (and, for a full
            identity migration where the new server generated its own
            fresh keypair, the public key) every router dials home to —
            saves it as the default for future provisions, and optionally
            pushes it out to every already-registered router right now
            (see _push_hub_endpoint_to)."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if not devices_db:
                return self._redirect("/superadmin?error=" +
                                      quote("Device management is not enabled."))
            hub_ip = (flat.get("hub_ip") or "").strip()
            hub_port = (flat.get("hub_port") or "").strip() or "51820"
            hub_pubkey = (flat.get("hub_pubkey") or "").strip()
            if not hub_ip:
                return self._redirect("/superadmin?error=" +
                                      quote("Hostname or IP cannot be empty."))
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            hub["hub_ip"] = hub_ip
            hub["listen_port"] = hub_port
            if hub_pubkey:
                hub["hub_pubkey"] = hub_pubkey
            _hub_save(hub_file, hub)
            msg = f"Hub endpoint set to {hub_ip}:{hub_port}"
            if hub_pubkey:
                msg += " with a new public key"
            msg += " for future provisions."
            if flat.get("push_now") == "1":
                names = list((hub.get("leases_meta") or {}).keys())
                errors = self._push_hub_endpoint_to(
                    names, hub_ip, hub_port, user,
                    pubkey=hub_pubkey or None)
                ok_count = len(names) - len(errors)
                msg += (f" Pushed to {ok_count}/{len(names)} already-"
                       f"registered router(s).")
                if errors:
                    msg += " Failed: " + "; ".join(errors)
            return self._redirect("/superadmin?ok=" + quote(msg))

        def _post_superadmin_backup_create(self, user):
            """Superadmin-only: build a new backup archive (config, every
            configured DB, the tunnel-IP registry, alert state) into the
            persistent backups directory, so it can be listed and downloaded
            afterward. See mikromon/backup.py for exactly what is (and
            isn't) included."""
            if not user or not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            from .backup import backup_filename, build_archive_to_file
            out_path = os.path.join(backups_dir, backup_filename())
            try:
                skipped = build_archive_to_file(self._backup_paths(), out_path)
            except Exception as exc:
                log.exception("superadmin: backup creation failed")
                if os.path.exists(out_path):
                    os.unlink(out_path)
                return self._redirect("/superadmin?error="
                                      + quote(f"Backup failed: {exc}"))
            msg = f"Backup created: {os.path.basename(out_path)}"
            if skipped:
                log.warning("superadmin: backup skipped unreadable file(s): %s", skipped)
                msg += " (skipped, unreadable: " + ", ".join(n for n, _ in skipped) + ")"
            return self._redirect("/superadmin?ok=" + quote(msg))

        def _post_superadmin_backup_delete(self, user):
            if not user or not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            from .backup import is_safe_backup_name
            name = flat.get("name", "")
            if is_safe_backup_name(name):
                path = os.path.join(backups_dir, name)
                if os.path.isfile(path):
                    os.unlink(path)
            return self._redirect("/superadmin")

        def _post_superadmin_backup_restore(self, user):
            """Superadmin-only: restore an already-created, on-server backup
            by name. This overwrites this install's config/auth/devices/
            billing/metrics/push-log files — a full replace, not a merge.
            The currently-running process keeps some of these open (auth.db
            in particular), so the restore only fully takes effect after a
            service restart — the success message says so."""
            if not user or not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            from .backup import is_safe_backup_name, restore_archive_from_path
            name = flat.get("name", "")
            if not is_safe_backup_name(name):
                return self._redirect("/superadmin?error=" + quote("Invalid backup name."))
            path = os.path.join(backups_dir, name)
            if not os.path.isfile(path):
                return self._redirect("/superadmin?error=" + quote("No such backup."))
            try:
                written = restore_archive_from_path(path, self._backup_paths())
            except Exception as exc:
                log.exception("superadmin: restore failed")
                return self._redirect("/superadmin?error="
                                      + quote(f"Restore failed: {exc}"))
            return self._redirect("/superadmin?ok=" + quote(
                f"Restored {len(written)} file(s) from {name}. Restart the "
                f"service now (sudo systemctl restart mikromon mikromon-web) "
                f"for this to fully take effect."))

        def _post_superadmin_backup_restore_upload(self, user):
            """Superadmin-only: restore from an uploaded backup archive
            (multipart/form-data — the generic urlencoded _form() can't
            carry binary file content, so this parses the body itself)."""
            if not user or not user.get("is_superadmin"):
                return self._send(403, "forbidden")
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length) if length else b""
            fields = parse_multipart_form(self.headers.get("Content-Type", ""), body)
            sess = self._session()
            csrf = fields.get("csrf", b"").decode("utf-8", "replace")
            if sess is None or csrf != sess["csrf"]:
                return self._send(400, "bad csrf token")
            data = fields.get("archive")
            if not data:
                return self._redirect("/superadmin?error=" + quote("No file uploaded."))
            from .backup import restore_archive
            try:
                written = restore_archive(data, self._backup_paths())
            except Exception as exc:
                log.exception("superadmin: restore-from-upload failed")
                return self._redirect("/superadmin?error="
                                      + quote(f"Restore failed: {exc}"))
            return self._redirect("/superadmin?ok=" + quote(
                f"Restored {len(written)} file(s) from the uploaded archive. "
                f"Restart the service now (sudo systemctl restart mikromon "
                f"mikromon-web) for this to fully take effect."))

        # ---- device management (admin only) ----
        def _serve_devices(self, url, user):
            if not AuthStore.is_admin(user):
                return self._send(403, "forbidden")
            edit = parse_qs(url.query).get("edit", [None])[0]
            store = self._devstore()
            main_store = self._store()
            try:
                state = _load_state(state_file)
                # None means "no devstore" (YAML mode) → show all.
                # A list (even empty) means "only this org's devices".
                org_scope = (sorted(store.names_for_org(user["org_id"]))
                             if store else None)
                all_devs = _all_devices(main_store, state, org_scope)
                # Active = devices that have been polled at least once (have metrics).
                known_all = set(_known_devices(main_store, state))
                active_count = (sum(1 for n in (org_scope or []) if n in known_all)
                                if org_scope is not None else len(known_all))
                org_count = len(org_scope) if org_scope is not None else active_count
                q = parse_qs(url.query)
                offers = auth.transfers_to(user["org_id"]) if auth else []
                incoming = _incoming_transfers_box(
                    offers, self._session()["csrf"],
                    {o["from_org"]: auth.org_name(o["from_org"])
                     for o in offers})
                page = _render_devices(store, self._session()["csrf"], user,
                                       edit_name=edit,
                                       all_devs=all_devs,
                                       org_count=active_count,
                                       org_total=org_count,
                                       device_limit=self._device_cap(user),
                                       msg=q.get("ok", [""])[0],
                                       error=q.get("error", [""])[0],
                                       extra_html=incoming)
            finally:
                if store:
                    store.close()
                if main_store:
                    main_store.close()
            return self._send(200, page, "text/html; charset=utf-8")

        def _devstore(self):
            if not devices_db:
                return None
            from .devices_store import DevicesStore
            return DevicesStore(devices_db)

        def _guest_wifi_store(self):
            from .guest_wifi import GuestWifiStore
            return GuestWifiStore(_wifi_sidecar_path(
                devices_db or state_file, "guest_wifi.db"))

        def _capsman_store(self):
            from .capsman import CapsmanStore
            return CapsmanStore(_wifi_sidecar_path(
                devices_db or state_file, "capsman.db"))

        def _wifi_cfg(self, device, user):
            """A DeviceConfig only for a router this person may manage.

            The old owner-only org check also blocked a member who was
            allocated the router and a cross-company share granted with
            management. Every Wi-Fi action talks to an existing router, so
            the shared device-management gate is the one that decides.
            """
            if not device or not user or not self._can_manage_device(
                    user, device):
                return None
            ds = self._devstore()
            try:
                if ds is None:
                    return None
                raw = ds.raw(device)
            finally:
                if ds:
                    ds.close()
            if raw is None:
                return None
            from .config import build_device
            try:
                return build_device(raw, defaults or {})
            except Exception:  # noqa: BLE001 - a bad row is not a 500
                log.exception("wifi: device %s has an invalid config", device)
                return None

        def _wifi_portal_base(self):
            base = _wifi_clean_base(_public_base(auth))
            if base:
                return base
            host = _wifi_clean_base(self.headers.get("Host", ""))
            return ("https://" if self._is_https() else "http://") + (
                host or "localhost")

        def _wifi_hostname(self, value) -> str:
            """Just the hostname of a URL or bare host:port inventory value."""
            text = str(value or "").strip()
            if not text:
                return ""
            try:
                parsed = urlparse(text if "://" in text else "//" + text)
                return (parsed.hostname or "").strip("[]").lower().rstrip(".")
            except ValueError:
                return ""

        def _wifi_portal_hosts(self, portal) -> set:
            """Hosts allowed to receive this portal's hotspot login form.

            Only the operator's configured public base and the portal's own
            router count. The submitted hidden field decides neither of them:
            without this check it hands the guest credential to whatever host
            a stranger put in the form.
            """
            hosts = set()
            base = self._wifi_hostname(_public_base(auth))
            if base:
                hosts.add(base)
            device = (portal or {}).get("device", "")
            if device:
                ds = self._devstore()
                try:
                    if (ds is not None and ds.org_of(device)
                            == (portal or {}).get("org_id")):
                        host = self._wifi_hostname((ds.raw(device) or {}).get(
                            "host"))
                        if host:
                            hosts.add(host)
                finally:
                    if ds:
                        ds.close()
            return hosts

        def _device_org(self, device, user):
            """The org whose stores hold this router's Wi-Fi state.

            DevicesStore is authoritative; a router added to an older state
            file has no org row, in which case the signed-in org is the only
            sensible fallback. Shared routers keep their owner's org so both
            sides see the same portal, SSIDs and blocked MACs.
            """
            org = None
            ds = self._devstore()
            try:
                if ds is not None:
                    org = ds.org_of(device)
            finally:
                if ds:
                    ds.close()
            return org if org is not None else (user or {}).get("org_id")

        def _device_guest_leads_csv(self, url, user):
            q = parse_qs(url.query)
            dev = q.get("name", [""])[0]
            if not self._can_manage_device(user, dev):
                return self._send(403, "forbidden")
            org = self._device_org(dev, user)
            portal_id = q.get("portal_id", [""])[0]
            store = self._guest_wifi_store()
            try:
                if portal_id:
                    # Check the id itself: exact_device lookup would return
                    # this router's own portal and quietly ignore the id.
                    portal = store.get_portal(org, portal_id=portal_id)
                    if (portal is None or
                            str(portal.get("device", "")) != dev):
                        return self._send(403, "forbidden")
                csv_text = store.export_leads_csv(
                    org, device=dev, portal_id=portal_id or None)
            finally:
                store.close()
            return self._send(
                200, csv_text, "text/csv; charset=utf-8",
                {"Content-Disposition": 'attachment; filename="guest-leads.csv"',
                 "Cache-Control": "no-store"})

        def _device_guest_wifi_page(self, device, user, *, flash="", error="",
                                    search=""):
            from .web_wifi import render_device_guest_wifi_page
            org = self._device_org(device, user)
            sess = self._session()
            csrf = sess["csrf"] if sess else ""
            tabbar = _device_tabbar(
                device, "guest-wifi", True, csrf)
            store = self._guest_wifi_store()
            try:
                portals = store.list_portals(org, device=device)
                leads = store.list_leads(org, device=device, search=search)
                stats = store.lead_stats(org, device=device)
            finally:
                store.close()
            page = render_device_guest_wifi_page(
                user, csrf, device, tabbar, portals, leads, stats,
                base_url=self._wifi_portal_base(), flash=flash, error=error,
                search=search)
            return self._send(200, page, "text/html; charset=utf-8")

        def _device_capsman_page(self, device, user, *, flash="", error="",
                                 sync_result=None, edit_ssid=None, live=None):
            from .web_wifi import render_device_capsman_page
            org = self._device_org(device, user)
            sess = self._session()
            csrf = sess["csrf"] if sess else ""
            tabbar = _device_tabbar(device, "capsman", True, csrf)
            store = self._capsman_store()
            try:
                controller = store.get_controller(org, device)
                ssids = store.list_ssids(org, device=device)
                blocked = store.list_blocked_macs(org, device=device)
            finally:
                store.close()
            if live is None:
                live = self._wifi_single_live(device, user, controller)
            page = render_device_capsman_page(
                user, csrf, device, tabbar, controller, ssids, blocked, live,
                flash=flash, error=error, sync_result=sync_result,
                edit_ssid=edit_ssid)
            return self._send(200, page, "text/html; charset=utf-8")

        def _wifi_single_live(self, device, user, controller=None):
            """One router's live Wi-Fi view for its own CAPsMAN tab."""
            from . import capsman as C
            driver = str((controller or {}).get("driver", "auto") or "auto")
            blank = {"device": device, "driver": driver,
                     "capsman_enabled": False, "aps": [], "ssids": [],
                     "clients": [], "blocked": [], "error": ""}
            cfg = self._wifi_cfg(device, user)
            if cfg is None:
                return {**blank, "error": "This router is no longer "
                        "in your company's inventory."}
            api = None
            try:
                api = _capsman_connect(cfg)
                return C.read_controller(api, device, driver)
            except Exception as exc:  # noqa: BLE001 - show it on the tab
                return {**blank, "error": _capsman_error_text(exc)}
            finally:
                if api is not None and hasattr(api, "close"):
                    try:
                        api.close()
                    except Exception:  # noqa: BLE001 - teardown is best effort
                        log.exception("wifi: could not close %s", device)

        def _access_store(self):
            """The on-demand access grant store, or None when the feature is
            not configured (no `access.hub_host`)."""
            if not access_cfg.get("hub_host"):
                return None
            from .access import AccessStore
            path = access_cfg.get("grants_file") or _access_grants_path(devices_db)
            return AccessStore(path)

        def _access_ttl(self):
            return int(access_cfg.get("ttl_minutes", 15)) * 60

        def _link_host(self):
            """Where remote-access links should send the reader's browser.

            Not necessarily the configured host: see _access_link_host.
            """
            return _access_link_host(access_cfg, self.headers.get("Host", ""))

        def _access_box_html(self, name, csrf, staff=False):
            store = self._access_store()
            if store is None:
                return ""
            ds = self._devstore()
            raw = ds.raw(name) if ds else None
            if ds:
                ds.close()
            raw = raw or {}
            creds = {"user": raw.get("username", ""),
                     "pwd": raw.get("password", "")}
            grants = {k: store.grant_for(name, k) for k in ("webfig", "winbox")}
            _resolved = self._link_host()
            _lh, _note = _webfig_link_state(access_cfg, _resolved)
            from .access import read_status
            return _access_box(name, csrf, _resolved,
                               _device_tunnel_ip(name, devices_db), creds,
                               grants, link_host_override=_lh,
                               cert_note=_note,
                               status=read_status(store.path),
                               staff=staff)

        @staticmethod
        def _purge_device_data(name):
            """Remove a deleted device's leftover data: its time-series samples
            and its saved monitoring state, so it stops appearing on the
            dashboard. Best-effort — a failure here must not break the delete."""
            if not name:
                return
            if metrics_db:
                try:
                    ms = MetricsStore(metrics_db)
                    try:
                        ms.delete_device(name)
                    finally:
                        ms.close()
                except Exception:  # noqa: BLE001 — never fail the delete on this
                    log.exception("could not purge metrics for %s", name)
            if state_file:
                try:
                    from .state import StateStore
                    st = StateStore(state_file).load()
                    st.forget_device(name)
                    st.save()
                except Exception:  # noqa: BLE001
                    log.exception("could not purge state for %s", name)

        def _riding(self, name) -> str:
            """The device whose connection `name` rides on, or ""."""
            if not devices_db:
                return ""
            return (_hub_load(_hub_path(devices_db)).get("joined")
                    or {}).get(name, "")

        def _shared_release(self, name) -> bool:
            """A device is going: if another device -- usually another
            company's -- still uses its router's connection, keep that
            connection (handing its record over if this device held it).
            Returns whether the router's tunnel must be left in place."""
            if not devices_db:
                return False
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            keep = _release_shared(hub, name)
            if keep:
                _hub_save(hub_file, hub)
                _write_wg_peers(hub.get("wg_peers") or _WG_PEERS_DEFAULT,
                                _hub_wg_leases(hub))
            return keep

        def _try_offboard(self, raw, name, uname, keep_tunnel=False):
            """Best-effort: connect to the router and run device_offboard().

            Always returns a result dict — never raises. If the router cannot
            be reached the dict carries an "error" string so the caller can
            tell the user to clean up manually."""
            if not raw:
                return {"steps": [], "error": "device config not found",
                        "username": ""}
            from .config import build_device
            from .device import DeviceError
            from .push import PushError, device_offboard, rw_device
            from .push.api import PushApi
            username = raw.get("username", "")
            try:
                cfg = build_device(raw, defaults)
                dev = rw_device(cfg)
                # Quick bounded probe first (deleting an already-dead/offline
                # device is the common case) so this doesn't hang the delete
                # request for the device's full configured timeout.
                if not dev.reachable(timeout=4.0, attempts=1):
                    return {"steps": [],
                            "error": "router unreachable — skipped live cleanup "
                                     "(remove its WireGuard peer + user by hand "
                                     "if it comes back online)",
                            "username": username}
                api = PushApi(dev)
                try:
                    api.connect()
                    steps = device_offboard(api, cfg,
                                            keep_tunnel=keep_tunnel)
                finally:
                    dev.close()
            except (DeviceError, PushError) as exc:
                return {"steps": [], "error": str(exc), "username": username}
            except Exception as exc:  # noqa: BLE001
                return {"steps": [], "error": f"Unexpected error: {exc}",
                        "username": username}
            audit = self._auditlog()
            if audit:
                has_err = any(s["level"] == "error" for s in steps)
                detail = "; ".join(s["msg"] for s in steps) or "no changes"
                audit.append(name, uname, "device", "offboard",
                             "error" if has_err else "ok",
                             "offboard on delete", detail)
                audit.close()
            return {"steps": steps, "error": None, "username": username}

        # ---- Backups tab (config-push engine, admin only) ----
        def _device_raw(self, name):
            store = self._devstore()
            if store is None:
                return None
            try:
                return store.raw(name)
            finally:
                store.close()

        def _device_backups_page(self, name, user, dry_plan=None, error="",
                                 msg="", error_title="", scan=False,
                                 made=""):
            raw = self._device_raw(name)
            if raw is None:
                return self._send(400, "This device is not managed in the "
                                       "dashboard (set devices_db / add it on "
                                       "the Devices page).")
            facts = (_load_state(state_file).get("devices", {})
                     .get(name, {}).get("facts", {}))
            sess = self._session()
            csrf = sess["csrf"] if sess else ""
            backups, flash, space, scan_error = [], {}, None, ""
            if dry_plan is None:  # live-read the router's restore points
                from .config import build_device
                from .device import DeviceError
                from .push import Pusher, PushError, rw_device
                from .push.api import PushApi

                cfg = build_device(raw, defaults)
                dev = rw_device(cfg)
                api = PushApi(dev)
                try:
                    api.connect()
                    pusher = Pusher(cfg, api)
                    backups = pusher.list_backups()
                    flash = pusher.flash_info()
                    if scan:
                        try:
                            space = pusher.space_report()
                        except PushError as exc:
                            scan_error = f"Could not read the router's files: {exc}"
                except (DeviceError, PushError) as exc:
                    if not error:
                        error, error_title = str(exc), ""
                finally:
                    dev.close()
            page = _render_device_backups(name, user, facts, csrf,
                                          backups=backups, error=error, msg=msg,
                                          dry_plan=dry_plan, flash=flash,
                                          error_title=error_title, space=space,
                                          scan_error=scan_error, made=made)
            return self._send(200, page, "text/html; charset=utf-8")

        def _device_backup_download(self, user, name, filename):
            """A backup copied off the router, to keep somewhere else.

            Only a file the router lists as a backup (.backup or .rsc) is
            handed over -- the name comes from the browser, and nothing else
            on the router's flash is anybody's to download from here. It is
            the router's whole configuration, passwords and keys included,
            so it is for whoever may manage the router, and it is logged."""
            if not self._can_manage_device(user, name):
                return self._deny_manage(user, name, "backup-download")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "no such device")
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .router_files import RouterFileError, download, ssh_service

            cfg = build_device(raw, defaults)
            dev = rw_device(cfg)
            api = PushApi(dev)
            uname = (user or {}).get("login", "")
            refused = "Could not download it:"
            try:
                api.connect()
                names = [b["name"] for b in Pusher(cfg, api).list_backups()]
                if filename not in names:
                    return self._device_backups_page(
                        name, user, error_title=refused,
                        error=f"{filename} is not a backup on this router "
                              f"any more.")
                ssh = ssh_service(api)
                if ssh["disabled"]:
                    return self._device_backups_page(
                        name, user, error_title=refused,
                        error="SSH is switched off on this router (IP > "
                              "Services, or the Security tab here), and a "
                              "backup is copied off the router over SSH. "
                              "Switch it on (it can be limited to the "
                              "management tunnel) and try again.")
                data = download(dev.cfg.host, ssh["port"], dev.cfg.username,
                                dev.cfg.password, filename)
            except (DeviceError, PushError) as exc:
                return self._device_backups_page(name, user, error=str(exc))
            except RouterFileError as exc:
                self._audit_note(name, uname, "backup:download", "error",
                                 f"download {filename}", str(exc))
                return self._device_backups_page(
                    name, user, error=str(exc), error_title=refused)
            finally:
                dev.close()
            self._audit_note(name, uname, "backup:download", "ok",
                             f"downloaded {filename}",
                             f"{len(data)} bytes")
            base = filename.rsplit("/", 1)[-1]
            full = f"{name}-{base}"
            ascii_name = re.sub(r"[^A-Za-z0-9._-]+", "-", full).strip("-")
            return self._send(
                200, data, "application/octet-stream",
                headers={"Content-Disposition":
                         f'attachment; filename="{ascii_name}"; '
                         f"filename*=UTF-8''{quote(full)}",
                         "Cache-Control": "no-store"})

        def _audit_note(self, name, uname, feature, status, summary, detail):
            """One line in the activity log, never failing what it records."""
            audit = self._auditlog()
            if not audit:
                return
            try:
                audit.append(name, uname, feature, "apply", status, summary,
                             detail)
            except Exception:  # noqa: BLE001
                log.exception("could not write the activity log")
            finally:
                audit.close()

        def _device_provision_page(self, name, user, msg="", script=None,
                                   creds=None, error="", fetch_url=""):
            raw = self._device_raw(name)
            if raw is None:
                return self._send(400, "This device is not managed in the "
                                       "dashboard (add it on the Devices page).")
            sess = self._session()
            csrf = sess["csrf"] if sess else ""
            hub = _hub_load(_hub_path(devices_db))
            hub_ip = hub.get("hub_ip") or _detect_server_ip()
            # Already set up = the hub holds a tunnel key for it. Working = the
            # last poll actually reached it. The page reads very differently in
            # those two states, because pressing Generate means "set this up"
            # in one and "break this and start again" in the other.
            riding = (hub.get("joined") or {}).get(name, "")
            provisioned = bool((hub.get("leases_meta") or {})
                               .get(_tunnel_owner(hub, name), {})
                               .get("pubkey"))
            st = _load_state(state_file) if state_file else {}
            cond = ((st.get("devices", {}).get(name, {}) or {})
                    .get("conditions", {}) or {})
            online = (cond.get("reachability", {}).get("status") == "ok"
                      and bool((st.get("devices", {}).get(name, {}) or {})
                               .get("facts")))
            ds = self._devstore()
            try:
                login = (self._mgmt_login(ds, name, raw) if ds and raw
                         else "mkmonitor")
            finally:
                if ds:
                    ds.close()
            page = _render_device_provision(name, user, raw, csrf, hub_ip=hub_ip,
                                            script=script, creds=creds, msg=msg,
                                            error=error, provisioned=provisioned,
                                            online=online, login=login,
                                            shared=bool(riding),
                                            fetch_url=fetch_url,
                                            fetch_insecure=provision_fetch_insecure)
            return self._send(200, page, "text/html; charset=utf-8")

        def _device_provision_post(self, flat, user):
            if not self._can_manage_device(user, flat.get("device", "")):
                return self._send(403, "forbidden")
            if flat.get("auto") == "1":
                return self._device_provision_apply(flat, user)
            name = flat.get("device", "")
            store = self._devstore()
            if store is None:
                return self._send(400, "device management not enabled")
            raw = store.raw(name)
            if raw is None:
                store.close()
                return self._send(404, "no such device")
            # hub (WireGuard server) details — auto-detected, overridable in form
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            hub_ip = (flat.get("hub", "").strip() or hub.get("hub_ip")
                      or _detect_server_ip())
            hub["hub_ip"] = hub_ip
            hub.setdefault("subnet", _HUB_SUBNET_DEFAULT)
            hub_pubkey = hub.get("hub_pubkey", "")
            hub_port = hub.get("listen_port", _WG_PORT_DEFAULT)
            peers_path = hub.get("wg_peers") or _WG_PEERS_DEFAULT
            uname = ((flat.get("pwuser") or "").strip()
                     or self._mgmt_login(store, name, raw))
            clash = self._login_clash(store, name, raw, uname)
            if clash:
                store.close()
                return self._device_provision_page(name, user, error=clash)
            pwd = _gen_password()
            want_tunnel = flat.get("transport", "wg").strip() == "wg"
            lock_api = flat.get("lock_api") == "1"
            tunnel_ip = dev_pub = wg_priv = ""
            join_url = prev_pub = ""
            reg_ok, reg_err = True, ""
            # Riding on another account's connection: that connection is
            # theirs, so this script only (re)creates this company's login.
            riding = (hub.get("joined") or {}).get(name)
            if riding:
                want_tunnel = False
            if want_tunnel and hub_pubkey:
                wg_priv, dev_pub = _wg_keypair()
                if wg_priv is None:
                    reg_ok, reg_err = False, f"wg keygen failed: {dev_pub}"
                    dev_pub = ""
                else:
                    tunnel_ip = _alloc_tunnel_ip(hub, name)
                    old = (hub.get("leases_meta") or {}).get(name) or {}
                    prev_pub = old.get("pubkey", "")
                    hub.setdefault("leases_meta", {})[name] = {
                        "ip": tunnel_ip, "pubkey": dev_pub,
                        "prev_pubkey": prev_pub,
                        "had_tunnel": bool(prev_pub or old.get("had_tunnel"))}
                    # The router asks here whose connection it already has.
                    join_url = (f"{(_public_base(auth) or self._request_base())}"
                                f"/provision/join?t="
                                f"{_new_prov_token(hub, name)}")
                    # rebuild the hub peers file from every device's pubkey+ip
                    reg_ok, reg_err = _write_wg_peers(peers_path, _hub_wg_leases(hub))
            _hub_save(hub_file, hub)
            # one full-access user, used for both polling and config-push
            raw["username"] = uname
            raw["password"] = pwd
            raw["push_username"] = ""   # no separate push user; falls back above
            raw["push_password"] = ""
            if tunnel_ip:
                raw["host"] = tunnel_ip
                # Reach the router over the tunnel on plain API (8728). WireGuard
                # encrypts the tunnel, so no API-SSL is needed — locking the API
                # to the tunnel subnet is what removes it from the internet.
                if lock_api:
                    raw["use_ssl"] = False
                    raw["api_port"] = 8728
            try:
                store.upsert(raw, defaults, original_name=name)
            except Exception as exc:  # noqa: BLE001 — surface validation errors
                store.close()
                return self._send(400, f"Error: {exc}")
            store.close()
            script = _provision_script(
                name, raw, uname, pwd,
                hub_ip=hub_ip, hub_port=hub_port,
                hub_pubkey=hub_pubkey if tunnel_ip else "", wg_priv=wg_priv,
                wg_pub=dev_pub, tunnel_ip=tunnel_ip, subnet=hub.get("subnet"),
                harden=True,
                enable_api=flat.get("enable_api") == "1", lock_api=lock_api,
                join_url=join_url, prev_pub=prev_pub)
            # One line to paste instead of the whole script: the router
            # fetches it once, over HTTPS, within 30 minutes.
            hub = _hub_load(hub_file)
            fetch_url = _prov_link.fetch_url(
                _public_base(auth) or self._request_base(),
                _prov_link.new_token(hub, name, script))
            _hub_save(hub_file, hub)
            creds = {"user": uname, "pwd": pwd, "ip": tunnel_ip, "hub": hub_ip,
                     "pubkey": dev_pub, "reg_ok": reg_ok, "reg_err": reg_err,
                     "peers_path": peers_path,
                     "no_hub_key": want_tunnel and not hub_pubkey}
            if riding:
                msg = ("This router shares another account's connection, so "
                       "this script only re-creates this account's own login "
                       "on it. The connection itself is left alone.")
            elif tunnel_ip and reg_ok:
                msg = (f"Generated keys, registered the WireGuard peer on this "
                       f"server, and filled the script with the server's IP "
                       f"({hub_ip}). The device will be reachable at {tunnel_ip}.")
            elif want_tunnel and not hub_pubkey:
                msg = ("Generated the user + API script, but the WireGuard HUB "
                       "isn't set up yet — run deploy/install.sh on the server "
                       "(it creates the hub key). Then regenerate.")
            elif tunnel_ip:
                msg = ("Generated the script, but could NOT write the hub peers "
                       "file — add the peer shown below on the server.")
            else:
                msg = "Generated a strong password and script for this device."
            return self._device_provision_page(name, user, script=script,
                                                creds=creds, msg=msg,
                                                fetch_url=fetch_url)

        # ---- one router, two companies -------------------------------------
        def _mgmt_login(self, store, name, raw) -> str:
            """The login this device uses on its router: the one it already
            has, or its company's own. Decided here, never by the form."""
            return ((raw or {}).get("push_username")
                    or (raw or {}).get("username")
                    or _default_login(store.org_of(name))).strip()

        def _own_login(self, store, name, raw) -> None:
            """Two companies' devices on one router with the same login --
            left over from before routers could be shared -- cannot both
            keep it. This one takes its company's own name from now on, so
            the next script adds a login of its own instead of resetting
            theirs."""
            raw["username"] = _default_login(store.org_of(name))
            raw["push_username"] = ""
            store.upsert(raw, defaults, original_name=name)

        def _login_clash(self, store, name, raw, login) -> str:
            """Why `login` cannot be used, or "": a login another company's
            devices use would be reset on any router the two share."""
            # It goes into the script as a bare word: nothing that could
            # end the command and start another.
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", login or ""):
                return ("A login name can use letters, digits, '.', '-' and "
                        "'_' only.")
            mine = ((raw or {}).get("push_username")
                    or (raw or {}).get("username") or "")
            if login in (mine, _default_login(store.org_of(name))):
                return ""
            org = store.org_of(name)
            for other in store.names():
                if other == name or store.org_of(other) == org:
                    continue
                r = store.raw(other) or {}
                if login in (r.get("username"), r.get("push_username")):
                    return (f"The login '{login}' is used by another "
                            f"account's routers. On a router you both "
                            f"manage it would be reset, so this one uses "
                            f"its own instead.")
            return ""

        def _tunnel_claim(self, hub, store, name, pub, login,
                          for_script=True) -> tuple:
            """Whose connection does a router already have, given the public
            key of its `mikromon` WireGuard interface ("" when it has none)?

            ("own", "")        none, this device's own, or a leftover to take
            ("join", owner)    another device's -- ride on it, add a login
            ("unknown", "")    a connection this server does not know
            ("samelogin", o)   another device's, and the same login name
            """
            meta = (hub.get("leases_meta") or {}).get(name) or {}
            if not pub or pub in (meta.get("pubkey"), meta.get("prev_pubkey")):
                return "own", ""
            holder = _lease_by_pubkey(hub, pub)
            if holder and holder != name and store.raw(holder) is not None:
                owner = _tunnel_owner(hub, holder)
                theirs = store.raw(owner) or {}
                if login in (theirs.get("username"),
                             theirs.get("push_username")):
                    return "samelogin", owner
                return "join", owner
            if holder and holder != name:
                # A record left by a deleted device. The script replaces the
                # key and address itself; the automatic setup keeps whatever
                # address is on the router, which would not be ours.
                return ("own" if for_script else "unknown"), ""
            return ("own" if meta.get("had_tunnel") or holder == name
                    else "unknown"), ""

        def _post_provision_join(self):
            """The provisioning script, on a router that already has an
            EasyMikroTik connection, asks whose it is. Public: the router has
            no session -- the script's own token is the authority, and it
            only ever answers about the device that script was made for.
            Plain one-word answers, which the script reads as they are."""
            q = parse_qs(urlparse(self.path).query)
            tok = (q.get("t") or [""])[0]
            pub = (self.headers.get("x-mm-pub") or "").strip()
            try:
                answer = self._provision_join(tok, pub)
            except Exception:  # noqa: BLE001 - the script stops on anything odd
                log.exception("provision join failed")
                answer = "error"
            return self._send(200, answer)

        def _provision_join(self, tok, pub) -> str:
            if not devices_db:
                return "unknown"
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            entry = (hub.get("prov_tokens") or {}).get(tok) or {}
            if not entry or float(entry.get("expires") or 0) < time.time():
                return "expired"
            name = entry.get("name", "")
            store = self._devstore()
            try:
                raw = store.raw(name)
                if raw is None:
                    return "expired"
                login = self._mgmt_login(store, name, raw)
                claim, owner = self._tunnel_claim(hub, store, name, pub, login)
                if claim == "samelogin":
                    self._own_login(store, name, raw)
                if claim != "join":
                    return claim
                if (hub.get("joined") or {}).get(name) == owner:
                    return "joined"     # the same script pasted again
                ip = _join_tunnel(hub, name, owner)
                _hub_save(hub_file, hub)
                _write_wg_peers(hub.get("wg_peers") or _WG_PEERS_DEFAULT,
                                _hub_wg_leases(hub))
                raw["host"] = ip
                raw["use_ssl"] = False
                raw["api_port"] = 8728
                store.upsert(raw, defaults, original_name=name)
            finally:
                store.close()
            self._router_shared(owner, name, login)
            return "joined"

        def _router_shared(self, owner, joiner, login) -> None:
            """Tell the router's first company, and the platform, that a second
            company's login is on it now. Logged on both devices; emailed on
            a background thread, because the router is waiting for its answer."""
            ds = self._devstore()
            try:
                owner_org = ds.org_of(owner) if ds else None
                joiner_org = ds.org_of(joiner) if ds else None
            finally:
                if ds:
                    ds.close()
            jname = (auth.org_name(joiner_org) if auth and joiner_org
                     else "") or "Another company"
            oname = (auth.org_name(owner_org) if auth and owner_org
                     else "") or "a company"
            when = time.strftime("%d %b %Y %H:%M")
            audit = self._auditlog()
            if audit:
                audit.append(owner, "system", "shared", "apply", "ok",
                             f"{jname} added its {_BRAND} login '{login}' to "
                             f"this router; it shares this router's connection")
                audit.append(joiner, "system", "shared", "apply", "ok",
                             "this router was already connected through another "
                             "account; this account's own login was added")
                audit.close()

            def send():
                try:
                    _email_router_shared(auth, smtp_cfg, owner_org, owner,
                                         jname, oname, joiner, login, when)
                except Exception:  # noqa: BLE001
                    log.exception("could not email about shared router %s",
                                  owner)
            import threading
            threading.Thread(target=send, name="mikromon-shared-mail",
                             daemon=True).start()

        def _device_provision_apply(self, flat, user):
            """Zero-touch: connect to the router over the API and apply everything
            (user, API, WireGuard tunnel) — no script to paste."""
            from .config import build_device
            from .device import DeviceError
            from .push import PushError, provision_apply, rw_device
            from .push.api import PushApi

            name = flat.get("device", "")
            store = self._devstore()
            if store is None:
                return self._send(400, "device management not enabled")
            raw = store.raw(name)
            if raw is None:
                store.close()
                return self._send(404, "no such device")
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            hub_ip = (flat.get("hub", "").strip() or hub.get("hub_ip")
                      or _detect_server_ip())
            hub["hub_ip"] = hub_ip
            hub.setdefault("subnet", _HUB_SUBNET_DEFAULT)
            hub_pubkey = hub.get("hub_pubkey", "")
            hub_port = hub.get("listen_port", _WG_PORT_DEFAULT)
            peers_path = hub.get("wg_peers") or _WG_PEERS_DEFAULT
            uname = ((flat.get("pwuser") or "").strip()
                     or self._mgmt_login(store, name, raw))
            clash = self._login_clash(store, name, raw, uname)
            if clash:
                store.close()
                return self._device_provision_page(name, user, error=clash)
            pwd = _gen_password()
            want_tunnel = flat.get("transport", "wg").strip() == "wg"
            lock_api = flat.get("lock_api") == "1"
            riding = (hub.get("joined") or {}).get(name)
            tunnel_ip = (_alloc_tunnel_ip(hub, name)
                         if (want_tunnel and hub_pubkey and not riding) else "")
            cfg = build_device(raw, defaults)
            audit = self._auditlog()
            actor = (user or {}).get("login", "")
            dev = rw_device(cfg)
            api = PushApi(dev)
            result, err = None, None
            claim, owner, refused = "own", "", ""
            try:
                api.connect()
                if tunnel_ip:
                    # Whose connection does this router already have? Only
                    # its own (or none) is set up; another company's is left
                    # exactly as it is and this company's login added.
                    claim, owner = self._tunnel_claim(
                        hub, store, name, _router_tunnel_pub(api), uname,
                        for_script=False)
                    refused = _CLAIM_REFUSED.get(claim, "")
                    if claim == "samelogin":
                        self._own_login(store, name, raw)
                if not refused:
                    joining = claim == "join"
                    result = provision_apply(
                        api, name, uname, pwd,
                        harden=True,
                        enable_api=flat.get("enable_api") == "1",
                        lock_api=lock_api and not joining,
                        hub_pubkey="" if joining else hub_pubkey,
                        hub_ip=hub_ip, port=hub_port, subnet=hub.get("subnet"),
                        tunnel_ip="" if joining else tunnel_ip)
            except (DeviceError, PushError) as exc:
                err = str(exc)
            finally:
                dev.close()
            if refused:
                if audit:
                    audit.append(name, actor, "provision", "apply", "error",
                                 refused, refused)
                    audit.close()
                store.close()
                return self._device_provision_page(name, user, error=refused)
            if err is not None:
                if audit:
                    audit.append(name, actor, "provision", "apply", "error",
                                 f"could not provision over the API: {err}", err)
                    audit.close()
                store.close()
                # WHY it could not connect decides what to do about it, and
                # the two answers point in opposite directions. Zero-touch
                # provisioning reaches the router over the very tunnel it is
                # meant to set up, so on a router whose tunnel is down it can
                # never succeed -- no amount of checking credentials will help,
                # and the paste script (which needs no connection from here at
                # all) is the only path that can work. Sending people to check
                # the login first cost days on a live fleet.
                hint = ("Check the device's Host and login on the Devices "
                        "page, or use the paste-script fallback below.")
                # "read ... failed: timed out" means the login SUCCEEDED and
                # then a reply went missing -- a different fault from not
                # connecting, and the one an unbounded MTU produces.
                if "read " in str(err) and "timed out" in str(err):
                    hint = ("The login SUCCEEDED and then a read timed out, so "
                            "this is not the Host or the credentials. Small "
                            "exchanges are getting through and larger replies "
                            "are not, which is what an oversized tunnel MTU "
                            "does: WireGuard sets DF, so anything above the "
                            "real path MTU is dropped in silence. Re-generate "
                            "and paste the script below — it now pins the "
                            "tunnel to MTU " + str(_WG_TUNNEL_MTU) + ", which "
                            "every path can carry.")
                    return self._device_provision_page(
                        name, user, error=f"Could not finish provisioning "
                        f"({err}). {hint}")
                try:
                    probe = _why_unreachable(cfg.host, cfg.api_port, timeout=1.5)
                    if any("nothing at this address answers" in ln
                           for ln in probe):
                        hint = ("Nothing at " + str(cfg.host) + " answers on "
                                "ANY management port, so its tunnel to this "
                                "hub is down (or the router is off). "
                                "Zero-touch provisioning connects over that "
                                "same tunnel, so it cannot work until the "
                                "tunnel is up — that is what the paste script "
                                "below is for. Generate it here and paste it "
                                "into the router from its own LAN (Winbox, "
                                "WebFig or console); it needs no connection "
                                "from this server.")
                except Exception:  # noqa: BLE001 — the original error still stands
                    pass
                return self._device_provision_page(
                    name, user, error=f"Could not connect to the router to "
                    f"provision it ({err}). {hint}")
            if audit:
                audit.append(name, actor, "provision", "apply", "ok",
                             f"provisioned {uname}"
                             + (f" + WG tunnel {tunnel_ip}" if tunnel_ip else ""),
                             "\n".join(result.get("steps", [])))
                audit.close()
            # register the router's WireGuard peer on the hub
            reg_ok, reg_err, router_pub = True, "", result.get("router_pubkey", "")
            if claim == "join":
                tunnel_ip = _join_tunnel(hub, name, owner)
                reg_ok, reg_err = _write_wg_peers(peers_path, _hub_wg_leases(hub))
                router_pub = ""
            if tunnel_ip and router_pub:
                hub.setdefault("leases_meta", {})[name] = {
                    "ip": tunnel_ip, "pubkey": router_pub}
                reg_ok, reg_err = _write_wg_peers(peers_path, _hub_wg_leases(hub))
            _hub_save(hub_file, hub)
            # save the new creds; reach the device at the tunnel IP from now on.
            # one full-access user does both polling and config-push.
            raw["username"] = uname
            raw["password"] = pwd
            raw["push_username"] = ""   # no separate push user; falls back
            raw["push_password"] = ""
            if claim == "join":
                raw["host"] = tunnel_ip
                raw["use_ssl"] = False
                raw["api_port"] = 8728
            if tunnel_ip and router_pub:
                raw["host"] = tunnel_ip
                # plain API (8728) over the encrypted tunnel — no API-SSL
                if lock_api:
                    raw["use_ssl"] = False
                    raw["api_port"] = 8728
            try:
                store.upsert(raw, defaults, original_name=name)
            finally:
                store.close()
            creds = {"user": uname, "pwd": pwd,
                     "ip": tunnel_ip if router_pub else "",
                     "hub": hub_ip, "pubkey": router_pub, "reg_ok": reg_ok,
                     "reg_err": reg_err, "peers_path": peers_path,
                     "no_hub_key": want_tunnel and not hub_pubkey, "applied": True}
            if claim == "join":
                self._router_shared(owner, name, uname)
                msg = ("This router was already connected to " + _BRAND
                       + " through another account, so it now shares that "
                         "connection: this account's own login was added and "
                         "nothing of theirs was changed. Their account has "
                         "been told.")
            elif riding:
                msg = ("This router shares another account's connection; "
                       "this account's own login was re-created on it.")
            elif tunnel_ip and router_pub and reg_ok:
                msg = (f"✓ Provisioned over the API and registered the WireGuard "
                       f"peer. The device is reachable at {tunnel_ip}.")
            elif want_tunnel and not hub_pubkey:
                msg = ("Created the user + API over the API, but the WireGuard hub "
                       "isn't set up — run deploy/install.sh on the server, then "
                       "re-run Provision now.")
            else:
                msg = "Provisioned the user + API over the API."
            return self._device_provision_page(name, user, creds=creds, msg=msg)

        def _device_backup_post(self, flat, user, multi=None):
            name = flat.get("device", "")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(400, "device not managed in the dashboard")
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .push.runner import (_human, labelled_backup_name,
                                      made_by_dashboard)

            cfg = build_device(raw, defaults)
            bkname = (flat.get("bkname") or "").strip() or None
            action = flat.get("backup_action", "")
            if action not in ("restore", "delete", "cleanup"):
                # A backup made here is named so the dashboard can tell later
                # that it is its own -- the only kind it will ever delete.
                # The preview names it; confirming keeps that name.
                if bkname and not made_by_dashboard(bkname + ".backup"):
                    bkname = labelled_backup_name(bkname)
            if (action not in ("restore", "delete", "cleanup")
                    and flat.get("apply") != "1"):
                # Step 1: dry-run preview — connects to nothing.
                plan = Pusher(cfg, None, dry_run=True).plan_backup(bkname)
                return self._device_backups_page(name, user, dry_plan=plan)
            # Restore / delete / create — actually talk to the router.
            uname = (user or {}).get("login", "")
            audit = self._auditlog()
            dev = rw_device(cfg)
            api = PushApi(dev)
            pusher = Pusher(cfg, api, dry_run=False, audit=audit, user=uname)
            try:
                api.connect()
                if action == "restore":
                    pusher.apply(pusher.plan_restore(bkname or ""),
                                 feature="backup:restore")
                    _note_restart(devices_db, name, (0, 180),
                                  "Restarted to restore a backup from the "
                                  "dashboard", uname)
                    msg = (f"Restoring '{bkname}' — the router is rebooting and "
                           f"will be back in 1–2 minutes with that configuration.")
                elif action == "delete":
                    pusher.apply(pusher.plan_delete_backup(bkname or ""),
                                 feature="backup:delete")
                    msg = f"Deleted backup '{bkname}'."
                elif action == "cleanup":
                    chosen = [n for n in (multi or {}).get("file", []) if n]
                    before = pusher.flash_info()
                    plan = (pusher.plan_free_space(chosen) if chosen
                            else None)
                    if plan is None:
                        msg = "Nothing was ticked, so nothing was deleted."
                    elif plan.empty:
                        msg = ("Nothing was deleted: the files chosen are gone "
                               "already, or are not ones the dashboard made.")
                    else:
                        pusher.apply(plan, feature="backup:cleanup")
                        after = pusher.flash_info()
                        msg = (f"Deleted {len(plan.ops)} file(s)."
                               + (f" Flash now {_human(after['free'])} free "
                                  f"(was {_human(before['free'])})."
                                  if before and after else ""))
                    return self._redirect(
                        f"/device?name={quote(name)}&tab=backups&scan=1&msg="
                        + quote(msg) + "#space")
                else:
                    plan = pusher.plan_backup(bkname)
                    pusher.apply(plan, feature="backup")
                    saved = next((o.params.get("name", "") for o in plan.ops
                                  if o.action == "run"), "")
                    # Back on the tab with a button that downloads the one
                    # just made -- the copy that survives the router.
                    return self._redirect(
                        f"/device?name={quote(name)}&tab=backups&msg="
                        + quote("Backup created on the router.")
                        + (f"&made={quote(saved + '.backup')}" if saved
                           else ""))
                return self._redirect(
                    f"/device?name={quote(name)}&tab=backups&msg=" + quote(msg))
            except DeviceError as exc:
                return self._device_backups_page(name, user, error=str(exc))
            except PushError as exc:
                # Reached, and refused: a full flash, a missing file.
                return self._device_backups_page(
                    name, user, error=str(exc), error_title="That did not work:")
            finally:
                dev.close()
                if audit:
                    audit.close()

        # ---- generic feature tabs (SD-WAN/Security/DNS/QoS/…) ----
        def _ai_on(self) -> bool:
            """Is the AI monitor's online check switched on, with what it
            needs (the news needs no key)? The public page only claims the
            search when it is."""
            if auth is None:
                return False
            ai = auth.get_ai()
            if not ai.get("enabled"):
                return False
            if ai.get("provider") == "news":
                return True
            if ai.get("provider") == "claude":
                return bool(ai.get("api_key")
                            or os.environ.get("ANTHROPIC_API_KEY"))
            from .aimonitor import gemini_key
            return bool(gemini_key(ai))

        def _ai_news(self) -> bool:
            """The online check reads news headlines rather than asking an
            AI: the landing page's demo then shows what that looks like."""
            return bool(auth) and auth.get_ai().get("provider") == "news"

        def _incidents(self):
            """The AI monitor's incident store (written by the engine), or
            None on a server without a device DB. Opened per request."""
            if not devices_db:
                return None
            from .incidents import IncidentStore, incidents_path
            try:
                return IncidentStore(incidents_path(devices_db))
            except Exception:  # noqa: BLE001 -- a page without it still works
                log.exception("could not open the incidents store")
                return None

        def _device_ai_recheck_post(self, flat, user):
            """"Look again now": the engine's AI worker picks the incident up
            within a few seconds (it polls the store), so this only marks it."""
            name = flat.get("device", "")
            st = self._incidents()
            if st is None:
                return self._send(404, "no incidents store")
            try:
                inc = st.open_for(name)
                if inc is not None:
                    st.update(inc["id"], ai_state="pending")
            finally:
                st.close()
            return self._redirect(
                f"/device?name={quote(name)}&msg=" + quote(
                    "Looking online again; the answer shows here within a "
                    "minute or so." if inc else
                    "That outage is already over."))

        def _ai_box_for(self, dev, state, csrf, can_manage):
            """(html, incident_open) for the AI monitor's box on a router's
            page: the open incident if there is one, else the last 30 days."""
            st = self._incidents()
            if st is None:
                return "", False
            try:
                inc = st.open_for(dev)
                history = st.recent(dev, time.time() - 30 * 86400)
            finally:
                st.close()
            ai_on = bool(auth.get_ai().get("enabled")) if auth else False
            from .web_ai import ai_box
            return (ai_box(inc, history, state, csrf=csrf,
                           can_manage=bool(can_manage), ai_on=ai_on,
                           name=dev), inc is not None)

        def _open_incidents(self) -> list:
            st = self._incidents()
            if st is None:
                return []
            try:
                return st.open_all()
            finally:
                st.close()

        def _auditlog(self):
            if not push_log_db:
                return None
            from .push import AuditLog
            return AuditLog(push_log_db)

        def _recent_account_events(self, allowed=None, days: int = 30):
            """Recent account-change events for the routers this person sees.

            Account changes are point-in-time events, not conditions, so they
            cannot be read off the device the way a WAN state can -- the alert
            log is the only place they survive.

            Bounded by time and by the caller's own device list: a dashboard
            is not the place to learn what happened on somebody else's fleet,
            and a suggestion about a login created two months ago is history
            rather than something to act on.
            """
            log_db = self._alertlog()
            if log_db is None:
                return []
            try:
                cutoff = time.time() - days * 86400
                allow = set(allowed) if allowed else None
                out = []
                for row in log_db.recent(limit=400):
                    if (row.get("ts") or 0) < cutoff:
                        break          # recent() is newest-first
                    if not str(row.get("key", "")).startswith("router_user"):
                        continue
                    if allow is not None and row.get("device") not in allow:
                        continue
                    out.append(row)
                return out
            except Exception:  # noqa: BLE001 — the dashboard still renders
                log.exception("could not read account events for suggestions")
                return []

        def _alertlog(self):
            if not alert_log_db:
                return None
            from .alert_log import AlertLog
            return AlertLog(alert_log_db)

        def _feature_tab_page(self, name, user, slug, preview=None,
                              submitted=None, error="", msg="",
                              confirm_action="/device/push", report_html="",
                              offer_no_backup=False):
            from .push import FEATURES

            feature = FEATURES.get(slug)
            if feature is None:
                return self._send(404, "no such feature")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(400, "device not managed in the dashboard")
            can_manage = self._can_manage_device(user, name)
            if feature.get("write") and not can_manage:
                return self._deny_manage(user, name, f"tab:{slug}")
            facts = (_load_state(state_file).get("devices", {})
                     .get(name, {}).get("facts", {}))
            sess = self._session()
            csrf = sess["csrf"] if sess else ""
            audit = self._auditlog()
            recent = audit.recent(device=name, limit=8) if audit else []
            if audit:
                audit.close()
            from .config import build_device

            cfg = build_device(raw, defaults)  # device metadata (no router needed)
            summary_lines = fields = unmanaged = None
            extra_html = extra_actions = lead_html = ""
            _qos_depts = []
            if slug == "qos" and devices_db:
                # Saved departments are the natural targets for a quick speed
                # cap. Read them outside the live-router block so the helper
                # still works for a site that is down.
                from .devices_store import DevicesStore as _QueueDeptStore
                _qds = _QueueDeptStore(devices_db)
                try:
                    _qos_depts = _qds.departments(name)
                finally:
                    _qds.close()
                extra_html += _dept_speed_helper(_qos_depts)
            if slug == "departments":
                # Built from stored config, not from the router. The tab has
                # to be usable while the site is down -- that is often
                # exactly when somebody is planning the VLANs for it.
                from . import departments as _dept
                from .devices_store import DevicesStore as _DeptStore
                _ds = _DeptStore(devices_db) if devices_db else None
                _depts = _ds.departments(name) if _ds else []
                # Port names the monitoring engine already cached, so the
                # picker works without dialling the router -- which is the
                # point of building this tab from stored config.
                _ports = [str(n) for n in (facts.get("interfaces") or []) if n]
                _problems = _dept.check_set(_depts)
                # What the router ALREADY has, so a department cannot be
                # planned on top of the office LAN or a port that is
                # carrying the CCTV network. Its own try: a site that cannot
                # be reached must still show the tab, because planning VLANs
                # for a site that is down is a normal thing to be doing.
                _existing = {"read": False, "error": "not attempted"}
                try:
                    import dataclasses as _dc

                    from .push import rw_device
                    from .push.api import PushApi
                    # A SHORT timeout, not the device's usual one. This read
                    # is a convenience -- it says which ports are free -- and
                    # the tab has to stay usable for a site that is down.
                    # At the default sixty seconds an unreachable router
                    # makes the page hang for a minute, which is worse than
                    # not knowing.
                    _dev = rw_device(_dc.replace(cfg, timeout=5))
                    _api = PushApi(_dev)
                    try:
                        _api.connect()
                        _existing = _dept.read_router(_api)
                    finally:
                        _dev.close()
                except Exception as exc:  # noqa: BLE001
                    _existing = {"read": False, "error": str(exc)}
                    log.info("departments: could not read %s (%s); showing "
                             "stored config only", name, exc)
                _problems += _dept.check_against_router(_depts, _existing)
                _plan_text = ""
                if _depts and not _problems:
                    try:
                        _plan_text = _dept.build_plan(name, _depts).diff_text()
                    except _dept.DepartmentError as exc:
                        _problems = [str(exc)]
                extra_html = _departments_box(
                    name, csrf, _depts, _ports, _problems,
                    _dept.unfinished(_depts), _plan_text, _existing)
                if _ds:
                    _ds.close()
            elif slug == "nextdns":
                # The real NextDNS.io cloud enable/disable box only needs
                # local device state (cfg, the platform API key) — computed
                # here, before the live-read try block below, so a failure
                # reading THIS tab's own (unrelated) local DNS-filter
                # settings from the router doesn't also hide this button.
                nd_api_key = (auth.get_nextdns() if auth else {}).get("api_key", "")
                extra_html = _nextdns_box(name, cfg, csrf, bool(nd_api_key))
                if cfg.nextdns_enabled and cfg.nextdns_profile_id and nd_api_key:
                    extra_html += _nextdns_test_box(name, csrf)
                # The full settings panels (denylist/allowlist, security,
                # parental control, privacy/blocklists) are a SEPARATE live
                # call to NextDNS's own API — independent of the router
                # being reachable, so it's fetched here rather than inside
                # the router live-read try block below, with its own error
                # handling instead of being conflated with "could not reach
                # the router". Kept in-app on purpose: a customer clicking
                # through to my.nextdns.io would be one click from the
                # shared platform account every other router's profile
                # also lives under.
                if cfg.nextdns_enabled and cfg.nextdns_profile_id and nd_api_key:
                    from . import nextdns as nextdns_client
                    try:
                        nd_profile = nextdns_client.get_profile(
                            nd_api_key, cfg.nextdns_profile_id)
                        extra_html += (
                            _nextdns_list_box(
                                name, csrf, "NextDNS — Blocked domains (denylist)",
                                "denylist", nd_profile.get("denylist") or [])
                            + _nextdns_list_box(
                                name, csrf, "NextDNS — Allowed domains (allowlist)",
                                "allowlist", nd_profile.get("allowlist") or [])
                            + _nextdns_security_box(
                                name, csrf, nd_profile.get("security") or {})
                            + _nextdns_parental_box(
                                name, csrf, nd_profile.get("parentalControl") or {})
                            + _nextdns_privacy_box(
                                name, csrf, nd_profile.get("privacy") or {}))
                    except nextdns_client.NextDnsError as exc:
                        extra_html += (
                            f'<div class="box" style="border-left:4px solid '
                            f'var(--danger)"><h2>NextDNS settings</h2>'
                            f'<p>Could not load this profile\'s settings from '
                            f'NextDNS: {esc(str(exc))}</p></div>')
            # Fall back to interface names cached by the monitoring engine so
            # the WAN uplink dropdown works even when push credentials aren't set.
            cached_ifaces = [{"name": n} for n in (facts.get("interfaces") or [])]
            wan_ifaces = cached_ifaces or None
            online_ifaces = set()
            detected_gateways = {}
            # Whether gateway failover is currently on, so the WAN tab's Save
            # can push the distances WITHOUT accidentally switching failover
            # off (an absent fo_enabled reads as "turn it off" to routes_plan).
            wan_failover_on = False
            _report_html = report_html  # local copy; may be overridden below
            # A feature that declares no read is a legitimate thing to be --
            # Departments builds its tab from stored configuration.
            # This used to subscript feature["read"] regardless, which threw
            # KeyError, which is not one of the exceptions below: the
            # connection died with no response and nginx returned 502.
            if preview is None and not error and feature.get("read"):
                from .device import DeviceError
                from .push import Pusher, PushError, rw_device
                from .push.api import PushApi

                dev = rw_device(cfg)
                api = PushApi(dev)
                try:
                    api.connect()
                    pusher = Pusher(cfg, api)
                    current = feature["read"](pusher, cfg)  # guarded above
                    # Only the WAN read is a dict with this key. Scripts,
                    # Queues, Port forwarding and Restrict access read a plain
                    # list, and .get on one died with no response: a 502 on
                    # every visit once the list had anything in it.
                    wan_failover_on = (isinstance(current, dict) and
                                       bool(current.get("failover_routes")))
                    if slug == "nextdns":
                        # NextDNS is offered among the providers only where
                        # a profile can be made for it (nd_api_key, above).
                        current["nextdns_available"] = bool(nd_api_key)
                    if slug == "tunnel" and devices_db:
                        hub = _hub_load(_hub_path(devices_db))
                        role, info = _vpn_group_info(hub, name)
                        current["vpn_role"] = role
                        if role == "main":
                            current["vpn_own_subnet"] = (info or {}).get("subnet", "")
                            current["vpn_members"] = (info or {}).get("members", {})
                        elif role == "member":
                            current["vpn_main"] = info
                    summary_lines = (feature["summary"](current, cfg)
                                     if "summary" in feature else None)
                    if "form" in feature:
                        fields = feature["form"](current, cfg)
                    if slug == "wan":
                        try:
                            wan_ifaces = [i for i in api.fetch(("interface",))
                                          if i.get("name")]
                        except Exception:
                            wan_ifaces = None
                        try:
                            from .push.features import detect_isp_ifaces
                            online_ifaces = detect_isp_ifaces(api)
                        except Exception:
                            online_ifaces = set()
                        try:
                            from .push.features import detect_wan_gateways
                            detected_gateways = detect_wan_gateways(
                                api, cfg.wan.links)
                        except Exception:
                            detected_gateways = {}
                    if "unmanaged" in feature:
                        unmanaged = feature["unmanaged"](pusher, cfg)
                    if slug == "scripts":
                        from .push.features import script_clock
                        extra_html = (_scripts_box(name, csrf, current,
                                                   clock=script_clock(pusher.api))
                                      + _SCHED_FORM_JS)
                    elif slug == "qos":
                        extra_html += (self._voip_html(name, pusher, cfg, csrf)
                                       + _queue_script_box(name, csrf, facts))
                    elif slug == "hubtunnel":
                        extra_html = _hubtunnel_box(name, current, csrf, devices_db)
                    elif slug == "tunnel":
                        extra_html = _vpn_group_box(
                            name, devices_db, (user or {}).get("org_id"), csrf)
                        extra_html += self._vpn_users_html(
                            name, pusher, cfg, csrf, can_manage)
                    # "nextdns" is computed above, before this try block —
                    # see the comment there.
                    elif slug == "remote":
                        extra_html = (
                            _remote_regenerate_box(name, current.get("users", []), csrf)
                            + _remote_test_box(name, csrf))
                    elif slug == "update":
                        extra_html, extra_actions, lead_html = _update_box(
                            name, csrf, current)
                    elif slug == "interfaces":
                        extra_html = _interfaces_table(current)
                except (DeviceError, PushError) as exc:
                    error = str(exc)
                    # Show hub-side diagnostics even when the device is unreachable
                    if slug == "hubtunnel" and not _report_html:
                        _report_html = _hubtunnel_box(name, {}, csrf, devices_db)
                finally:
                    dev.close()
            page = _render_feature_tab(
                name, user, slug, feature, csrf, summary_lines=summary_lines,
                fields=fields, preview=preview, submitted=submitted, error=error,
                msg=msg, recent=recent, facts=facts, unmanaged=unmanaged,
                confirm_action=confirm_action, cfg=cfg, extra_html=extra_html,
                extra_actions=extra_actions, lead_html=lead_html,
                report_html=_report_html,
                wan_ifaces=wan_ifaces, online_ifaces=online_ifaces,
                detected_gateways=detected_gateways, can_manage=can_manage,
                failover_on=wan_failover_on,
                seen_tips=(auth.seen_tips(user["login"]) if auth else set()),
                offer_no_backup=offer_no_backup)
            return self._send(200, page, "text/html; charset=utf-8")

        def _nextdns_push(self, cfg, user) -> str:
            """Push this router's NextDNS DNS settings — and, on a multi-WAN
            router, the uplink switcher that keeps them following the live
            line — right now.

            Best-effort by design: it returns a message suffix rather than
            raising, because whatever prompted it has already been saved and a
            router being offline for a minute must not roll that back."""
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .push.features import nextdns_cloud_ops

            audit = self._auditlog()
            dev = rw_device(cfg)
            try:
                if not dev.reachable(timeout=4.0, attempts=1):
                    return (" The router is unreachable right now, so its DNS "
                            "still points at the previous profile — it will "
                            "catch up the next time this runs while it's "
                            "online.")
                api = PushApi(dev)
                pusher = Pusher(cfg, api, dry_run=False, audit=audit,
                                user=(user or {}).get("login", ""))
                api.connect()
                plan = nextdns_cloud_ops(pusher, cfg.nextdns_profile_id)
                if not plan.empty:
                    pusher.apply(plan, feature="nextdns-cloud")
                return ""
            except (DeviceError, PushError) as exc:
                return f" NextDNS push failed: {exc}"
            finally:
                dev.close()
                if audit:
                    audit.close()

        def _device_wan_post(self, flat, multi, user):
            if not self._can_manage_device(user, flat.get("device", "")):
                return self._deny_manage(user, flat.get("device", ""),
                                         "wan-save")
            name = flat.get("device", "")
            store = self._devstore()
            if store is None:
                return self._send(400, "device management not enabled")
            raw = store.raw(name)
            if raw is None:
                store.close()
                return self._send(404, "no such device")
            links = []
            names = multi.get("link_name", [])
            ifaces = multi.get("link_iface", [])
            gws = multi.get("link_gw", [])
            types = multi.get("link_type", [])
            dists = multi.get("link_distance", [])
            for i, (nm, ifc) in enumerate(zip(names, ifaces)):
                nm, ifc = nm.strip(), ifc.strip()
                if nm or ifc:
                    gw = gws[i].strip() if i < len(gws) else ""
                    link_type = types[i].strip().lower() if i < len(types) else ""
                    if link_type not in ("ppp", "dhcp"):
                        link_type = ""
                    entry = {"name": nm, "interface": ifc, "gateway": gw,
                             "link_type": link_type}
                    dist = dists[i].strip() if i < len(dists) else ""
                    if dist:
                        try:
                            entry["distance"] = int(dist)
                        except ValueError:
                            pass
                    links.append(entry)
            raw["wan"] = {"links": links,
                          "ping_targets": (raw.get("wan") or {}).get("ping_targets", [])}
            try:
                store.upsert(raw, defaults, original_name=name)
            except Exception as exc:  # noqa: BLE001 — surface validation errors
                store.close()
                return self._send(400, f"Error: {exc}")
            store.close()
            # Immediately push wan_links into the state so the Overview WAN
            # Status bar reflects the change before the next monitoring poll.
            if state_file:
                try:
                    from .state import StateStore as _SS
                    _ss = _SS(state_file).load()
                    _ss.facts(name)["wan_links"] = [
                        lk["name"] for lk in links if lk.get("name")]
                    _ss.save()
                except Exception:
                    pass
            # "Save & apply": hand straight over to the same push path the
            # Routes tab uses, so the customer sees the exact route changes
            # their new Distances produce and confirms them. Without this the
            # button wrote a number into our database and nothing else, while
            # telling them it was saved.
            if flat.get("push") == "1":
                push_flat = {"feature": "routes", "device": name,
                             "csrf": flat.get("csrf", "")}
                # The preview page rebuilds its Apply form from `multi`, so
                # anything missing there is missing from the confirm POST.
                # Passing {} left Apply with no device and no feature, and it
                # came back "No router was named in that request".
                push_multi = {"feature": ["routes"], "device": [name],
                              "view": ["wan"]}
                # Absent = "turn failover off" to routes_plan, so only pass it
                # on when the router actually has failover running now.
                if flat.get("fo_enabled") == "1":
                    push_flat["fo_enabled"] = "1"
                    push_multi["fo_enabled"] = ["1"]
                return self._device_push_post(push_flat, push_multi, user,
                                              view_slug="wan")
            # Only reachable from a stale page that predates the hidden
            # push field. Say plainly that the router was not touched rather
            # than reporting a bare "saved", which is what made this tab
            # misleading in the first place.
            return self._redirect(f"/device?name={quote(name)}&tab=wan&msg=" +
                                  quote("WAN uplinks saved. Nothing was sent "
                                        "to the router — press Save & apply "
                                        "to push these to it."))

        def _device_adopt_post(self, flat, user):
            from .config import build_device
            from .device import DeviceError
            from .push import (FEATURES, Pusher, PushError, adopt_plan,
                               rw_device)
            from .push.api import PushApi

            slug = flat.get("feature", "")
            name = flat.get("device", "")
            rid = flat.get("adopt_id", "")
            feature = FEATURES.get(slug)
            raw = self._device_raw(name)
            if feature is None or raw is None or not feature.get("adopt"):
                return self._send(404, "not found")
            if not self._can_manage_device(user, name):
                return self._send(403, "forbidden")
            cfg = build_device(raw, defaults)
            commit = flat.get("apply") == "1"
            uname = (user or {}).get("login", "")
            audit = self._auditlog()
            dev = rw_device(cfg)
            api = PushApi(dev)
            pusher = Pusher(cfg, api, dry_run=not commit, audit=audit, user=uname)
            try:
                try:
                    api.connect()
                    plan = adopt_plan(pusher, cfg, feature, rid)
                except (DeviceError, PushError) as exc:
                    if audit:
                        audit.append(name, uname, slug + ":adopt",
                                     "apply" if commit else "dry-run", "error",
                                     f"could not read the router: {exc}", str(exc))
                    return self._feature_tab_page(name, user, slug, error=str(exc))
                try:
                    pusher.apply(plan, feature=slug + ":adopt")
                except PushError as exc:
                    return self._feature_tab_page(name, user, slug, error=str(exc))
                if not commit:
                    return self._feature_tab_page(
                        name, user, slug, preview=plan,
                        submitted={"feature": [slug], "adopt_id": [rid]},
                        confirm_action="/device/adopt")
                return self._redirect(
                    f"/device?name={quote(name)}&tab={slug}&msg=" +
                    quote("Rule adopted — it's now under management above."))
            finally:
                dev.close()
                if audit:
                    audit.close()

        def _device_push_post(self, flat, multi, user, view_slug=None):
            from .config import build_device
            from .device import DeviceError
            from .push import (FEATURES, FlashFullError, Pusher, PushError,
                               rw_device)
            from .push.api import PushApi

            slug = flat.get("feature", "")
            name = flat.get("device", "")
            # Which tab to SHOW, as distinct from which feature to push. The
            # WAN tab applies its distances through the routes feature, and
            # rendering the result on the Routes tab dumped the reader on a
            # page they had not asked for, mid-task. Carried in the form so
            # it survives the preview -> Apply round trip.
            view = flat.get("view") or view_slug or slug
            if view not in FEATURES:
                view = slug
            feature = FEATURES.get(slug)
            raw = self._device_raw(name)
            if feature is None or raw is None:
                return self._send(404, "not found")
            if feature.get("write") and not self._can_manage_device(user, name):
                return self._deny_manage(user, name, f"push:{slug}")
            cfg = build_device(raw, defaults)
            commit = flat.get("apply") == "1"
            # The DNS tab's providers are one choice, and NextDNS is one of
            # them. Switching it on is the NextDNS box's Enable. Switching
            # another on while NextDNS is on removes NextDNS -- only once the
            # reader has said yes to that, and only after the router has
            # taken the new DNS, so a router that cannot be reached keeps
            # NextDNS rather than losing its profile for nothing.
            leave_nextdns = ""
            if slug == "nextdns":
                from .push.features import (_DNS_PRESET_LABELS,
                                            NEXTDNS_CHOICE, dns_choice)

                choice = dns_choice(multi)
                nd_on = bool(cfg.nextdns_enabled and cfg.nextdns_profile_id)
                if choice == NEXTDNS_CHOICE and not nd_on and commit:
                    return self._device_nextdns_post({**flat, "enable": "1"},
                                                     user)
                if choice in _DNS_PRESET_LABELS and nd_on:
                    leave_nextdns = _DNS_PRESET_LABELS[choice]
                    if flat.get("remove_nextdns") != "1":
                        return self._redirect(
                            f"/device?name={quote(name)}&tab={view}&msg="
                            + quote(f"Nothing was changed: this router still "
                                    f"uses NextDNS. To move to "
                                    f"{leave_nextdns}, switch it on again: "
                                    f"you will be asked first whether to "
                                    f"remove NextDNS."))
            uname = (user or {}).get("login", "")
            audit = self._auditlog()
            dev = rw_device(cfg)
            api = PushApi(dev)
            pusher = Pusher(cfg, api, dry_run=not commit, audit=audit, user=uname)
            try:
                # Reading the router (connect + diff) — log failures here so a
                # bad host/credential shows up in the activity log too.
                try:
                    api.connect()
                    if slug == "remote" and (flat.get("tempuser") or "").strip():
                        # Freshly generated every request (preview or confirm)
                        # — never shown or logged until a real commit actually
                        # pushes it (see below), so there's nothing to keep
                        # stable between preview and confirm.
                        flat["_tempuser_password"] = _gen_password()
                        # Opt-in (default OFF): some routers are also reached
                        # some other way (public IP, port-forward, a
                        # different VPN entirely) — restricting by default
                        # would silently break that path for anyone who
                        # doesn't go through mikromon's own tunnel.
                        if devices_db and flat.get("restrict_source") == "1":
                            hub = _hub_load(_hub_path(devices_db))
                            flat["_remote_allowed_address"] = ",".join(
                                _org_wg_addresses(
                                    hub, devices_db, (user or {}).get("org_id")))
                    if slug == "tunnel":
                        _prep_vpn_group(name, flat, devices_db)
                    if slug == "vpnusers":
                        self._prep_vpnusers(name, flat, commit)
                    plan = feature["plan"](pusher, cfg, flat, multi)
                except (DeviceError, PushError) as exc:
                    if audit:
                        from .push.api import PlanRefused
                        what = ("refused" if isinstance(exc, PlanRefused)
                                else "could not read the router")
                        audit.append(name, uname, slug,
                                     "apply" if commit else "dry-run", "error",
                                     f"{what}: {exc}", str(exc))
                    return self._feature_tab_page(name, user, view, error=str(exc))
                # A preview sends nothing. A committed change goes out the
                # safe way (_safe_apply): backup first, the Safe mode timer
                # armed BEFORE the change, then the change itself -- so one
                # that cuts the connection while it is being sent is still
                # undone. A no-op plan has nothing to protect.
                armed = {"backup": "", "token": "", "mode": ""}
                hub_ip = (_hub_tunnel_ip(_hub_load(_hub_path(devices_db)))
                          if devices_db else "")
                if commit and not plan.empty:
                    safe = (flat.get("safe_revert") == "1"
                            and slug != "update")
                    # Only from the "Send without a backup" box, which is
                    # offered when the flash has no room for one.
                    no_backup = (flat.get("no_backup") == "1"
                                 and flat.get("no_backup_ok") == "1")
                    try:
                        armed = _safe_apply(
                            pusher, plan, slug=slug, device=name,
                            hub_ip=hub_ip, safe=safe, tracker=safemode,
                            user=uname, org_id=(user or {}).get("org_id"),
                            no_backup=no_backup)
                    except FlashFullError as exc:
                        return self._feature_tab_page(
                            name, user, view, error=str(exc),
                            submitted=multi, offer_no_backup=True)
                    except PushError as exc:
                        return self._feature_tab_page(name, user, view,
                                                      error=str(exc))
                else:
                    try:
                        pusher.apply(plan, feature=slug)  # preview: logs itself
                    except PushError as exc:
                        return self._feature_tab_page(name, user, view,
                                                      error=str(exc))
                if not commit:
                    return self._feature_tab_page(name, user, view, preview=plan,
                                                  submitted=multi)
                # The router has its new DNS, so NextDNS can go now.
                done = (self._nextdns_leave(name, leave_nextdns) + " "
                        if leave_nextdns else "")
                if armed.get("no_backup"):
                    done = ("Sent WITHOUT a backup: the router's storage is "
                            "full, so this change cannot be undone "
                            "automatically. Free up space on the Backups tab "
                            "so the next change has one. " + done)
                # A change that restarts the router: say so to the monitor,
                # so the router going offline is held as a restart rather
                # than emailed as an outage (restarts.py).
                if plan.restart_window:
                    _note_restart(devices_db, name, plan.restart_window,
                                  _restart_why(slug, flat), uname)
                elif (slug == "update"
                      and flat.get("update_action") == "cancel_reboot"):
                    from . import restarts as _rs
                    _rs.cancel(_rs.path_for(devices_db), name)
                # After applying the hub-tunnel feature, register the router's
                # WireGuard public key as a peer on this server automatically.
                if slug == "hubtunnel" and devices_db:
                    _register_hub_peer(name, pusher.api, flat, devices_db)
                # Just applied the VPN tab: push the updated AllowedIPs/routes
                # to the hub so it actually accepts/forwards this site's subnet.
                if slug == "tunnel" and devices_db:
                    _sync_vpn_group_to_hub(devices_db)
                # Just created a temporary login: show the connection details
                # ONCE, directly (never a redirect — the password would end
                # up in the URL/browser history/access logs). RouterOS never
                # lets a password be read back, so this is the only chance.
                if slug == "remote":
                    new_username = (flat.get("tempuser") or "").strip()
                    created = new_username and any(
                        op.path == ("user",) and op.action == "add"
                        and op.params.get("name") == new_username
                        for op in plan.ops)
                    if created:
                        from .push.features import _REMOTE_DEFAULT_MINUTES
                        address = (_device_tunnel_ip(name, devices_db)
                                  or getattr(cfg, "host", "") or "")
                        return self._send(200, _render_temp_login_page(
                            name, user, new_username,
                            flat.get("_tempuser_password", ""), address,
                            _REMOTE_DEFAULT_MINUTES),
                            "text/html; charset=utf-8")
                if slug == "vpnusers":
                    action = flat.get("vpnuser_action") or "add"
                    if action == "add":
                        return self._vpnuser_done(name, user, cfg, pusher,
                                                  flat, multi, armed)
                    return self._redirect(
                        f"/device?name={quote(name)}&tab=tunnel&msg=" + quote(
                            "Remote user removed: it can no longer connect."
                            if action == "remove" else
                            "Remote users are switched off on this router."))
                if slug == "update" and plan.note:
                    # When the router goes offline, and when it is back, said
                    # once the timers are on it: "Changes applied" tells the
                    # reader nothing about a restart they have just booked.
                    return self._redirect(
                        f"/device?name={quote(name)}&tab={view}&msg="
                        + quote(done + plan.note))
                if armed["token"]:
                    # A flipped switch goes back to the switch. The watching
                    # page is right when somebody deliberately pressed Apply
                    # on a reviewed change; after flicking a toggle it reads
                    # as an alarm and hides the switch they were looking at.
                    # The net is armed either way.
                    if flat.get("instant") == "1":
                        return self._redirect(
                            f"/device?name={quote(name)}&tab={view}&msg="
                            + quote(done + "Sent to the router. Safe mode "
                                    "checks it in about a minute and puts the "
                                    "previous settings back if the router can "
                                    "no longer be reached or managed."))
                    sess = self._session()
                    return self._send(200, _render_confirm_page(
                        name, user, view, armed["backup"], hub_ip,
                        sess["csrf"] if sess else "", token=armed["token"],
                        mode=armed["mode"]),
                        "text/html; charset=utf-8")
                return self._redirect(
                    f"/device?name={quote(name)}&tab={view}&msg=" +
                    quote(done + ("Sent to the router."
                                  if flat.get("instant") == "1"
                                  else "Changes applied to the router.")))
            finally:
                dev.close()
                if audit:
                    audit.close()

        def _hub_seen_ip(self, name) -> str:
            """The router's public address as this server sees it on the
            management tunnel ("" when unknown). The most reliable answer to
            "where would a laptop find it" -- unless the router is behind
            NAT, which reachability() works out separately."""
            if not devices_db:
                return ""
            hub = _hub_load(_hub_path(devices_db))
            pub = ((hub.get("leases_meta") or {}).get(name) or {}).get("pubkey")
            if not pub:
                return ""
            peers, _err = _wg_dump()
            ep = str((peers.get(pub) or {}).get("endpoint") or "")
            if not ep or ep == "(none)":
                return ""
            host = ep.rsplit(":", 1)[0]
            return host.strip("[]")

        def _vpn_users_html(self, name, pusher, cfg, csrf, can_manage) -> str:
            """The "Remote users" box under the VPN tab's site-to-site one."""
            from .push import vpnusers as _vu
            from .web_vpnusers import users_box
            try:
                cur = _vu.read(pusher, cfg)
            except Exception:  # noqa: BLE001 -- the rest of the tab still works
                log.exception("remote users: could not read %s", name)
                return ""
            reach = _vu.reachability(cur, self._hub_seen_ip(name))
            return users_box(name, csrf, cur, reach, _vu._port(cur),
                             bool(can_manage))

        def _voip_html(self, name, pusher, cfg, csrf) -> str:
            """The VoIP priority box on the Queues tab. A router it cannot
            read still gets the rest of the tab."""
            from .push import voip as _vp
            try:
                cur = _vp.read(pusher, cfg)
                return _voip_box(name, csrf, cur, _vp.summary(cur, cfg),
                                 [] if cur.get("unsupported")
                                 else _vp.form(cur, cfg))
            except Exception as exc:  # noqa: BLE001
                log.exception("VoIP priority: could not read %s", name)
                return (f'<div class="box" id="voip"><h2>VoIP priority</h2>'
                        f'<p class="muted">Could not read VoIP priority from '
                        f'the router: {esc(str(exc))}</p></div>')

        def _prep_vpnusers(self, name, flat, commit) -> None:
            """What push/vpnusers.plan needs from outside the router: the
            remote-user subnets other routers already have (so this one's is
            unique across the platform), this router's own if it has one,
            and -- when the dashboard makes the keys -- the pair itself, made
            only when the change is really sent."""
            hub = _hub_load(_hub_path(devices_db)) if devices_db else {}
            subs = hub.get("vpn_user_subnets") or {}
            flat["_vu_taken"] = [v for k, v in subs.items() if k != name]
            if subs.get(name):
                flat["_vu_subnet"] = subs[name]
            if (commit and flat.get("vu_keys") == "make"
                    and (flat.get("vpnuser_action") or "add") == "add"):
                from .wgkeys import keypair
                flat["_vu_privkey"], flat["_vu_pubkey"] = keypair()

        def _vpnuser_done(self, name, user, cfg, pusher, flat, multi, armed):
            """The device's WireGuard settings, shown ONCE (never a redirect:
            a private key in a URL ends up in history and logs)."""
            import ipaddress as _ip

            from .push import vpnusers as _vu
            from .web_vpnusers import config_page_inner
            subnet = flat.get("_vu_subnet_chosen") or ""
            if devices_db and subnet:
                hub_file = _hub_path(devices_db)
                hub = _hub_load(hub_file)
                hub.setdefault("vpn_user_subnets", {})[name] = subnet
                _hub_save(hub_file, hub)
            cur = _vu.read(pusher, cfg)
            # A DDNS name switched on a moment ago takes a few seconds to be
            # issued; worth waiting for, since it is what goes in the file.
            if flat.get("vu_ddns") == "1":
                for _ in range(3):
                    if (cur.get("cloud") or {}).get("dns_name"):
                        break
                    time.sleep(2)
                    cur = _vu.read(pusher, cfg)
            iface = cur.get("iface") or {}
            port = int(iface.get("listen-port") or flat.get("_vu_port")
                       or _vu.DEFAULT_PORT)
            reach = _vu.reachability(cur, self._hub_seen_ip(name))
            custom = (flat.get("vu_endpoint") or "").strip()
            endpoint = custom or reach.get("endpoint") or "THIS-ROUTER-PUBLIC-ADDRESS"
            full = flat.get("vu_full") == "1"
            nets = [n for n in (multi.get("vu_net") or []) if n]
            gw = str(_ip.ip_network(subnet).network_address + 1) if subnet else ""
            allowed = ["0.0.0.0/0"] if full else nets + ([subnet] if subnet else [])
            dns = ""
            if cur.get("router_dns") and (full or flat.get("vu_dns") == "1"):
                dns = gw
            elif full:
                dns = "1.1.1.1"
            label = (flat.get("vu_label") or "").strip()
            conf = _vu.client_config(
                private_key=flat.get("_vu_privkey", ""),
                address=f"{flat.get('_vu_ip', '')}/32",
                router_pubkey=iface.get("public-key", ""),
                endpoint=endpoint, port=port, allowed=allowed, dns=dns,
                label=label)
            inner = config_page_inner(
                name, label, conf, made_keys=bool(flat.get("_vu_privkey")),
                kind=flat.get("vu_type") or "windows",
                reach=({"ok": True} if custom else reach),
                safe_note=bool(armed.get("token")))
            return self._send(200, _page(name + " · Remote user",
                                         _header(user, "/dashboard") + inner),
                              "text/html; charset=utf-8")

        def _device_reboot_post(self, flat, user):
            """Reboot the router now (/system reboot). Detached run — the API
            session drops as the box restarts, which counts as submitted. We do
            NOT re-read the (now offline) router; just confirm the command went."""
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .push.plan import Operation, Plan

            name = flat.get("device", "")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "no such device")
            cfg = build_device(raw, defaults)
            audit = self._auditlog()
            uname = (user or {}).get("login", "")
            dev = rw_device(cfg)
            api = PushApi(dev)
            pusher = Pusher(cfg, api, dry_run=False, audit=audit, user=uname)
            err = None
            try:
                api.connect()
                op = Operation("run", ("system",), {"_cmd": "reboot"},
                               desc="reboot the router now (/system reboot)",
                               detach=True)
                pusher.apply(Plan(cfg.name, [op], summary="reboot"),
                             feature="reboot")
                _note_restart(devices_db, name, (0, 120),
                              "Rebooted from the dashboard", uname)
            except (DeviceError, PushError) as exc:
                err = str(exc)
            finally:
                dev.close()
                if audit:
                    audit.close()
            q = quote(name)
            if err is not None:
                box = (f'<div class="box" style="border-left:4px solid #dc2626">'
                       f'<h2>Reboot failed</h2><p>{esc(err)}</p>'
                       f'<a class="btn" href="/device?name={q}">Back</a></div>')
            else:
                box = (f'<div class="box" style="border-left:4px solid #16a34a">'
                       f'<h2>Reboot sent to {esc(name)}</h2><p>The router is '
                       f'restarting and will be offline for ~1–2 minutes.</p>'
                       f'<a class="btn" href="/device?name={q}">Back to {esc(name)}'
                       f'</a></div>')
            return self._send(200, _page(name + " · Reboot",
                              _header(user, "/dashboard") + f'<div class="wrap">{box}</div>'),
                              "text/html; charset=utf-8")

        def _device_access_post(self, flat, user):
            """Open or close an on-demand WebFig/Winbox grant for a device. The
            grant is written to the access-grants file; the hub's reload unit
            turns it into (or removes it from) the nginx proxy config."""
            store = self._access_store()
            if store is None:
                return self._send(400, "remote access not configured "
                                       "(set access.hub_host in config)")
            name = flat.get("device", "")
            kind = flat.get("kind", "")
            action = flat.get("action", "")
            from .access import KINDS
            if kind not in KINDS:
                return self._send(400, "unknown access kind")
            q = quote(name)
            if action == "close":
                try:
                    store.close(name, kind)
                except OSError as exc:
                    return self._send(400, f"Could not update the grants file: {exc}")
                return self._redirect(f"/device?name={q}")
            tunnel_ip = _device_tunnel_ip(name, devices_db)
            if not tunnel_ip:
                return self._send(400, "this device has no hub tunnel yet")
            try:
                g = store.open(name, kind, tunnel_ip, ttl=self._access_ttl())
            except (ValueError, RuntimeError, OSError) as exc:
                return self._send(400, f"Error: {exc}")
            # Writing the grant is only half of it. Ask for the apply now and
            # wait briefly for the port, rather than trusting a chain whose
            # every link is invisible from here.
            err = self._apply_access_now(g)
            if err:
                log.warning("remote access for %r was granted but the port "
                            "did not open: %s", name, err)
            return self._redirect(f"/device?name={q}")

        def _apply_access_now(self, grant, wait: float = 6.0) -> str:
            """Trigger the reload unit and wait for the port. "" when it works.

            The web service is not root, so the work still happens in
            easymikrotik-access-reload.service; this only asks systemd to run
            it NOW instead of waiting for the .path unit to notice. Without
            permission to do that it does nothing and returns "", because the
            .path unit and the once-a-minute timer are still in place -- the
            page will simply tell the reader if the port never opens.
            """
            import subprocess
            import time as _t
            port = (grant or {}).get("port")
            if not port:
                return ""
            if _port_is_listening(port, timeout=0.5):
                return ""
            try:
                subprocess.run(
                    ["sudo", "-n", "systemctl", "start",
                     "easymikrotik-access-reload.service"],
                    capture_output=True, text=True, timeout=20)
            except Exception:  # noqa: BLE001 — not permitted, or no systemd
                pass
            deadline = _t.time() + wait
            while _t.time() < deadline:
                if _port_is_listening(port, timeout=0.5):
                    return ""
                _t.sleep(0.4)
            return f"nothing is listening on port {port}"

        def _device_confirm_post(self, flat, user):
            """Approve a safe-mode change: connect and cancel the pending
            auto-revert scheduler. If the router can't be reached, the change
            evidently broke connectivity — so we leave the revert armed and tell
            the user it will roll back on its own."""
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi

            if not self._can_manage_device(user, flat.get("device", "")):
                return self._send(403, "forbidden")
            name = flat.get("device", "")
            slug = flat.get("feature", "")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "no such device")
            cfg = build_device(raw, defaults)
            audit = self._auditlog()
            dev = rw_device(cfg)
            api = PushApi(dev)
            err = None
            try:
                api.connect()
                pusher = Pusher(cfg, api, dry_run=False, audit=audit,
                                user=(user or {}).get("login", ""))
                pusher.apply(pusher.plan_disarm_revert(), feature=slug + ":confirm")
            except (DeviceError, PushError) as exc:
                err = str(exc)
            finally:
                dev.close()
                if audit:
                    audit.close()
            if err is None:
                if safemode is not None:
                    safemode.mark_kept(name, by=(user or {}).get("login", ""))
                return self._redirect(
                    f"/device?name={quote(name)}&tab={quote(slug)}&msg=" +
                    quote("Change kept — Safe mode's check was skipped."))
            q = quote(name)
            box = (f'<div class="box" style="border-left:4px solid #dc2626">'
                   f'<h2>Could not reach {esc(name)} to confirm</h2>'
                   f'<p>{esc(err)}</p><p>If the change broke the router\'s '
                   f'connectivity, <b>leave it</b> — the safety net will revert it '
                   f'to the pre-change backup and reboot within the timer, and it '
                   f'should come back on the old config. Try the dashboard again in '
                   f'a couple of minutes.</p>'
                   f'<a class="btn" href="/device?name={q}">Back to {esc(name)}</a>'
                   f'</div>')
            return self._send(200, _page(name + " · Confirm",
                              _header(user, "/dashboard") + f'<div class="wrap">{box}</div>'),
                              "text/html; charset=utf-8")

        def _device_share_page(self, name, user, msg="", error=""):
            """The Share tab: who this router is shared with, and with what
            -- and handing it to another company for good."""
            offer = auth.transfer_offer(name) if auth else None
            to_company = (auth.org_name(offer["to_org"])
                          if offer and auth else "")
            shares = []
            try:
                shares = auth.shares_for_device(name) if auth else []
            except Exception:  # noqa: BLE001
                log.exception("could not read shares for %s", name)
            csrf = (self._session() or {}).get("csrf", "")
            inner = (f'<div class="wrap" style="max-width:1100px">'
                     f'<h1>{esc(name)} &middot; Share</h1>'
                     f'{_device_tabbar(name, "share", True, csrf)}'
                     f'{_flash(msg, error)}'
                     f'{_share_box(name, shares, csrf, user.get("org_name", ""))}'
                     f'{_transfer_box(name, offer, csrf, to_company)}'
                     f'<p><a href="/device?name={quote(name)}">&larr; overview'
                     f'</a></p></div>')
            return self._send(
                200, _page(name + " · Share",
                           _header(user, "/dashboard") + inner),
                "text/html; charset=utf-8")

        def _device_transfer_post(self, flat, user):
            """Offer this router to another company, or withdraw the offer.
            Owner-only, and only for a router their own company holds."""
            if auth is None or not AuthStore.is_owner(user or {}):
                return self._send(403, "forbidden")
            name = (flat.get("device") or "").strip()
            back = f"/device?name={quote(name)}&tab=share"
            ds = self._devstore()
            try:
                org = ds.org_of(name) if ds else None
            finally:
                if ds:
                    ds.close()
            if org is None or org != user.get("org_id"):
                return self._send(403, "forbidden")
            if flat.get("action") == "cancel":
                auth.drop_transfer(name)
                self._note(name, user, "transfer",
                           "withdrew the offer to transfer this router")
                return self._redirect(back + "&ok=" + quote(
                    "Transfer cancelled. The router stays yours."))
            email = (flat.get("email") or "").strip().lower()
            target = auth.get_user(email) if email else None
            if not target:
                return self._redirect(back + "&error=" + quote(
                    f"No account signs in as {email}. The company you are "
                    f"transferring to needs an account first."))
            if target.get("org_id") == org:
                return self._redirect(back + "&error=" + quote(
                    "That person is in your own company already."))
            if target.get("role") != "owner":
                return self._redirect(back + "&error=" + quote(
                    f"{email} is not an owner of their company. A router can "
                    f"only be offered to an owner, since it goes on their "
                    f"bill."))
            if devices_db:
                kind, _g = _vpn_group_info(_hub_load(_hub_path(devices_db)),
                                           name)
                if kind:
                    return self._redirect(back + "&error=" + quote(
                        "This router is part of a VPN group with your other "
                        "sites. Take it out of the group on the VPN tab "
                        "first: a group cannot span two companies."))
            auth.offer_transfer(name, org, int(target["org_id"]), email,
                                user.get("login", "?"))
            frm = auth.org_name(org) or "A company"
            self._note(name, user, "transfer",
                       f"offered this router to {email} "
                       f"({auth.org_name(target['org_id'])})")
            self._mail_bg(
                [email], f"{frm} wants to transfer a router to you",
                f"Hello,\n\n{frm} wants to transfer the router {name} to "
                f"your {_BRAND} account. Accepting it moves the router into "
                f"your account with its history and settings, and it counts "
                f"towards your packet.\n\nSign in and open Devices to accept "
                f"or decline it. The offer lapses in 14 days.\n\n{_BRAND}\n")
            return self._redirect(back + "&ok=" + quote(
                f"Offered to {email}. It moves when they accept it; until "
                f"then nothing changes."))

        def _transfer_answer_post(self, flat, user):
            """The receiving company's owner accepts or declines a router."""
            if auth is None or not AuthStore.is_owner(user or {}):
                return self._send(403, "forbidden")
            name = (flat.get("unit") or "").strip()
            offer = auth.transfer_offer(name)
            if not offer or offer["to_org"] != user.get("org_id"):
                return self._redirect("/devices?error=" + quote(
                    "That offer is no longer open."))
            frm, to = int(offer["from_org"]), int(offer["to_org"])
            owners = [u["email"] for u in auth.list_users(frm)
                      if u.get("role") == "owner" and u.get("email")]
            mine = auth.org_name(to) or "The other company"
            if flat.get("answer") != "accept":
                auth.drop_transfer(name)
                self._mail_bg(owners, f"{mine} declined the router {name}",
                              f"{mine} declined your offer to transfer the "
                              f"router {name}. It stays in your account.\n")
                return self._redirect("/devices?ok=" + quote(
                    f"Declined. {name} stays with the company that offered "
                    f"it."))
            ds = self._devstore()
            try:
                raw = ds.raw(name) if ds else None
                if raw is None or ds.org_of(name) != frm:
                    auth.drop_transfer(name)
                    return self._redirect("/devices?error=" + quote(
                        "That router is no longer theirs to give."))
                limit = self._device_cap(user)
                used = self._org_device_count(to)
                if limit and used >= limit:
                    return self._redirect("/devices?error=" + quote(
                        f"{_device_cap_text(used, limit)} Choose a bigger "
                        f"packet on the Billing tab, then accept it."))
                ds.upsert(raw, defaults, original_name=name, org_id=to)
            finally:
                if ds:
                    ds.close()
            # Access granted by the old company is theirs to have given, not
            # the new one's: shares, members' allocations, open remote access.
            auth.drop_transfer(name)
            auth.drop_shares_for_device(name)
            auth.unallocate_device(frm, name)
            try:
                acc = self._access_store()
                if acc is not None:
                    for g in acc.active():
                        if g.get("device") == name:
                            acc.close(name, g.get("kind"))
            except Exception:  # noqa: BLE001
                log.exception("could not close remote access for %s", name)
            self._note(name, user, "transfer",
                       f"transferred from {auth.org_name(frm)} to {mine} "
                       f"(offered by {offer['offered_by']}, accepted by "
                       f"{user.get('login', '?')})")
            log.info("router %r transferred from org %s to org %s", name,
                     frm, to)
            self._mail_bg(owners, f"{mine} accepted the router {name}",
                          f"{mine} accepted your offer: the router {name} has "
                          f"moved to their account and is no longer in "
                          f"yours.\n")
            return self._redirect("/devices?ok=" + quote(
                f"{name} is yours now, with its history and settings."))

        def _note(self, name, user, feature, summary) -> None:
            """One line in a router's activity log."""
            audit = self._auditlog()
            if audit:
                audit.append(name, (user or {}).get("login", "system"),
                             feature, "apply", "ok", summary)
                audit.close()

        def _mail_bg(self, to, subject, text) -> None:
            """Send a short notice without holding up the page."""
            to = [t for t in (to or []) if t]
            if not to or auth is None:
                return

            def send():
                from email.message import EmailMessage

                from .notify.org_email import _smtp_send, effective_smtp
                smtp = effective_smtp(auth, smtp_cfg)
                if not (smtp and getattr(smtp, "host", "")):
                    log.warning("no mail server: not sent: %s", subject)
                    return
                msg = EmailMessage()
                msg["Subject"] = f"{smtp.subject_prefix} {subject}".strip()
                msg["From"] = smtp.from_addr
                msg["To"] = ", ".join(to)
                msg.set_content(text)
                try:
                    _smtp_send(smtp, msg)
                except Exception:  # noqa: BLE001
                    log.exception("could not send: %s", subject)
            import threading
            threading.Thread(target=send, name="mikromon-notice",
                             daemon=True).start()

        def _device_share_post(self, flat, user):
            """Give one person at another company access to one router.

            Owner-only, and only for a router their OWN company owns. A
            member cannot pass on access to kit they were allocated: that
            would let it spread without the person accountable for it
            knowing, and revoking would become guesswork.
            """
            if auth is None or not AuthStore.is_owner(user or {}):
                return self._send(403, "forbidden")
            name = (flat.get("device") or "").strip()
            email = (flat.get("email") or "").strip().lower()
            back = f"/device?name={quote(name)}&tab=share"
            if not name or not email:
                return self._redirect(back + "&error=" + quote(
                    "A router and an email address are both needed."))
            # The router must belong to the company doing the sharing.
            ds = self._devstore()
            try:
                org = ds.org_of(name) if ds else None
            finally:
                if ds:
                    ds.close()
            if org is None or org != user.get("org_id"):
                return self._send(403, "forbidden")
            target = auth.get_user(email)
            if not target:
                return self._redirect(back + "&error=" + quote(
                    f"No account signed in as {email}. They need to have "
                    f"signed up before a router can be shared with them."))
            if target.get("org_id") == user.get("org_id"):
                return self._redirect(back + "&error=" + quote(
                    "That person is already in your company — allocate the "
                    "router to them on the Team page instead."))
            can_manage = bool(flat.get("can_manage"))
            try:
                auth.share_device(name, email, int(user["org_id"]),
                                  can_manage, user.get("login", "?"))
            except Exception as exc:  # noqa: BLE001
                log.exception("could not share %s with %s", name, email)
                return self._redirect(back + "&error=" + quote(str(exc)))
            log.info("%s shared router %r with %s (%s) ",
                     user.get("login", "?"), name, email,
                     "can change it" if can_manage else "view only")
            return self._redirect(back + "&ok=" + quote(
                f"{email} can now {'change' if can_manage else 'view'} this "
                f"router. They see nothing else of your company."))

        def _device_unshare_post(self, flat, user):
            """Withdraw a share. Only the company that granted it can."""
            if auth is None or not AuthStore.is_owner(user or {}):
                return self._send(403, "forbidden")
            name = (flat.get("device") or "").strip()
            email = (flat.get("email") or "").strip().lower()
            back = f"/device?name={quote(name)}&tab=share"
            # Scoped to the granting org inside the store too, so this cannot
            # be used to strip a share another company made.
            gone = auth.unshare_device(name, email, int(user["org_id"]))
            if gone:
                log.info("%s stopped sharing router %r with %s",
                         user.get("login", "?"), name, email)
            return self._redirect(back + ("&ok=" + quote(
                f"{email} no longer has access to this router.") if gone
                else "&error=" + quote("That share no longer exists.")))

        def _device_forget_post(self, flat, user):
            """Remove a device from the dashboard entirely: delete it from the
            devices DB (if managed) and purge its metrics + saved state. Works
            for orphan devices that are no longer in the DB too (just purges).
            Also attempts to decommission the router (remove WG tunnel + monitor user)."""
            if not AuthStore.is_admin(user or {}):
                return self._send(403, "forbidden")
            name = flat.get("device", "")
            if not name:
                return self._redirect("/dashboard")
            uname = (user or {}).get("login", "system")
            raw = None
            store = self._devstore()
            if store is not None:
                try:
                    raw = store.raw(name)
                    store.delete(name)
                finally:
                    store.close()
            result = self._try_offboard(
                raw, name, uname, keep_tunnel=self._shared_release(name))
            self._purge_device_data(name)
            # Otherwise a name later reused by another company would inherit
            # the guests of the router that used to hold it.
            if auth is not None:
                try:
                    auth.drop_shares_for_device(name)
                except Exception:  # noqa: BLE001
                    log.exception("could not clear shares for %s", name)
            page = _render_offboard_page(name, result, "/", user)
            return self._send(200, page, "text/html; charset=utf-8")

        def _device_remote_test_post(self, flat, user):
            """"Test connectivity" on the Remote access tab: diagnoses why a
            login might not be reachable even though it was created
            successfully. remote_test() (read-only, API-based) checks the
            router side; this then also tries a raw TCP connect to each
            management port FROM MIKROMON'S OWN SERVER — which, sitting ON
            the hub, can always reach a properly-configured router, so this
            only proves the router side is fine, never that any particular
            person's own computer can reach it too (that's what Personal
            VPN access, on the Team page, is for)."""
            import socket as _socket
            from .config import build_device
            from .device import DeviceError
            from .push import PushError, rw_device
            from .push.api import PushApi
            from .push.features import remote_test, _REMOTE_TEST_SERVICES

            name = flat.get("device", "")
            if not self._can_manage_device(user, name):
                return self._send(403, "forbidden")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "no such device")
            cfg = build_device(raw, defaults)
            dev = rw_device(cfg)
            api = PushApi(dev)
            steps, err = [], None
            try:
                try:
                    api.connect()
                    steps = remote_test(api)
                except (DeviceError, PushError) as exc:
                    err = str(exc)
            finally:
                dev.close()
            if err is not None:
                steps = [{"level": "error",
                         "msg": f"Could not connect to the router at all to "
                                f"run these checks: {err}. Verify the Host "
                                f"and the read-write push user on the "
                                f"Devices page."}]
            tunnel_ip = _device_tunnel_ip(name, devices_db) or getattr(cfg, "host", "")
            if tunnel_ip:
                for svc_name, label, port in _REMOTE_TEST_SERVICES:
                    try:
                        with _socket.create_connection((tunnel_ip, port), timeout=3):
                            steps.append({
                                "level": "ok",
                                "msg": f"{label} (port {port}) answered a raw "
                                       f"connection from mikromon's own server "
                                       f"at {tunnel_ip} — the router side is "
                                       f"reachable and listening."})
                    except OSError as exc:
                        steps.append({
                            "level": "error",
                            "msg": f"{label} (port {port}) at {tunnel_ip} did "
                                   f"NOT answer mikromon's own server ({exc}) "
                                   f"— check the service is enabled and this "
                                   f"is really the router's current address."})
            else:
                steps.append({
                    "level": "warn",
                    "msg": "No tunnel IP or configured host found for this "
                           "device — can't try a direct connection. Look up "
                           "its address on the Devices page."})
            has_error = any(s["level"] == "error" for s in steps)
            has_warn = any(s["level"] == "warn" for s in steps)
            status = "failed" if has_error else "attention" if has_warn else "healthy"
            report = {"status": status, "steps": steps}
            audit = self._auditlog()
            if audit:
                audit.append(name, (user or {}).get("login", ""), "remote",
                             "test-connectivity",
                             "ok" if status == "healthy" else status,
                             "; ".join(s["msg"] for s in steps),
                             "; ".join(s["msg"] for s in steps))
                audit.close()
            return self._feature_tab_page(
                name, user, "remote",
                report_html=_remote_test_report_html(report, tunnel_ip))

        def _device_wan_test_post(self, flat, user):
            """"Test this line" on the WAN tab: the router pings the internet
            out of one uplink, and the line's setup on the router is checked
            (wantest.py). Read-only on the router; a few seconds."""
            import dataclasses

            from . import wantest
            from .config import build_device
            from .device import DeviceError
            from .push import PushError, rw_device
            from .push.api import PushApi

            name = flat.get("device", "")
            if not self._can_manage_device(user, name):
                return self._send(403, "forbidden")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "no such device")
            cfg = build_device(raw, defaults)
            links = list(cfg.wan.links)
            try:
                idx = int(str(flat.get("link", "")).strip())
            except ValueError:
                idx = -1
            if not 0 <= idx < len(links):
                return self._send(400, "That line is not in this device's WAN "
                                       "uplinks list.")
            label = links[idx].label(idx)
            # One test per router at a time, and not again within 10 seconds:
            # each one opens a session on the router and makes it send pings
            # for a few seconds, and a router has only so many API sessions.
            now = time.time()
            with _wan_tests_lock:
                if _wan_tests.get(name, 0) > now:
                    return self._feature_tab_page(
                        name, user, "wan", report_html=_wan_test_report_html(
                            {"status": "attention", "steps": [{
                                "level": "warn",
                                "msg": "A test of this router is already running, "
                                       "or has only just finished. Try again in a "
                                       "few seconds."}]}, label))
                _wan_tests[name] = now + 60          # until this one finishes
            try:
                return self._run_wan_test(name, user, cfg, links, idx, label)
            finally:
                with _wan_tests_lock:
                    _wan_tests[name] = time.time() + 10

        def _run_wan_test(self, name, user, cfg, links, idx, label):
            import dataclasses

            from . import wantest
            from .device import DeviceError
            from .push import PushError, rw_device
            from .push.api import PushApi

            store = self._store()
            try:
                shown_offline = _line_shown_offline(
                    _device_view(store, _load_state(state_file), name), idx)
            finally:
                store.close()
            # Short: somebody is waiting on the page.
            dev = rw_device(dataclasses.replace(cfg, timeout=min(cfg.timeout, 10)))
            api = PushApi(dev)
            err = None
            try:
                try:
                    api.connect()
                    test = wantest.test_line(api, links[idx],
                                             cfg.wan.ping_targets or None)
                    findings = wantest.diagnose_line(
                        api.fetch, links, idx, shown_offline=shown_offline,
                        ping_ok=test["ok"], source=test["source"],
                        ran=test["ran"], weak=test["weak"], reason=test["reason"])
                except (DeviceError, PushError) as exc:
                    err = str(exc)[:200]
            finally:
                dev.close()
            if err is not None:
                report = {"status": "failed", "steps": [{
                    "level": "error",
                    "msg": f"Could not reach the router to test {label}: {err}. "
                           f"Check that it is online and that its read-write "
                           f"login on the Devices page works."}]}
            else:
                report = wantest.report_from(test, findings, label, shown_offline)
            audit = self._auditlog()
            if audit:
                audit.append(name, (user or {}).get("login", ""), "wan", "test-line",
                             "ok" if report["status"] == "healthy" else report["status"],
                             f"{label}: {report['status']}",
                             "; ".join(st["msg"] for st in report["steps"]))
                audit.close()
            return self._feature_tab_page(
                name, user, "wan",
                report_html=_wan_test_report_html(report, label))

        def _device_remote_regenerate_post(self, flat, user):
            """"Forgot to copy it" fix for the Remote access tab: revoke the
            named temporary login and recreate it immediately under the same
            username with a fresh password, then show the one-time reveal
            page again — the only way to recover, since RouterOS never
            returns a password once set and mikromon never stores one."""
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .push.plan import Operation, Plan
            from .push.features import (
                _REMOTE_TAG, _REMOTE_SCHED_PREFIX, _REMOTE_DEFAULT_MINUTES,
                _REMOTE_DEFAULT_GROUP)

            name = flat.get("device", "")
            username = (flat.get("username") or "").strip()
            q = quote(name)
            if not self._can_manage_device(user, name):
                return self._send(403, "forbidden")
            if not username:
                return self._send(400, "no login selected")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "no such device")
            cfg = build_device(raw, defaults)
            audit = self._auditlog()
            uname = (user or {}).get("login", "")
            dev = rw_device(cfg)
            api = PushApi(dev)
            pusher = Pusher(cfg, api, dry_run=False, audit=audit, user=uname)
            try:
                try:
                    api.connect()
                    users = api.fetch(("user",))
                    scheds = api.fetch(("system", "scheduler"))
                except (DeviceError, PushError) as exc:
                    return self._redirect(
                        f"/device?name={q}&tab=remote&error=" + quote(str(exc)))
                existing = next((u for u in users if u.get("name") == username), None)
                if existing is None or not str(
                        existing.get("comment", "")).startswith(_REMOTE_TAG):
                    return self._redirect(
                        f"/device?name={q}&tab=remote&error=" +
                        quote(f"'{username}' is not a mikromon-managed "
                              f"temporary login."))
                ops = [Operation(
                    "remove", ("user",), {".id": existing[".id"]},
                    desc=f"revoke temporary login '{username}' (regenerating)")]
                sched = next((s for s in scheds
                             if s.get("name") == _REMOTE_SCHED_PREFIX + username),
                            None)
                if sched:
                    ops.append(Operation(
                        "remove", ("system", "scheduler"), {".id": sched[".id"]},
                        desc=f"cancel expiry for '{username}'"))
                new_password = _gen_password()
                new_user_params = {"name": username, "password": new_password,
                                   "group": _REMOTE_DEFAULT_GROUP,
                                   "comment": _REMOTE_TAG + username}
                # Carry over whatever address restriction the login already
                # had (it's opt-in, set at creation time) rather than
                # deciding fresh — regenerating shouldn't silently add or
                # drop a restriction the person creating it never chose here.
                existing_addr = (existing.get("address") or "").strip()
                if existing_addr:
                    new_user_params["address"] = existing_addr
                ops.append(Operation(
                    "add", ("user",), new_user_params,
                    desc=f"recreate temporary login '{username}' with a new "
                         f"password"))
                sched_name = _REMOTE_SCHED_PREFIX + username
                event = (f'/user remove [find name="{username}"]\n'
                         f'/system scheduler remove [find name="{sched_name}"]')
                ops.append(Operation(
                    "add", ("system", "scheduler"),
                    {"name": sched_name,
                     "interval": f"{_REMOTE_DEFAULT_MINUTES}m",
                     "on-event": event,
                     "comment": _REMOTE_TAG + "expiry:" + username,
                     "policy": "ftp,reboot,read,write,policy,test,password,"
                              "sensitive,romon"},
                    desc=f"expire '{username}' automatically after "
                         f"{_REMOTE_DEFAULT_MINUTES} min"))
                plan = Plan(cfg.name, ops, summary="regenerate temporary access")
                try:
                    pusher.apply(plan, feature="remote")
                except PushError as exc:
                    return self._redirect(
                        f"/device?name={q}&tab=remote&error=" + quote(str(exc)))
                address = (_device_tunnel_ip(name, devices_db)
                          or getattr(cfg, "host", "") or "")
                return self._send(200, _render_temp_login_page(
                    name, user, username, new_password, address,
                    _REMOTE_DEFAULT_MINUTES),
                    "text/html; charset=utf-8")
            finally:
                dev.close()
                if audit:
                    audit.close()

        def _device_wg_repair_post(self, flat, user):
            """Connect to the router, diagnose + self-repair the WireGuard tunnel,
            log the outcome, and render the Hub tunnel tab with a full report. A
            connection/read failure is itself reported as a failed repair (with
            the error) rather than 500-ing."""
            from .config import build_device
            from .device import DeviceError
            from .push import PushError, rw_device, wireguard_repair
            from .push.api import PushApi

            if not self._can_manage_device(user, flat.get("device", "")):
                return self._send(403, "forbidden")
            name = flat.get("device", "")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "no such device")
            if self._riding(name):
                # (The Hub tunnel tab this used to render went in June; the
                # Provision page is where a shared router is explained.)
                return self._device_provision_page(name, user,
                                                   error=_RIDING_MSG)
            cfg = build_device(raw, defaults)
            actor = (user or {}).get("login", "")
            dev = rw_device(cfg)
            api = PushApi(dev)
            report, err = None, None
            try:
                api.connect()
                # The repair rewrites the tunnel itself, so it gets Safe mode
                # like any other change: armed first, and taken down again
                # straight away if the repair found nothing to fix.
                from .push import Pusher
                pusher = Pusher(cfg, api, dry_run=False,
                                audit=self._auditlog(), user=actor)
                armed = _safe_arm(
                    pusher, slug="hubtunnel",
                    hub_ip=(_hub_tunnel_ip(_hub_load(_hub_path(devices_db)))
                            if devices_db else ""),
                    safe=True, tracker=safemode)
                report = wireguard_repair(api)
                if armed["token"]:
                    if report.get("applied"):
                        safemode.register(
                            device=name, feature="hubtunnel",
                            backup=armed["backup"], token=armed["token"],
                            user=actor, mode=armed["mode"],
                            org_id=(user or {}).get("org_id"))
                    else:
                        pusher.apply(pusher.plan_disarm_revert(
                            token=armed["token"]), feature="hubtunnel:arm-revert")
            except (DeviceError, PushError) as exc:
                err = str(exc)
            finally:
                dev.close()
            if err is not None:
                report = {"status": "failed", "version": "?", "supported": True,
                          "applied": [],
                          "steps": [{"level": "error",
                                     "msg": f"Could not connect to the router to "
                                            f"check the tunnel: {err}. Verify the "
                                            f"Host and the read-write push user on "
                                            f"the Devices page."}]}
            audit = self._auditlog()
            if audit:
                summary = "; ".join(s["msg"] for s in report["steps"])
                ok = report["status"] not in ("failed",)
                audit.append(name, actor, "hubtunnel", "wg-repair",
                             "ok" if ok else "error",
                             f"tunnel self-repair: {report['status']} "
                             f"({len(report['applied'])} fix(es))", summary)
                audit.close()
            return self._feature_tab_page(
                name, user, "hubtunnel",
                report_html=_wg_repair_report_html(report))

        def _push_vpn_routes_to(self, names, user) -> list:
            """Auto-apply (commit, not preview) the VPN tab's routes on every
            device in `names` — called right after a grouping change
            (make-main/add-member/remove-member/stop-main) so the routes go
            out immediately instead of requiring someone to open each
            router's own VPN tab and click Preview/Apply by hand. Best-effort
            per device; returns a list of "name: error" strings for whichever
            ones failed (empty if every push succeeded)."""
            from .config import build_device
            from .device import DeviceError
            from .push import FEATURES, Pusher, PushError, rw_device
            from .push.api import PushApi

            feature = FEATURES["tunnel"]
            uname = (user or {}).get("login", "")
            errors = []
            for member_name in names:
                raw = self._device_raw(member_name)
                if raw is None:
                    errors.append(f"{member_name}: not found")
                    continue
                cfg = build_device(raw, defaults)
                audit = self._auditlog()
                dev = rw_device(cfg)
                try:
                    # Quick bounded probe first (a sub-unit being offline is a
                    # normal case) so one unreachable router in the group
                    # doesn't hang this request for its full configured
                    # timeout — see the same pattern in device offboarding.
                    if not dev.reachable(timeout=4.0, attempts=1):
                        errors.append(f"{member_name}: router unreachable — "
                                      f"routes not pushed")
                        continue
                    api = PushApi(dev)
                    pusher = Pusher(cfg, api, dry_run=False, audit=audit,
                                    user=uname)
                    try:
                        api.connect()
                        flat: dict = {}
                        _prep_vpn_group(member_name, flat, devices_db)
                        plan = feature["plan"](pusher, cfg, flat, {})
                    except (DeviceError, PushError) as exc:
                        if audit:
                            audit.append(member_name, uname, "tunnel", "apply",
                                         "error",
                                         f"auto-push after VPN group change "
                                         f"failed: {exc}", str(exc))
                        errors.append(f"{member_name}: {exc}")
                        continue
                    if plan.empty:
                        continue
                    # Routes through the tunnel are the change most able to
                    # cut a router off from the hub it is configured from,
                    # so every router in the group gets the same safety net
                    # as a change made on its own tab.
                    try:
                        _safe_apply(
                            pusher, plan, slug="tunnel", device=member_name,
                            hub_ip=_hub_tunnel_ip(_hub_load(_hub_path(
                                devices_db))),
                            safe=True, tracker=safemode, user=uname,
                            org_id=(user or {}).get("org_id"))
                    except PushError as exc:
                        errors.append(f"{member_name}: {exc}")
                finally:
                    dev.close()
                    if audit:
                        audit.close()
            return errors

        def _push_hub_endpoint_to(self, names, endpoint, port, user,
                                  pubkey=None) -> list:
            """Push a new hub endpoint-address/port (and optionally a new
            public-key, for a full identity migration where the new server
            generated its own fresh keypair instead of the old private key
            being copied over) to every already-provisioned router in
            `names`. Same bounded-reachability pattern as
            _push_vpn_routes_to so one offline router can't hang the whole
            operation; best-effort, returns "name: error" strings for
            whichever ones failed."""
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, hub_endpoint_ops, rw_device
            from .push.api import PushApi

            uname = (user or {}).get("login", "")
            errors = []
            for name in names:
                raw = self._device_raw(name)
                if raw is None:
                    errors.append(f"{name}: not found")
                    continue
                cfg = build_device(raw, defaults)
                audit = self._auditlog()
                dev = rw_device(cfg)
                try:
                    if not dev.reachable(timeout=4.0, attempts=1):
                        errors.append(f"{name}: router unreachable — "
                                      f"endpoint not updated")
                        continue
                    api = PushApi(dev)
                    pusher = Pusher(cfg, api, dry_run=False, audit=audit,
                                    user=uname)
                    try:
                        api.connect()
                        ops = hub_endpoint_ops(pusher, endpoint, port,
                                               pubkey=pubkey)
                    except (DeviceError, PushError) as exc:
                        if audit:
                            audit.append(name, uname, "hubtunnel", "apply",
                                         "error",
                                         f"hub endpoint update failed: {exc}",
                                         str(exc))
                        errors.append(f"{name}: {exc}")
                        continue
                    if ops:
                        from .push.plan import Plan
                        try:
                            pusher.apply(Plan(cfg.name, ops,
                                              summary="hub endpoint update"),
                                        feature="hubtunnel")
                        except PushError as exc:
                            errors.append(f"{name}: {exc}")
                finally:
                    dev.close()
                    if audit:
                        audit.close()
            return errors

        def _device_vpn_make_main_post(self, flat, user):
            """Make this router the main VPN host: connect live and detect
            its own LAN subnet, register it in hub.json, then push routes
            right away (a no-op today since it has no sub-units yet, but
            keeps behavior consistent with add/remove-member). Refuses if
            this device is already part of a group, either role."""
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .push.features import _detect_lan_subnets

            name = flat.get("device", "")
            q = quote(name)
            if devices_db is None:
                return self._send(400, "device management not enabled")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "no such device")
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            role, _info = _vpn_group_info(hub, name)
            if role is not None:
                return self._redirect(f"/device?name={q}&tab=tunnel&msg=" +
                                      quote("Already part of a VPN group."))
            cfg = build_device(raw, defaults)
            dev = rw_device(cfg)
            api = PushApi(dev)
            pusher = Pusher(cfg, api, dry_run=True)
            detected = []
            try:
                try:
                    api.connect()
                    detected = _detect_lan_subnets(pusher, cfg)
                except (DeviceError, PushError) as exc:
                    return self._redirect(
                        f"/device?name={q}&tab=tunnel&msg=" +
                        quote(f"Could not reach the router to detect its "
                              f"network: {exc}"))
            finally:
                dev.close()
            if not detected:
                return self._redirect(
                    f"/device?name={q}&tab=tunnel&msg=" +
                    quote("Could not detect a LAN network on this router to share."))
            subnet = detected[0]
            err = _subnet_conflict(hub, name, subnet)
            if err:
                return self._redirect(f"/device?name={q}&tab=tunnel&msg=" + quote(err))
            hub.setdefault("vpn_groups", {})[name] = {"subnet": subnet, "members": {}}
            _hub_save(hub_file, hub)
            _sync_vpn_group_to_hub(devices_db)
            errors = self._push_vpn_routes_to([name], user)
            msg = f"{name} is now the main VPN host, sharing {subnet}."
            if errors:
                msg += " Route push warning: " + "; ".join(errors)
            return self._redirect(
                f"/device?name={q}&tab=tunnel&msg=" + quote(msg))

        def _device_vpn_add_member_post(self, flat, user):
            """Add another company router as a sub-unit of this router's
            VPN group: connect live to the CHOSEN device (using its own
            stored credentials) to detect its LAN subnet, validate it
            doesn't conflict with anything already registered, record it,
            then push the updated routes to the main host and every
            sub-unit (including the new one) right away — see
            _push_vpn_routes_to."""
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .push.features import _detect_lan_subnets

            name = flat.get("device", "")
            member_name = (flat.get("member") or "").strip()
            q = quote(name)
            if not member_name:
                return self._send(400, "no sub-unit selected")
            if not self._can_manage_device(user, member_name):
                return self._send(403, "forbidden")
            if devices_db is None:
                return self._send(400, "device management not enabled")
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            role, info = _vpn_group_info(hub, name)
            if role != "main":
                return self._send(400, "this router is not a VPN main host")
            member_role, _ = _vpn_group_info(hub, member_name)
            if member_role is not None:
                return self._redirect(
                    f"/device?name={q}&tab=tunnel&msg=" +
                    quote(f"{member_name} is already part of a VPN group."))
            member_raw = self._device_raw(member_name)
            if member_raw is None:
                return self._send(404, "no such device")
            cfg = build_device(member_raw, defaults)
            dev = rw_device(cfg)
            api = PushApi(dev)
            pusher = Pusher(cfg, api, dry_run=True)
            detected = []
            try:
                try:
                    api.connect()
                    detected = _detect_lan_subnets(pusher, cfg)
                except (DeviceError, PushError) as exc:
                    return self._redirect(
                        f"/device?name={q}&tab=tunnel&msg=" +
                        quote(f"Could not reach {member_name} to detect its "
                              f"network: {exc}"))
            finally:
                dev.close()
            if not detected:
                return self._redirect(
                    f"/device?name={q}&tab=tunnel&msg=" +
                    quote(f"Could not detect a LAN network on {member_name} "
                          f"to share."))
            subnet = detected[0]
            err = _subnet_conflict(hub, member_name, subnet)
            if err:
                return self._redirect(f"/device?name={q}&tab=tunnel&msg=" + quote(err))
            info.setdefault("members", {})[member_name] = {"subnet": subnet}
            _hub_save(hub_file, hub)
            _sync_vpn_group_to_hub(devices_db)
            targets = [name] + list((info.get("members") or {}).keys())
            errors = self._push_vpn_routes_to(targets, user)
            msg = (f"Added {member_name} ({subnet}) — routes pushed "
                   f"automatically to {', '.join(targets)}.")
            if errors:
                msg += " Failed for: " + "; ".join(errors)
            return self._redirect(
                f"/device?name={q}&tab=tunnel&msg=" + quote(msg))

        def _device_vpn_remove_member_post(self, flat, user):
            """Remove a sub-unit from this router's VPN group, then push
            straight away to the main host, every remaining sub-unit (routes
            change since the group shrank) and the removed router itself
            (tunnel_plan naturally reconciles its stale route away once it's
            no longer in the group) — see _push_vpn_routes_to."""
            name = flat.get("device", "")
            member_name = (flat.get("member") or "").strip()
            q = quote(name)
            if devices_db is None:
                return self._send(400, "device management not enabled")
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            role, info = _vpn_group_info(hub, name)
            msg = f"Removed {member_name} from the VPN group."
            if role == "main" and member_name in (info.get("members") or {}):
                del info["members"][member_name]
                _hub_save(hub_file, hub)
                _sync_vpn_group_to_hub(devices_db)
                targets = [name, member_name] + list((info.get("members") or {}).keys())
                errors = self._push_vpn_routes_to(targets, user)
                msg += " Routes pushed automatically."
                if errors:
                    msg += " Failed for: " + "; ".join(errors)
            return self._redirect(
                f"/device?name={q}&tab=tunnel&msg=" + quote(msg))

        def _device_vpn_stop_main_post(self, flat, user):
            """Stop being a VPN main host — only allowed with zero
            sub-units, to avoid silently orphaning connected routers
            without an explicit removal step first."""
            name = flat.get("device", "")
            q = quote(name)
            if devices_db is None:
                return self._send(400, "device management not enabled")
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            role, info = _vpn_group_info(hub, name)
            if role != "main":
                return self._redirect(f"/device?name={q}&tab=tunnel")
            if info.get("members"):
                return self._redirect(
                    f"/device?name={q}&tab=tunnel&msg=" +
                    quote("Remove all sub-units first before stopping as "
                          "the main host."))
            (hub.get("vpn_groups") or {}).pop(name, None)
            _hub_save(hub_file, hub)
            _sync_vpn_group_to_hub(devices_db)
            errors = self._push_vpn_routes_to([name], user)
            msg = f"{name} is no longer a VPN main host."
            if errors:
                msg += " Route cleanup warning: " + "; ".join(errors)
            return self._redirect(
                f"/device?name={q}&tab=tunnel&msg=" + quote(msg))

        def _device_vpn_refresh_post(self, flat, user):
            """Force re-push VPN routes + the forward-chain firewall rule to
            a router's WHOLE group (main + every sub-unit) right now — for
            when the push logic itself has changed since the group was
            created (e.g. a firewall rule added in a later mikromon update)
            or a router was offline during the original auto-push, and the
            group needs to pick up the current behavior without a
            disruptive remove-and-re-add."""
            name = flat.get("device", "")
            q = quote(name)
            if not self._can_manage_device(user, name):
                return self._send(403, "forbidden")
            if devices_db is None:
                return self._send(400, "device management not enabled")
            hub = _hub_load(_hub_path(devices_db))
            role, info = _vpn_group_info(hub, name)
            if role is None:
                return self._redirect(f"/device?name={q}&tab=tunnel&msg=" +
                                      quote("Not part of a VPN group."))
            if role == "main":
                targets = [name] + list((info.get("members") or {}).keys())
            else:  # member; info is the main host's name
                main_group = (hub.get("vpn_groups") or {}).get(info, {})
                targets = [info] + list((main_group.get("members") or {}).keys())
            errors = self._push_vpn_routes_to(targets, user)
            msg = f"Routes refreshed for {', '.join(targets)}."
            if errors:
                msg += " Failed for: " + "; ".join(errors)
            return self._redirect(
                f"/device?name={q}&tab=tunnel&msg=" + quote(msg))

        def _device_nextdns_post(self, flat, user):
            """Enable/disable this router's own NextDNS.io cloud profile.
            Enabling auto-creates a fresh profile via the API (cloning the
            superadmin-configured template, if any) and pushes the router's
            DNS to it immediately; disabling deletes the profile (best-effort
            — a failed delete still clears the local state rather than
            leaving the router stuck showing 'enabled'). One click, no
            separate Preview/Apply step — see _nextdns_box.

            On a router with several uplinks this also provisions (or tears
            down) one cloned profile per extra uplink, so each internet line
            gets its own query log while filtering identically — see
            _nextdns_cleanup_legacy."""
            name = flat.get("device", "")
            q = quote(name)
            if not self._can_manage_device(user, name):
                return self._send(403, "forbidden")
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "not found")
            nextdns_cfg = auth.get_nextdns() if auth else {}
            api_key = nextdns_cfg.get("api_key", "")
            enable = flat.get("enable") == "1"
            if enable and not api_key:
                return self._redirect(
                    f"/device?name={q}&tab=nextdns&msg=" +
                    quote("NextDNS isn't set up on this server yet — a "
                          "superadmin needs to add an API key first "
                          "(Platform admin -> NextDNS)."))
            from .config import build_device
            from . import nextdns as nextdns_client
            wan_notes, wan_errors = [], []
            restore_from = {}
            if enable:
                if not (raw.get("nextdns_enabled") and raw.get("nextdns_profile_id")):
                    try:
                        profile_id = nextdns_client.create_profile(
                            api_key, name)
                    except nextdns_client.NextDnsError as exc:
                        return self._redirect(
                            f"/device?name={q}&tab=nextdns&msg=" +
                            quote(f"Could not create a NextDNS profile: {exc}"))
                    raw["nextdns_enabled"] = True
                    raw["nextdns_profile_id"] = profile_id
                    # The optional platform-wide template is applied the same
                    # way the per-uplink profiles are: copied across after
                    # creation, because NextDNS has no server-side clone (see
                    # nextdns.create_profile). Best-effort — a router with a
                    # working profile that merely started blank is a far
                    # better outcome than a failed enable.
                    template = (nextdns_cfg.get("template_profile", "") or "").strip()
                    if template:
                        tmpl_errs = _nextdns_mirror_settings(
                            api_key, template, [profile_id])
                        if tmpl_errs:
                            wan_errors.append(
                                "could not copy the template profile's "
                                "settings onto the new profile: "
                                + "; ".join(tmpl_errs))
                # A router that was provisioned while mikromon briefly ran
                # a profile per uplink still carries the extras; enabling is
                # as good a moment as any to let go of them.
                wan_notes += _nextdns_cleanup_legacy(api_key, raw)
            else:
                # Read out before it is cleared: the push below needs it to
                # put the customer's own resolvers back, and the stored copy
                # has done its job once that lands.
                restore_from = dict(raw.get("nextdns_dns_snapshot") or {})
                wan_errors += _nextdns_drop(api_key, raw, defaults)
            store = self._devstore()
            if store is not None:
                store.upsert(raw, defaults, org_id=None)
                store.close()

            # Push the DNS change to the router right now (best-effort — the
            # enabled/profile state above is already saved either way; the
            # tab's own "Status" line shows if this push still needs a retry).
            msg = "NextDNS enabled for this router." if enable else \
                  "NextDNS disabled for this router."
            if wan_notes:
                msg += " " + "; ".join(wan_notes) + "."
            if wan_errors:
                msg += " " + "; ".join(wan_errors) + "."
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            from .push.features import nextdns_cloud_ops
            cfg = build_device(raw, defaults)
            audit = self._auditlog()
            dev = rw_device(cfg)
            snapshot_taken = False
            try:
                if not dev.reachable(timeout=4.0, attempts=1):
                    msg += " Router unreachable right now — the DNS change " \
                           "will show as pending until it's back."
                else:
                    api = PushApi(dev)
                    pusher = Pusher(cfg, api, dry_run=False, audit=audit,
                                    user=(user or {}).get("login", ""))
                    api.connect()
                    if enable:
                        # Photograph what they had BEFORE anything is written,
                        # so disabling can hand it back. Only on the first
                        # enable: re-enabling an already-enabled router would
                        # otherwise photograph mikromon's own settings and
                        # call them the customer's.
                        from .push.features import nextdns_snapshot

                        if not (raw.get("nextdns_dns_snapshot") or {}):
                            taken = nextdns_snapshot(api)
                            if taken:
                                raw["nextdns_dns_snapshot"] = taken
                                snapshot_taken = True
                        plan = nextdns_cloud_ops(pusher, cfg.nextdns_profile_id)
                    else:
                        from .push.features import nextdns_restore_ops

                        plan = nextdns_restore_ops(pusher, restore_from)
                    if plan.empty:
                        # Empty can mean "already correct" (fine, no news) or
                        # "RouterOS is too old for DNS-over-HTTPS" (silent
                        # no-op otherwise — the profile was created but never
                        # actually gets used on this router until it's
                        # upgraded). Only the latter needs surfacing.
                        if enable and "7.1" in plan.summary:
                            msg += (" This router's RouterOS is too old for "
                                    "DNS-over-HTTPS (needs 7.1+), so the DNS "
                                    "change could not be pushed — the "
                                    "profile was created and will start "
                                    "being used once the router is upgraded.")
                    else:
                        pusher.apply(plan, feature="nextdns-cloud")
            except (DeviceError, PushError) as exc:
                msg += f" Push failed: {exc}"
            finally:
                dev.close()
                if audit:
                    audit.close()
            if snapshot_taken:
                # Second write, deliberately: the snapshot can only be read
                # off the router, and it has to be read before the push
                # overwrites what it is recording.
                prev = (raw.get("nextdns_dns_snapshot", {})
                        .get("dns", {}).get("servers", ""))
                store = self._devstore()
                if store is not None:
                    store.upsert(raw, defaults, org_id=None)
                    store.close()
                msg += (f" Saved this router's previous DNS settings"
                        + (f" (servers: {prev})" if prev else "")
                        + " — disabling NextDNS will put them back.")
            elif not enable:
                msg += (" Its previous DNS settings were restored."
                        if restore_from.get("dns") else
                        " No saved previous settings for this router, so its "
                        "DNS-over-HTTPS was simply cleared.")
            return self._redirect(f"/device?name={q}&tab=nextdns&msg=" + quote(msg))

        def _nextdns_leave(self, name, label) -> str:
            """Take NextDNS off a router the DNS tab has just switched to
            another provider (`label`): delete its profiles and clear its
            NextDNS state. Nothing to put back on the router -- the switch
            that called this has already set the new DNS. Returns the
            sentence for the message."""
            raw = self._device_raw(name)
            if raw is None:
                return ""
            api_key = (auth.get_nextdns() if auth else {}).get("api_key", "")
            notes = _nextdns_drop(api_key, raw, defaults)
            store = self._devstore()
            if store is not None:
                store.upsert(raw, defaults, org_id=None)
                store.close()
            if notes:
                return (f"Switched from NextDNS to {label}. NextDNS is off for "
                        f"this router, but " + "; ".join(notes) + ".")
            return (f"Switched from NextDNS to {label}, and deleted this "
                    f"router's NextDNS profile.")

        def _nextdns_prereqs(self, flat, user):
            """Common guard + lookup for every NextDNS settings-panel POST
            below: CSRF, device ownership, and that this router actually has
            an enabled profile + a configured platform API key. Returns
            (api_key, profile_id, name, None) on success, or
            (None, None, None, response) to return directly on failure."""
            name = flat.get("device", "")
            q = quote(name)
            if not self._can_manage_device(user, name):
                return None, None, None, self._send(403, "forbidden")
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return None, None, None, self._send(400, "bad csrf token")
            raw = self._device_raw(name)
            if raw is None:
                return None, None, None, self._send(404, "not found")
            from .config import build_device
            cfg = build_device(raw, defaults)
            api_key = (auth.get_nextdns() if auth else {}).get("api_key", "")
            if not (cfg.nextdns_enabled and cfg.nextdns_profile_id and api_key):
                return None, None, None, self._redirect(
                    f"/device?name={q}&tab=nextdns&msg=" +
                    quote("NextDNS isn't enabled for this router."))
            return api_key, cfg.nextdns_profile_id, name, None

        def _device_nextdns_security_post(self, flat, user):
            api_key, pid, name, err = self._nextdns_prereqs(flat, user)
            if err is not None:
                return err
            from . import nextdns as nextdns_client
            patch = {key: (f"f_{key}" in flat)
                    for key, _l, _h in _NEXTDNS_SECURITY_FIELDS}
            try:
                nextdns_client.update_section(api_key, pid, "security", patch)
                msg = "Security settings saved."
            except nextdns_client.NextDnsError as exc:
                msg = f"Could not save security settings: {exc}"
            return self._redirect(
                f"/device?name={quote(name)}&tab=nextdns&msg=" + quote(msg))

        def _device_nextdns_privacy_settings_post(self, flat, user):
            api_key, pid, name, err = self._nextdns_prereqs(flat, user)
            if err is not None:
                return err
            from . import nextdns as nextdns_client
            patch = {key: (f"b_{key}" in flat)
                    for key, _l, _h in _NEXTDNS_PRIVACY_BOOLS}
            try:
                nextdns_client.update_section(api_key, pid, "privacy", patch)
                msg = "Privacy settings saved."
            except nextdns_client.NextDnsError as exc:
                msg = f"Could not save privacy settings: {exc}"
            return self._redirect(
                f"/device?name={quote(name)}&tab=nextdns&msg=" + quote(msg))

        def _device_nextdns_parental_post(self, flat, user):
            api_key, pid, name, err = self._nextdns_prereqs(flat, user)
            if err is not None:
                return err
            from . import nextdns as nextdns_client

            def merge(curated, live_key, prefix, add_field):
                # Curated ids are best-effort guesses (NextDNS doesn't
                # publish a fixed catalog) — confirmed live: an invalid one
                # gets the WHOLE patch rejected by NextDNS's API (a single
                # opaque "invalid" error, no indication which id). Only
                # ever send a curated id when it's actually been CHECKED —
                # never the full curated list regardless of state — so a
                # bad id blocks just that one explicit action instead of
                # silently blocking every future save forever (which is
                # exactly what including all of them unconditionally did).
                # Whatever the live profile already has is safe to always
                # include (NextDNS gave us those ids itself), so those
                # never silently drop out.
                live = pc.get(live_key) or []
                live_ids = {c["id"] for c in live if c.get("id")}
                curated_ids = {iid for iid, _label in curated}
                checked = {iid for iid in (live_ids | curated_ids)
                          if f"{prefix}_{iid}" in flat}
                new_id = (flat.get(add_field) or "").strip().lower()
                ids = live_ids | checked | ({new_id} if new_id else set())
                return [{"id": iid, "active": iid in checked or iid == new_id}
                       for iid in sorted(ids)]

            try:
                profile = nextdns_client.get_profile(api_key, pid)
                pc = profile.get("parentalControl") or {}
            except nextdns_client.NextDnsError as exc:
                msg = f"Could not read current parental control settings: {exc}"
                return self._redirect(
                    f"/device?name={quote(name)}&tab=nextdns&msg=" + quote(msg))
            # Three independent PATCH calls, not one combined one — a bad
            # id rejected in categories must not also block services or the
            # plain boolean toggles from saving (confirmed live: it did,
            # every single time, as long as a bad id stayed on the form).
            results = []
            rejected_all = []

            # The plain on/off switches are safe to send as one patch: their
            # keys are fixed and NextDNS knows all of them.
            try:
                nextdns_client.update_section(
                    api_key, pid, "parentalControl",
                    {key: (f"b_{key}" in flat)
                     for key, _l, _h in _NEXTDNS_PARENTAL_BOOLS})
                results.append("switches: saved")
            except nextdns_client.NextDnsError as exc:
                results.append(f"switches: FAILED ({exc})")

            # Categories and services are lists of ids NextDNS validates as a
            # whole, so ONE id it does not recognise used to fail the entire
            # section and discard everything else the customer had ticked.
            # Now the valid ones save and the refused id is named.
            for label, kind, catalog, prefix, add_field in (
                ("categories", "categories", _NEXTDNS_CATEGORIES, "cat",
                 "add_category"),
                ("services", "services", _NEXTDNS_SERVICES, "svc",
                 "add_service"),
            ):
                entries = merge(catalog, kind, prefix, add_field)
                was_on = {str(e.get("id")) for e in (pc.get(kind) or [])
                          if e.get("active")}
                now_on = {str(e["id"]) for e in entries if e.get("active")}
                touched = (now_on ^ was_on) or now_on
                try:
                    _saved, _bad = nextdns_client.set_parental_entries(
                        api_key, pid, kind, entries, suspect_ids=touched)
                except nextdns_client.NextDnsError as exc:
                    results.append(f"{label}: FAILED ({exc})")
                    continue
                if _bad:
                    rejected_all.extend(_bad)
                    results.append(
                        f"{label}: saved, except {', '.join(sorted(_bad))} "
                        f"which NextDNS does not recognise")
                else:
                    results.append(f"{label}: saved")

            if rejected_all and auth is not None:
                # Remember them, so the same dead checkbox is not offered
                # again tomorrow. NextDNS publishes no catalogue, so the only
                # way to learn an id is wrong is to have it refused.
                try:
                    known = set(auth.get_setting("nextdns_bad_ids") or [])
                    auth.set_setting("nextdns_bad_ids",
                                     sorted(known | set(rejected_all)))
                except Exception:  # noqa: BLE001
                    log.exception("could not record rejected NextDNS ids")
            msg = "Parental control — " + "; ".join(results)
            return self._redirect(
                f"/device?name={quote(name)}&tab=nextdns&msg=" + quote(msg))

        def _device_nextdns_blocklist_post(self, flat, user):
            api_key, pid, name, err = self._nextdns_prereqs(flat, user)
            if err is not None:
                return err
            blocklist_id = (flat.get("blocklist") or "").strip()
            action = flat.get("action", "")
            if not blocklist_id:
                return self._redirect(
                    f"/device?name={quote(name)}&tab=nextdns&msg=" +
                    quote("No blocklist id given."))
            from . import nextdns as nextdns_client
            try:
                # No dedicated add/remove endpoint for blocklists (unlike
                # denylist/allowlist below) — they're part of the "privacy"
                # section's own array, so read-modify-PATCH the whole thing.
                profile = nextdns_client.get_profile(api_key, pid)
                blocklists = list(profile.get("privacy", {}).get("blocklists") or [])
                if action == "add":
                    if not any(b.get("id") == blocklist_id for b in blocklists):
                        blocklists.append({"id": blocklist_id, "active": True})
                else:
                    blocklists = [b for b in blocklists if b.get("id") != blocklist_id]
                nextdns_client.update_section(api_key, pid, "privacy",
                                              {"blocklists": blocklists})
                msg = (f"Blocklist '{blocklist_id}' "
                      f"{'added' if action == 'add' else 'removed'}.")
            except nextdns_client.NextDnsError as exc:
                msg = f"Could not update blocklists: {exc}"
            return self._redirect(
                f"/device?name={quote(name)}&tab=nextdns&msg=" + quote(msg))

        def _device_nextdns_list_post(self, flat, user):
            api_key, pid, name, err = self._nextdns_prereqs(flat, user)
            if err is not None:
                return err
            list_name = flat.get("list", "")
            if list_name not in ("denylist", "allowlist"):
                return self._send(400, "unknown list")
            domain = (flat.get("domain") or "").strip().lower()
            action = flat.get("action", "")
            from . import nextdns as nextdns_client
            try:
                if action == "add" and domain:
                    nextdns_client.add_list_entry(api_key, pid, list_name, domain)
                    msg = f"'{domain}' added to the {list_name}."
                elif action == "remove" and domain:
                    nextdns_client.remove_list_entry(api_key, pid, list_name, domain)
                    msg = f"'{domain}' removed from the {list_name}."
                else:
                    msg = "No domain given."
            except nextdns_client.NextDnsError as exc:
                msg = f"Could not update the {list_name}: {exc}"
            return self._redirect(
                f"/device?name={quote(name)}&tab=nextdns&msg=" + quote(msg))

        def _device_departments_post(self, flat, user):
            """Add, edit or remove one department.

            Saved, not pushed. Creating VLANs and moving ports is the kind of
            change that takes a site off the air when it is wrong, so it is
            written down first, shown back as a plan, and applied
            deliberately.
            """
            from . import departments as _dept
            from .devices_store import DevicesStore as _DeptStore

            name = (flat.get("device") or "").strip()
            if not name:
                return self._send(400, "no device")
            if not self._can_manage_device(user, name):
                return self._deny_manage(user, name, "departments")
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if not devices_db:
                return self._redirect(
                    f"/device?name={quote(name)}&tab=departments&error="
                    + quote("This server has no device database."))

            back = f"/device?name={quote(name)}&tab=departments"
            store = _DeptStore(devices_db)
            try:
                if (flat.get("action") or "") == "delete":
                    gone = (flat.get("name") or "").strip()
                    store.delete_department(name, gone)
                    log.info("department %r removed from %s by %s", gone,
                             name, (user or {}).get("login", "?"))
                    return self._redirect(back + "&msg=" + quote(
                        f"{gone} removed here. The VLAN stays on the router "
                        f"until you push again."))
                try:
                    dept = _dept.make(
                        flat.get("name", ""), flat.get("vlan", ""),
                        flat.get("subnet", ""), flat.get("profile_id", ""),
                        flat.get("resolvers", ""), flat.get("note", ""),
                        flat.get("ports", ""),
                        down_mbps=flat.get("down_mbps", ""),
                        up_mbps=flat.get("up_mbps", ""))
                except _dept.DepartmentError as exc:
                    return self._redirect(back + "&error=" + quote(str(exc)))

                # Checked against the ones already there, because every
                # fault that matters here is a relationship: a VLAN is only
                # wrong because a sibling has it.
                others = [d for d in store.departments(name)
                          if d["name"].lower() != dept["name"].lower()]
                problems = _dept.check_set(others + [dept])
                if problems:
                    return self._redirect(back + "&error="
                                          + quote(" ".join(problems)))
                store.save_department(name, dept,
                                      original_name=flat.get("original"))
                log.info("department %r saved on %s (vlan %s, %s) by %s",
                         dept["name"], name, dept["vlan"], dept["subnet"],
                         (user or {}).get("login", "?"))
                note = ""
                if not dept["resolvers"]:
                    note = (" It has no DNS servers of its own yet, so it "
                            "will be filtered like everyone else.")
                return self._redirect(back + "&msg=" + quote(
                    f"{dept['name']} saved on VLAN {dept['vlan']}."
                    f"{note} Nothing has been sent to the router."))
            finally:
                store.close()

        def _device_nextdns_test_post(self, flat, user):
            """Run the router-side proof and show it on the DNS tab.

            The denylist comes from the NextDNS API rather than from anything
            stored locally, so the test is checking what the profile ACTUALLY
            blocks right now — if those two ever disagree, that disagreement
            is itself the bug being hunted."""
            api_key, pid, name, err = self._nextdns_prereqs(flat, user)
            if err is not None:
                return err
            from .config import build_device
            from .device import DeviceError
            from . import nextdns as nextdns_client
            from .push import PushError, rw_device
            from .push.api import PushApi
            from .push.features import nextdns_router_test

            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "not found")
            cfg = build_device(raw, defaults)
            denied, denied_err = [], ""
            try:
                profile = nextdns_client.get_profile(api_key, pid)
                denied = [e.get("id") for e in (profile.get("denylist") or [])
                          if e.get("id")]
            except nextdns_client.NextDnsError as exc:
                denied_err = str(exc)

            # An empty denylist used to make this come back "inconclusive" and
            # hand the work back to the user, which is a poor answer to "just
            # tell me whether it works". Block one throwaway domain for the
            # few seconds the test takes, then put the list back exactly as it
            # was. example.org is deliberate: IANA reserves it for
            # documentation, so nothing real can depend on it resolving.
            probe, tries = "", 1
            if not denied and not denied_err:
                try:
                    nextdns_client.add_list_entry(
                        api_key, pid, "denylist", _NEXTDNS_PROBE_DOMAIN)
                    probe = _NEXTDNS_PROBE_DOMAIN
                    denied, tries = [probe], 4
                except nextdns_client.NextDnsError as exc:
                    denied_err = f"could not add a temporary test domain ({exc})"

            dev = rw_device(cfg)
            api = PushApi(dev)
            steps, conn_err = [], None
            try:
                try:
                    api.connect()
                    steps = nextdns_router_test(api, denied,
                                                settle_tries=tries,
                                                sleep_fn=time.sleep)
                except (DeviceError, PushError) as exc:
                    conn_err = str(exc)
            finally:
                dev.close()
                # Always, even if the test blew up: leaving a domain blocked
                # that the user never asked to block would be a worse bug than
                # whatever this was diagnosing.
                if probe:
                    try:
                        nextdns_client.remove_list_entry(
                            api_key, pid, "denylist", probe)
                    except nextdns_client.NextDnsError as exc:
                        steps.append({
                            "level": "warn",
                            "msg": f"Could not remove the temporary test "
                                   f"domain {probe} from this profile"
                                   f"'s blocked list ({exc}) - remove it by "
                                   f"hand under Blocked domains below."})
            if conn_err is not None:
                steps = [{"level": "error",
                          "msg": f"Could not reach the router to test it: "
                                 f"{conn_err}. That is a connectivity problem, "
                                 f"not a NextDNS one — check the Host and the "
                                 f"push login on the Devices page."}]
            if probe and not conn_err:
                steps.append({
                    "level": "ok",
                    "msg": f"{probe} was blocked only for the duration of this "
                           f"test and has been removed again - this profile"
                           f"'s blocked-domains list is exactly as you left "
                           f"it."})
            if denied_err:
                steps.append({"level": "warn",
                              "msg": f"Could not read this profile's blocked "
                                     f"list from NextDNS ({denied_err}), so "
                                     f"the test fell back to checking only "
                                     f"that the router resolves at all."})
            has_error = any(x["level"] == "error" for x in steps)
            has_warn = any(x["level"] == "warn" for x in steps)
            status = "failed" if has_error else "attention" if has_warn else "healthy"
            audit = self._auditlog()
            if audit:
                audit.append(name, (user or {}).get("login", ""), "nextdns",
                             "test", "ok" if status == "healthy" else status,
                             "; ".join(x["msg"] for x in steps),
                             "; ".join(x["msg"] for x in steps))
                audit.close()
            return self._feature_tab_page(
                name, user, "nextdns",
                report_html=_nextdns_test_report_html(
                    {"status": status, "steps": steps}, name))

        def _device_nextdns_reapply_post(self, flat, user):
            """The DNS tab's "Re-apply to this router" button: push this
            router's one NextDNS profile to it again, and clear away anything
            left over from the retired per-uplink scheme.

            Both halves matter. The push is the ordinary repair for a router
            whose /ip/dns drifted, and it is also what removes the old DoH
            switcher script and scheduler — left alone, that scheduler goes on
            rewriting use-doh-server every minute and fights whatever this
            sets. The cleanup deletes the extra NextDNS profiles that scheme
            created, which nothing refers to any more. Idempotent: on a router
            that never had any of it, this is just a re-push."""
            api_key, _pid, name, err = self._nextdns_prereqs(flat, user)
            if err is not None:
                return err
            from .config import build_device

            raw = self._device_raw(name)
            if raw is None:
                return self._send(404, "not found")
            notes = _nextdns_cleanup_legacy(api_key, raw)
            store = self._devstore()
            if store is not None:
                store.upsert(raw, defaults, org_id=None)
                store.close()
            cfg = build_device(raw, defaults)
            msg = "NextDNS re-applied to this router."
            if notes:
                msg += " " + "; ".join(notes) + "."
            msg += self._nextdns_push(cfg, user)
            return self._redirect(
                f"/device?name={quote(name)}&tab=nextdns&msg=" + quote(msg))

        def _dashboard_suggestion_post(self, flat, user):
            """Ignore (or restore) one suggestion for one router.

            Scoped to the exact condition key, so dismissing a port that is
            dark on purpose does not silence the port beside it. It hides the
            SUGGESTION only -- the condition carries on being tracked and
            still alerts. A dashboard tidy-up that quietly switched monitoring
            off would be a trap, and the one thing nobody would expect from a
            button labelled Ignore."""
            name = flat.get("device", "")
            key = (flat.get("key") or "").strip()
            action = flat.get("action", "")
            if not self._can_manage_device(user, name):
                return self._send(403, "forbidden")
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if not key or action not in ("ignore", "restore"):
                return self._redirect("/dashboard")
            store = self._devstore()
            if store is None:
                return self._send(400, "device management not enabled")
            try:
                raw = store.raw(name)
                if raw is None:
                    return self._send(404, "no such device")
                keys = [str(k) for k in (raw.get("ignored_suggestions") or [])]
                if action == "ignore" and key not in keys:
                    keys.append(key)
                elif action == "restore":
                    keys = [k for k in keys if k != key]
                raw["ignored_suggestions"] = keys
                store.upsert(raw, defaults, original_name=name)
            finally:
                store.close()
            return self._redirect("/dashboard")

        def _hub_reload_peers_post(self, flat, user):
            """Rebuild wg-peers.conf from hub.json leases and write it.
            Writing the file triggers the mikromon-wg-reload.path unit to run
            wg syncconf on the hub automatically."""
            if not devices_db:
                return self._send(400, "device management not enabled")
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            peers_path = hub.get("wg_peers") or _WG_PEERS_DEFAULT
            leases = _hub_wg_leases(hub)
            # Which names still have a device. A lease whose device was
            # renamed or deleted stays in hub.json, so the peer count and
            # the device count are different numbers -- and reporting the
            # first as if it were the second reads like a bug in the count.
            live: set = set()
            _ds = None
            try:
                from .devices_store import DevicesStore as _DS
                _ds = _DS(devices_db)
                live = set(_ds.names())
            except Exception:  # noqa: BLE001 — the reload still works
                log.exception("could not read device names for the peer reload")
            finally:
                if _ds is not None:
                    _ds.close()
            ok, err_msg = _write_wg_peers(peers_path, leases, prefer=live)
            count = sum(1 for v in leases.values()
                        if v.get("pubkey") and v.get("ip"))
            orphans = sorted(n for n, v in leases.items()
                             if v.get("pubkey") and v.get("ip")
                             and not n.startswith("person:")
                             and live and n not in live)
            name = flat.get("device", "")
            if ok:
                extra = ""
                if orphans:
                    extra = (f" {len(orphans)} of those belong to no device "
                             f"any more, left behind by a rename or a delete "
                             f"({', '.join(orphans[:6])}"
                             f"{', …' if len(orphans) > 6 else ''}). They are "
                             f"harmless but they hold tunnel addresses.")
                msg = quote(f"Hub peers reloaded — {count} peer(s) written to "
                            f"{peers_path}.{extra} The wg-reload service "
                            f"applies them to WireGuard automatically.")
            else:
                msg = quote(f"Could not write {peers_path}: {err_msg}")
            if name:
                return self._redirect(
                    f"/device?name={quote(name)}&tab=hubtunnel&msg=" + msg)
            # Pressed from Platform admin, where this belongs: it is a
            # hub-wide action, and the routers it exists to rescue are the
            # ones whose own pages cannot be opened.
            if flat.get("from") == "superadmin":
                return self._redirect(
                    ("/superadmin?ok=" if ok else "/superadmin?error=") + msg)
            return self._redirect("/dashboard")

        def _serve_logs(self, user):
            # Open to members too, scoped below. A member responsible for
            # three branches needs to see what happened on those three --
            # locking them out meant asking the owner every time, and the
            # owner is not the person on site.
            if not user:
                return self._send(403, "forbidden")
            audit = self._auditlog()
            rows = audit.recent(limit=200) if audit else []
            if audit:
                audit.close()
            alog = self._alertlog()
            alert_rows = alog.recent(limit=200) if alog else []
            if alog:
                alog.close()
            # Neither log has an org column, so scope both by device ownership.
            # Always scoped to the viewer's own company — even for a
            # superadmin account, since this is that account's OWN Activity
            # tab, not a cross-company platform view (there is no such view;
            # /superadmin is billing/backups, not per-org activity).
            if (rows or alert_rows) and devices_db:
                ds = self._devstore()
                try:
                    org_names = (set(ds.names_for_org(user.get("org_id")))
                                 if ds else set())
                finally:
                    if ds:
                        ds.close()
                # Then narrow to what this person may actually see: an owner
                # gets the company's routers, a member only the ones
                # allocated to them. Same call the dashboard uses, so the
                # activity list can never show a router its viewer cannot
                # otherwise open.
                visible = set(AuthStore.allowed_devices(user, org_names))
                rows = [r for r in rows if r.get("device") in visible]
                alert_rows = [r for r in alert_rows
                              if r.get("device") in visible]
            return self._send(200, _render_logs(user, rows, alert_rows),
                              "text/html; charset=utf-8")

        def _devices_post(self, path, flat, multi, user):
            store = self._devstore()
            if store is None:
                return self._send(400, "device management not enabled "
                                       "(set devices_db in config)")
            try:
                if path == "/devices/delete":
                    name = flat.get("name", "")
                    raw = store.raw(name)
                    uname = (user or {}).get("login", "system")
                    result = self._try_offboard(
                        raw, name, uname, keep_tunnel=self._shared_release(name))
                    store.delete(name)
                    self._purge_device_data(name)
                    page = _render_offboard_page(name, result, "/devices", user)
                    return self._send(200, page, "text/html; charset=utf-8")
                if path == "/devices/test":
                    return self._device_test(store, flat.get("name", ""), user)
                if path == "/devices/save":
                    raw = self._device_form_to_raw(store, flat, multi)
                    orig = flat.get("original_name") or None
                    # Staff may point a device anywhere (the platform's own
                    # routers can be on its network); a company may not.
                    if user and not user.get("is_superadmin"):
                        _hub_now = _hub_load(_hub_path(devices_db))
                        problem = _device_host_problem(
                            raw.get("host", ""), {orig} if orig else set(),
                            (store.raw(orig) or {}).get("host", "")
                            if orig else "", _hub_now,
                            server_ips=_server_own_ips(_hub_now))
                        if problem:
                            log.warning("device host refused for %s (org %s): "
                                        "%r", user.get("login"),
                                        user.get("org_id"), raw.get("host"))
                            return self._send(400, f"Error: {problem}")
                    # The package's device cap, enforced on the one path that
                    # creates a device -- before a tunnel address is reserved
                    # for it. Edits and renames are not new devices, and
                    # neither is re-saving a name the company already has.
                    # This was commented out "until after testing", so any
                    # company could add as many devices as it liked whatever
                    # it had paid for.
                    if not orig and store.raw(raw.get("name", "")) is None:
                        limit = self._device_cap(user)
                        used = self._org_device_count(user["org_id"])
                        if limit and used >= limit:
                            log.info("device add refused for org %s: %s of "
                                     "%s devices in use", user["org_id"],
                                     used, limit)
                            return self._send(
                                200, _render_upgrade_wall(user, used, limit),
                                "text/html; charset=utf-8")
                    # Script-first add: no public IP entered -> provision over
                    # the tunnel. Pre-assign a stable tunnel IP now so the record
                    # is valid; the router dials home when the generated script
                    # is pasted, then the device syncs on the next poll.
                    provision_mode = not raw.get("host") and not orig
                    if provision_mode:
                        if not raw.get("name"):
                            return self._send(400, "Error: a device name is "
                                                   "required")
                        hub_file = _hub_path(devices_db)
                        hub = _hub_load(hub_file)
                        hub.setdefault("subnet", _HUB_SUBNET_DEFAULT)
                        raw["host"] = _alloc_tunnel_ip(hub, raw["name"])
                        _hub_save(hub_file, hub)
                        raw["use_ssl"] = False
                        raw["api_port"] = 8728
                    store.upsert(raw, defaults, original_name=orig,
                                 org_id=user["org_id"])
                    if orig and orig != raw.get("name"):
                        self._carry_identity(orig, raw["name"])
                    renamed = flat.get("_renamed_from")
                    note = (f"Another company already has a device called "
                            f"\"{renamed}\", so this one is saved as "
                            f"\"{raw['name']}\". You can rename it any time."
                            if renamed else "")
                    if provision_mode:
                        # Straight to the provisioning script to paste & sync.
                        return self._redirect(
                            f"/device?name={quote(raw['name'])}&tab=provision"
                            + (f"&msg={quote(note)}" if note else ""))
                    return self._redirect("/devices")
                return self._send(404, "not found")
            except Exception as exc:  # noqa: BLE001 — surface validation errors
                return self._send(400, f"Error: {exc}")
            finally:
                store.close()

        def _carry_identity(self, old: str, new: str) -> None:
            """Move everything filed under a device's OLD name to its new one.

            A router's identity is spread across four stores, all keyed by
            name: its tunnel lease and key in hub.json, its metric history,
            its recorded conditions, and the devices row. Only the last was
            being moved.

            Reported live, and visible in a diagnostics report as peers with
            no device: a renamed router lost its lease, so it looked like it
            had never been provisioned. Provisioning it again minted a SECOND
            tunnel IP and key, the device started being polled at the new
            address, and the router -- still holding the first key, still
            answering on the first address -- was reported UNREACHABLE while
            somebody was logged into it.

            Best effort, and deliberately after the rename has been written:
            the rename itself must not fail because a metrics file is
            momentarily locked.
            """
            try:
                hub_file = _hub_path(devices_db)
                hub = _hub_load(hub_file)
                if _migrate_device_name(hub, old, new):
                    _hub_save(hub_file, hub)
                    # The peers file carries the name as a comment, so it is
                    # rewritten even though no key changed -- otherwise the
                    # next diagnostics report still lists the old name.
                    _write_wg_peers(
                        hub.get("wg_peers") or _WG_PEERS_DEFAULT,
                        _hub_wg_leases(hub))
                    log.info("renamed device %r -> %r: tunnel lease carried "
                             "across", old, new)
            except Exception:  # noqa: BLE001
                log.exception("could not carry the tunnel lease from %r to %r "
                              "-- the router will look unprovisioned", old, new)
            if metrics_db:
                try:
                    from .metrics import MetricsStore as _MS
                    _ms = _MS(metrics_db)
                    try:
                        moved = _ms.rename_device(old, new)
                    finally:
                        _ms.close()
                    log.info("renamed device %r -> %r: %d samples carried "
                             "across", old, new, moved)
                except Exception:  # noqa: BLE001
                    log.exception("could not carry metrics from %r to %r",
                                  old, new)

        @staticmethod
        def _device_form_to_raw(store, flat, multi):
            def csv(s):
                return [x.strip() for x in (s or "").split(",") if x.strip()]
            orig = flat.get("original_name") or None
            orig_raw = (store.raw(orig) or {}) if orig else {}
            # The add/edit form no longer has username/password fields — the
            # provisioning script creates the login. Keep whatever the device
            # already has (so editing never wipes its credentials); provisioning
            # overwrites them with the generated user afterwards.
            uname = flat.get("username", "").strip() or orig_raw.get("username", "")
            pwd = flat.get("password", "") or orig_raw.get("password", "")
            # The form no longer has separate push-user fields — one full-access
            # login does both monitoring and config-push. Preserve any push creds
            # an older device still has (so editing it doesn't break pushing);
            # new devices have none and fall back to username/password.
            push_user = (flat.get("push_username", "").strip()
                         or orig_raw.get("push_username", ""))
            push_pwd = (flat.get("push_password", "")
                        or orig_raw.get("push_password", ""))
            checks_sel = set(multi.get("checks", []))
            # WAN uplinks come as parallel arrays, one entry per editor row,
            # in priority order (top row = highest priority).
            names = multi.get("link_name", [])
            ifaces = multi.get("link_iface", [])
            dists = multi.get("link_distance", [])
            links = []
            for i, (nm, ifc) in enumerate(zip(names, ifaces)):
                nm, ifc = nm.strip(), ifc.strip()
                if nm or ifc:
                    entry = {"name": nm, "interface": ifc, "gateway": ""}
                    dist = dists[i].strip() if i < len(dists) else ""
                    if dist:
                        try:
                            entry["distance"] = int(dist)
                        except ValueError:
                            pass
                    links.append(entry)
            # API port is required to connect, but you can leave it blank: it
            # defaults to 8729 when API-SSL is ticked, else 8728.
            api_port = (flat.get("api_port") or "").strip()
            if not api_port:
                api_port = "8729" if "use_ssl" in flat else "8728"
            return {
                "name": flat.get("name", "").strip(),
                "host": flat.get("host", "").strip(),
                "api_port": int(api_port),
                "username": uname,
                "password": pwd,
                "push_username": push_user,
                "push_password": push_pwd,
                "use_ssl": "use_ssl" in flat,
                "verify_ssl": "verify_ssl" in flat,
                "timeout": int(flat.get("timeout") or 60),
                "lan_subnets": csv(flat.get("lan_subnets")),
                "wan": {"links": links},
                "monitor_interfaces": csv(flat.get("monitor_interfaces")),
                "client_count_sources": multi.get("sources") or ["bridge", "wireless"],
                "checks": {k: (k in checks_sel) for k in DEFAULT_CHECKS},
                # Not on this form — preserve whatever the device already has
                # (so editing/saving it doesn't silently disable NextDNS and
                # orphan its live NextDNS.io profile; see _device_nextdns_post).
                "nextdns_enabled": orig_raw.get("nextdns_enabled", False),
                "nextdns_profile_id": orig_raw.get("nextdns_profile_id", ""),
                # Retired feature, preserved only so _nextdns_cleanup_legacy
                # can still find and delete the profiles it left behind.
                "nextdns_wan_profiles": dict(
                    orig_raw.get("nextdns_wan_profiles") or {}),
                # Also not on this form, and lost on every save until now:
                # the DNS a router had before NextDNS (what turning it off
                # puts back) and the suggestions somebody dismissed.
                "nextdns_dns_snapshot": dict(
                    orig_raw.get("nextdns_dns_snapshot") or {}),
                "ignored_suggestions": list(
                    orig_raw.get("ignored_suggestions") or []),
                "location": (flat.get("location") or "").strip()[:120],
            }

        def _device_test(self, store, name, user):
            raw = store.raw(name)
            if not raw:
                return self._send(404, "no such device")
            from .config import build_device
            from .device import Device, DeviceError

            cfg = build_device(raw, defaults)
            dev = Device(cfg)
            try:
                if not dev.reachable(timeout=4.0, attempts=1):
                    return self._send(200, _render_test_result(
                        name, False, f"UNREACHABLE: no TCP response from "
                        f"{cfg.host}:{cfg.api_port}", user),
                        "text/html; charset=utf-8")
                dev.connect()
                res = dev.fetch(["resource"]).resource
                detail = (f"board={res.get('board-name', '?')}  "
                          f"version={res.get('version', '?')}  "
                          f"uptime={res.get('uptime', '?')}  "
                          f"cpu={res.get('cpu-load', '?')}%")
                if _clear_stale_offline(state_file, name):
                    detail += ("   —   this device was still showing as "
                               "offline from an earlier failure; that has "
                               "been cleared, since this test just reached it.")
                return self._send(200, _render_test_result(name, True, detail, user),
                                  "text/html; charset=utf-8")
            except DeviceError as exc:
                return self._send(200, _render_test_result(name, False, str(exc),
                                  user), "text/html; charset=utf-8")
            finally:
                dev.close()

        # ---- POST ----
        def do_POST(self):
            path = urlparse(self.path).path
            # PayFast ITN: server-to-server, no auth session required.
            if path == "/billing/itn":
                return self._post_billing_itn()
            if path == "/billing/yoco-webhook":
                return self._post_yoco_webhook()
            # A guest submitting the splash page has no dashboard session and
            # no CSRF token: the portal slug, a slow bucket and the portal's
            # own required fields are the authority here.
            if path.startswith(("/portal/", "/guest/")):
                bits = path.strip("/").split("/")
                if len(bits) == 3 and bits[2] == "connect":
                    slug = unquote(bits[1])
                    wait = portal_limit.take(
                        f"{self._client_address()}:{slug}")
                    if wait:
                        return self._send(
                            429, "Too many attempts. Please wait "
                            f"{wait} seconds and try again.",
                            headers={"Retry-After": str(wait)})
                    from . import guest_wifi as W
                    flat, _multi = self._form()
                    store = self._guest_wifi_store()
                    try:
                        portal = store.get_portal_by_slug(slug)
                        if portal is None or not _wifi_enabled(portal):
                            return self._send(404, "not found")
                        hidden = {"link_login_only": flat.get(
                            "link-login-only", ""),
                            "link_orig": flat.get("link-orig", ""),
                            "client_mac": flat.get("mac", ""),
                            "client_ip": flat.get("ip", "")}
                        submitted = {k: flat.get(k, "") for k in (
                            "name", "email", "phone", "company")}
                        submitted["marketing_optin"] = _wifi_flag(
                            flat, "marketing_optin")

                        def splash(error=""):
                            values = dict(hidden)
                            try:
                                return W.render_splash_html(
                                    portal, error=error, values=submitted,
                                    **values)
                            except W.GuestWifiError:
                                # A tampered hidden MAC/IP should not hide the
                                # error behind another exception.
                                values["client_mac"] = ""
                                values["client_ip"] = ""
                                return W.render_splash_html(
                                    portal, error=error or "Check the hotspot "
                                    "details and try again.",
                                    values=submitted, **values)

                        allowed = self._wifi_portal_hosts(portal)
                        action = hidden["link_login_only"]
                        if action and not W.safe_hotspot_url(
                                action, allowed_hosts=allowed):
                            return self._send(
                                400, splash("That hotspot login address is "
                                            "not trusted."),
                                "text/html; charset=utf-8",
                                {"Cache-Control": "no-store"})
                        if not _wifi_flag(flat, "terms"):
                            return self._send(
                                400, splash("You must accept the terms before "
                                            "connecting."),
                                "text/html; charset=utf-8",
                                {"Cache-Control": "no-store"})
                        try:
                            store.record_lead(
                                portal, name=submitted["name"],
                                email=submitted["email"],
                                phone=submitted["phone"],
                                company=submitted["company"],
                                marketing_optin=submitted["marketing_optin"],
                                client_mac=hidden["client_mac"],
                                client_ip=hidden["client_ip"])
                        except W.GuestWifiError as exc:
                            return self._send(
                                400, splash(str(exc)),
                                "text/html; charset=utf-8",
                                {"Cache-Control": "no-store"})
                    finally:
                        store.close()
                    html = W.render_connected_html(
                        portal, link_login_only=hidden["link_login_only"],
                        link_orig=hidden["link_orig"], allowed_hosts=allowed)
                    return self._send(
                        200, html, "text/html; charset=utf-8",
                        {"Cache-Control": "no-store"})
            if auth is None:
                return self._send(404, "not found")
            # Paying an invoice from its emailed link: public, like the page
            # it is posted from. Its signed token is the authority, not a
            # session -- behind the login and CSRF checks below, a customer
            # was sent to log in and a logged-in one got "bad csrf token",
            # so no emailed invoice could be paid by card.
            if path == "/pay":
                return self._post_pay()
            # A provisioning script asking whose connection a router already
            # has. The router has no session; the script's token is the key.
            if path == "/provision/join":
                return self._post_provision_join()
            # An antivirus agent on a customer's PC reporting what it found.
            # No session either: the company's agent key is the authority.
            if path == "/api/v1/edr/alerts":
                return self._post_edr_alert()
            from .web_api import is_company_api_path
            if is_company_api_path(path):
                return self._company_api("POST")
            if path == "/signup":
                return self._post_signup()
            if path == "/signup/verify":
                return self._post_signup_verify()
            if path == "/signup/resend":
                return self._post_signup_resend()
            if path == "/forgot":
                return self._post_forgot()
            if path == "/forgot/reset":
                return self._post_forgot_reset()
            if path == "/login":
                return self._post_login()
            if path == "/login/2fa":
                return self._post_login_2fa()
            if path == "/logout":
                sessions.destroy(self._token())
                return self._redirect("/login", self._cookie_header("", clear=True))
            if path == "/account/2fa":
                return self._post_account_2fa()
            user = self._user()
            # Nothing else is done for someone who still has to set up the
            # two-factor sign-in they are required to use.
            if self._needs_2fa_setup(user):
                return self._redirect("/account/2fa")
            # /account: any logged-in user edits their own email/password.
            if path == "/account":
                return self._post_account()
            if path == "/account/send-test-email":
                return self._post_test_email()
            if path == "/account/telegram":
                return self._post_account_telegram()
            if path == "/tips/seen":
                return self._post_tips_seen()
            # Superadmin server-backup actions: dispatched before the
            # generic is_admin (org-owner) gate below, since a platform
            # superadmin need not be an owner of their own company.
            # /restore-upload in particular must run before _form() below,
            # which reads+decodes the body as UTF-8 and would corrupt a
            # multipart file upload's binary content.
            if path == "/superadmin/backup/create":
                return self._post_superadmin_backup_create(user)
            if path == "/superadmin/backup/delete":
                return self._post_superadmin_backup_delete(user)
            if path == "/superadmin/backup/restore":
                return self._post_superadmin_backup_restore(user)
            if path == "/superadmin/backup/restore-upload":
                return self._post_superadmin_backup_restore_upload(user)
            if path == "/superadmin/billing":
                return self._post_superadmin_billing(user)
            if path == "/superadmin/smtp":
                return self._post_superadmin_smtp(user)
            if path == "/superadmin/smtp-test":
                return self._post_superadmin_smtp_test(user)
            if path in ("/superadmin/telegram", "/superadmin/telegram-test"):
                return self._post_superadmin_telegram(user, path)
            if path == "/superadmin/ai":
                return self._post_superadmin_ai(user)
            if path == "/superadmin/offsite":
                return self._post_superadmin_offsite(user)
            if path == "/superadmin/reset-2fa":
                return self._post_superadmin_reset_2fa(user)
            if path == "/superadmin/delete-org":
                return self._post_superadmin_delete_org(user)
            if path == "/superadmin/suspend":
                return self._post_superadmin_suspend(user)
            if path == "/superadmin/restore":
                return self._post_superadmin_suspend(user, restore=True)
            if path == "/superadmin/yoco":
                return self._post_superadmin_yoco(user)
            if path == "/superadmin/invoice-template":
                return self._post_invoice_template(user)
            if path == "/superadmin/funds-hold":
                return self._post_funds_hold(user)
            if path == "/superadmin/quoted-plan":
                return self._post_quoted_plan(user)
            if path == "/superadmin/paid-until":
                return self._post_paid_until(user)
            if path == "/superadmin/pay-base":
                return self._post_pay_base(user)
            if path == "/superadmin/mark-paid":
                return self._post_mark_paid(user)
            if path == "/billing/change-plan":
                return self._post_change_plan(user)
            if path == "/superadmin/billing-contact":
                return self._post_superadmin_billing_contact(user)
            if path == "/superadmin/hub-endpoint":
                return self._post_superadmin_hub_endpoint(user)
            if path == "/superadmin/regions":
                return self._post_superadmin_regions(user)
            if path == "/superadmin/nextdns":
                return self._post_superadmin_nextdns(user)
            if path == "/superadmin/quote-handled":
                return self._post_superadmin_quote_handled(user)
            if path == "/superadmin/antivirus/threat":
                return self._post_antivirus_threat(user)
            if path == "/superadmin/antivirus/feed":
                return self._post_antivirus_feed(user)
            if path == "/superadmin/antivirus/recipients":
                return self._post_antivirus_recipients(user)
            if path == "/superadmin/antivirus/key":
                return self._post_antivirus_key(user)
            if path == "/superadmin/antivirus/isolate":
                return self._post_isolate(user)
            if path == "/superadmin/antivirus/release":
                return self._post_release(user)
            # Everything below requires a logged-in user + a valid CSRF token.
            if not user:
                # A stale/expired session (e.g. the in-memory session table
                # was wiped by a server restart while this tab stayed open)
                # used to dead-end here with a bare "forbidden" text body and
                # no way back — send them to log in again instead, same as
                # the GET-side "not logged in" handling above.
                return self._redirect("/login")
            flat, multi = self._form()
            sess = self._session()
            if sess is None:
                return self._redirect("/login")
            if flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            # Device-scoped management is open to the company OWNER (any of their
            # devices) AND a MEMBER the device is allocated to — members get
            # owner-level control (scripts, push, backups, reboot, …) but only on
            # their allocated units. Each handler re-checks _can_manage_device.
            _DEVICE_WRITE = ("/device/backup", "/device/tempaccess",
                             "/device/provision", "/device/push",
                             "/device/wg-repair", "/device/adopt", "/device/wan",
                             "/device/reboot", "/device/access", "/device/confirm",
                             "/device/vpn-make-main", "/device/vpn-add-member",
                             "/device/vpn-remove-member", "/device/vpn-stop-main",
                             "/device/vpn-refresh", "/device/nextdns",
                             "/device/nextdns-security", "/device/nextdns-parental",
                             "/device/nextdns-privacy-settings",
                             "/device/nextdns-blocklist", "/device/nextdns-list",
                             "/device/nextdns-reapply", "/device/nextdns-test",
                             "/device/departments",
                             "/dashboard/suggestion",
                             "/device/remote-regenerate", "/device/remote-test",
                             "/device/ai-recheck", "/device/wan-test",
                             "/device/guest-wifi/save",
                             "/device/guest-wifi/delete",
                             "/device/guest-wifi/push",
                             "/device/capsman/controller",
                             "/device/capsman/ssid-save",
                             "/device/capsman/ssid-delete",
                             "/device/capsman/sync",
                             "/device/capsman/adopt",
                             "/device/capsman/client-disconnect",
                             "/device/capsman/client-block",
                             "/device/capsman/client-unblock")
            if path in _DEVICE_WRITE:
                if not self._can_manage_device(user, flat.get("device", "")):
                    return self._deny_manage(user, flat.get("device", ""), path)
                if path == "/device/backup":
                    return self._device_backup_post(flat, user, multi)
                if path == "/device/tempaccess":
                    return self._post_tempaccess(flat, user)
                if path == "/device/provision":
                    return self._device_provision_post(flat, user)
                if path == "/device/push":
                    return self._device_push_post(flat, multi, user)
                if path == "/device/wg-repair":
                    return self._device_wg_repair_post(flat, user)
                if path == "/device/adopt":
                    return self._device_adopt_post(flat, user)
                if path == "/device/wan":
                    return self._device_wan_post(flat, multi, user)
                if path == "/device/reboot":
                    return self._device_reboot_post(flat, user)
                if path == "/device/access":
                    return self._device_access_post(flat, user)
                if path == "/device/confirm":
                    return self._device_confirm_post(flat, user)
                if path == "/device/ai-recheck":
                    return self._device_ai_recheck_post(flat, user)
                if path == "/device/vpn-make-main":
                    return self._device_vpn_make_main_post(flat, user)
                if path == "/device/vpn-add-member":
                    return self._device_vpn_add_member_post(flat, user)
                if path == "/device/vpn-remove-member":
                    return self._device_vpn_remove_member_post(flat, user)
                if path == "/device/vpn-stop-main":
                    return self._device_vpn_stop_main_post(flat, user)
                if path == "/device/vpn-refresh":
                    return self._device_vpn_refresh_post(flat, user)
                if path == "/device/nextdns":
                    return self._device_nextdns_post(flat, user)
                if path == "/device/nextdns-security":
                    return self._device_nextdns_security_post(flat, user)
                if path == "/device/nextdns-parental":
                    return self._device_nextdns_parental_post(flat, user)
                if path == "/device/nextdns-privacy-settings":
                    return self._device_nextdns_privacy_settings_post(flat, user)
                if path == "/device/nextdns-blocklist":
                    return self._device_nextdns_blocklist_post(flat, user)
                if path == "/device/nextdns-list":
                    return self._device_nextdns_list_post(flat, user)
                if path == "/device/nextdns-reapply":
                    return self._device_nextdns_reapply_post(flat, user)
                if path == "/dashboard/suggestion":
                    return self._dashboard_suggestion_post(flat, user)
                if path == "/device/departments":
                    return self._device_departments_post(flat, user)
                if path == "/device/nextdns-test":
                    return self._device_nextdns_test_post(flat, user)
                if path == "/device/remote-regenerate":
                    return self._device_remote_regenerate_post(flat, user)
                if path == "/device/remote-test":
                    return self._device_remote_test_post(flat, user)
                if path == "/device/wan-test":
                    return self._device_wan_test_post(flat, user)
                if path.startswith(("/device/guest-wifi/", "/device/capsman/")):
                    return self._post_device_wifi(path, flat, user)
            # Everything below is OWNER-ONLY (org-level: inventory, users,
            # billing, server ops).
            if not AuthStore.is_admin(user or {}):
                return self._send(403, "forbidden")
            # Billing routes (owner only, no device ownership check needed).
            if path == "/billing/subscribe":
                return self._post_billing_subscribe(flat, user)
            if path == "/billing/cancel-sub":
                return self._post_billing_cancel(flat, user)
            if path == "/billing/cancel":
                return self._post_cancel_at_period_end(flat, user)
            if path == "/billing/quote":
                return self._post_billing_quote(flat, user)
            if path == "/billing/checkout":
                return self._post_billing_checkout(flat, user)
            # Accepting a router another company offers: it is still theirs
            # until this runs, so it comes before the ownership check below.
            if path == "/transfer/answer":
                return self._transfer_answer_post(flat, user)
            # A new device named like another company's gets that name with
            # its own company's after it, rather than a bare "forbidden":
            # twenty shops can all have a router called "Shop".
            if path == "/devices/save" and not flat.get("original_name"):
                given = (flat.get("name") or "").strip()
                free = self._free_device_name(given, user)
                if free != given:
                    flat["name"] = free
                    flat["_renamed_from"] = given
            # Org isolation: an owner may only touch devices their company owns.
            if not self._owns_target(flat, user):
                return self._send(403, "forbidden")
            if path.startswith("/devices/"):
                return self._devices_post(path, flat, multi, user)
            if path == "/device/forget":
                return self._device_forget_post(flat, user)
            if path == "/device/transfer":
                return self._device_transfer_post(flat, user)
            if path == "/device/share":
                return self._device_share_post(flat, user)
            if path == "/device/unshare":
                return self._device_unshare_post(flat, user)
            if path == "/hub/reload-peers":
                return self._hub_reload_peers_post(flat, user)
            if path == "/admin/company":
                return self._post_company(flat, user)
            if path == "/admin/roadwarrior-add":
                return self._roadwarrior_add_post(flat, user)
            if path == "/admin/roadwarrior-revoke":
                return self._roadwarrior_revoke_post(flat, user)
            try:
                if path == "/admin/add":
                    auth.add_member(user["org_id"], flat.get("email", ""),
                                    flat.get("password", ""),
                                    role=flat.get("role", "member"),
                                    devices=self._devices(flat, multi))
                elif path == "/admin/update":
                    acct = flat.get("account", "")
                    if not self._same_org(acct, user):
                        return self._send(403, "forbidden")
                    auth.set_role(acct, flat.get("role", "member"))
                    auth.set_devices(acct, self._devices(flat, multi))
                elif path == "/admin/delete":
                    acct = flat.get("account", "")
                    if not self._same_org(acct, user):
                        return self._send(403, "forbidden")
                    if acct == user["login"]:
                        return self._send(400, "cannot delete yourself")
                    auth.delete_user(acct)
                elif path == "/admin/reset-2fa":
                    acct = flat.get("account", "")
                    if not self._same_org(acct, user):
                        return self._send(403, "forbidden")
                    if acct == user["login"]:
                        return self._send(400, "Your own two-factor sign-in "
                                               "is on My account.")
                    target = auth.get_user(acct)
                    if target.get("is_superadmin"):
                        # A co-owner could otherwise strip the platform
                        # admin's second factor with one click.
                        return self._send(403, "Only another platform admin "
                                               "can reset a platform admin's "
                                               "two-factor sign-in.")
                    auth.totp_disable(acct)
                    log.warning("two-factor sign-in reset for %s by owner %s",
                                acct, user["login"])
                    self._notify_2fa_off(target, user)
                else:
                    return self._send(404, "not found")
            except Exception as exc:  # noqa: BLE001 — surface as a simple message
                return self._send(400, f"Error: {exc}")
            return self._redirect("/admin")

        def _post_device_wifi(self, path, flat, user):
            """Write one router's Guest Wi-Fi or Wi-Fi / CAPsMAN state.

            Login, CSRF and _can_manage_device have already run on every path
            in _DEVICE_WRITE. The device in the form is the only router this
            handler will read, write, export or connect to; an id from another
            router is refused even when it belongs to the same company.
            """
            from . import capsman as C
            from . import guest_wifi as W
            from .device import DeviceError
            from .push import Pusher
            from .push.api import PushError

            device = str(flat.get("device", "") or "")
            org = self._device_org(device, user)
            actor = (user.get("login") or user.get("email")
                     or user.get("username") or "")
            audit = self._auditlog()

            def problem(exc):
                return _capsman_error_text(exc) or (
                    "The router refused that change.")

            def pusher_for(cfg, api):
                if (hasattr(api, "apply") and hasattr(api, "api")
                        and hasattr(api.api, "fetch")):
                    if not getattr(api, "dry_run", True):
                        return api
                    return Pusher(cfg, api.api, dry_run=False, audit=audit,
                                  user=actor)
                return Pusher(cfg, api, dry_run=False, audit=audit, user=actor)

            def guest_page(*, flash="", error=""):
                return self._device_guest_wifi_page(
                    device, user, flash=flash, error=error)

            def caps_page(*, flash="", error="", sync_result=None, live=None):
                # A router write that already opened the API passes its own
                # live view here. Settings-only writes let the page read once
                # while it renders, so the result never shows an empty fleet.
                return self._device_capsman_page(
                    device, user, flash=flash, error=error,
                    sync_result=sync_result, live=live)

            def live_view(api, driver="auto"):
                """Reuse the write's API connection for the result's live boxes."""
                try:
                    return C.read_controller(api, device, driver)
                except Exception as exc:  # noqa: BLE001 - show the write result
                    log.warning("wifi: live read after write failed: %s", exc)
                    return {"device": device, "driver": driver, "aps": [],
                            "clients": [], "error": ""}

            def note(feature, summary, status="ok", mode="settings"):
                if audit is not None:
                    audit.append(device, actor, feature, mode, status, summary)

            try:
                if path.startswith("/device/guest-wifi/"):
                    store = self._guest_wifi_store()
                    try:
                        if path == "/device/guest-wifi/save":
                            fields = (
                                "id", "slug", "brand_name", "headline",
                                "subheadline", "logo_url", "accent_color",
                                "bg_color", "terms_text", "redirect_url",
                                "hotspot_iface", "subnet", "vlan_id",
                                "down_mbps", "up_mbps", "session_minutes",
                                "guest_username", "guest_password",
                                "shared_secret")
                            data = {k: flat[k] for k in fields if k in flat}
                            data["device"] = device
                            for flag in ("require_name", "require_email",
                                         "require_phone", "require_company",
                                         "show_marketing_optin", "enabled"):
                                data[flag] = _wifi_flag(flat, flag)
                            portal_id = flat.get("id", "")
                            if portal_id:
                                existing = store.get_portal(
                                    org, portal_id=portal_id)
                                if (existing is None or
                                        str(existing.get("device", "")) != device):
                                    return guest_page(
                                        error="That portal does not belong to "
                                        "this device.")
                                data["id"] = portal_id
                            else:
                                current = store.get_portal(
                                    org, exact_device=True, device=device)
                                if current is not None:
                                    data["id"] = current["id"]
                                # upsert_portal adopts a row by slug. Without
                                # this check a router with no portal could
                                # claim another router's slug and carry its
                                # captured leads across with it.
                                slug = str(data.get("slug", "") or "").strip()
                                if slug:
                                    by_slug = store.get_portal_by_slug(slug)
                                    if (by_slug is not None and
                                            (by_slug.get("org_id") != org or
                                             str(by_slug.get("device", ""))
                                             != device)):
                                        return guest_page(
                                            error="That portal slug belongs "
                                            "to another router.")
                            if self._wifi_cfg(device, user) is None:
                                return guest_page(
                                    error="This router is no longer in your "
                                    "company's inventory.")
                            try:
                                store.upsert_portal(org, data)
                            except (W.GuestWifiError, ValueError) as exc:
                                return guest_page(error=str(exc))
                            note("guestwifi", "portal saved")
                            return guest_page(flash="Portal saved")

                        if path == "/device/guest-wifi/delete":
                            portal_id = flat.get("id", "")
                            portal = store.get_portal(org, portal_id=portal_id)
                            if (portal is None or
                                    str(portal.get("device", "")) != device):
                                return guest_page(
                                    error="That portal does not belong to "
                                    "this device.")
                            if not store.delete_portal(org, portal_id):
                                return guest_page(
                                    error="That portal does not belong to "
                                    "this device.")
                            note("guestwifi", "portal removed")
                            return guest_page(flash="Portal removed")

                        if path == "/device/guest-wifi/push":
                            portal_id = flat.get("portal_id") or None
                            portal = store.get_portal(
                                org, portal_id=portal_id,
                                exact_device=True, device=device)
                            if portal_id is not None:
                                by_id = store.get_portal(org, portal_id=portal_id)
                                if (by_id is None or
                                        str(by_id.get("device", "")) != device):
                                    portal = None
                            if portal is None:
                                return guest_page(
                                    error="That portal does not belong to "
                                    "this device.")
                            cfg = self._wifi_cfg(device, user)
                            if cfg is None:
                                return guest_page(
                                    error="This router is no longer in your "
                                    "company's inventory.")
                            api = None
                            try:
                                api = _wifi_connect(cfg)
                                pusher = pusher_for(cfg, api)
                                host = (urlparse(self._wifi_portal_base()).hostname
                                        or "portal")
                                plan = W.build_hotspot_plan(
                                    pusher, cfg, portal, host)
                                pusher.apply(plan, feature="guestwifi")
                            except (W.GuestWifiError, PushError, DeviceError,
                                    ValueError, OSError) as exc:
                                log.exception("guest wifi: push to %s failed",
                                              device)
                                return guest_page(error=problem(exc))
                            finally:
                                if api is not None and hasattr(api, "close"):
                                    try:
                                        api.close()
                                    except Exception:  # noqa: BLE001
                                        log.exception("guest wifi: close failed")
                            return guest_page(flash="Hotspot provisioned")
                        return self._not_found(user)
                    finally:
                        store.close()

                store = self._capsman_store()
                try:
                    driver = str(flat.get("driver", "auto") or "auto")

                    if path == "/device/capsman/controller":
                        if self._wifi_cfg(device, user) is None:
                            return caps_page(
                                error="This router is no longer in your "
                                "company's inventory.")
                        try:
                            store.set_controller(
                                org, device,
                                enabled=_wifi_flag(flat, "enabled"),
                                driver=driver)
                        except (C.CapsmanError, ValueError) as exc:
                            return caps_page(error=str(exc))
                        note("capsman", "controller saved")
                        return caps_page(flash="Controller saved")

                    if path == "/device/capsman/ssid-save":
                        fields = ("id", "name", "ssid", "purpose", "vlan_id",
                                  "security_mode", "passphrase", "bridge",
                                  "band", "down_mbps", "up_mbps")
                        data = {k: flat[k] for k in fields if k in flat}
                        data["client_isolation"] = _wifi_flag(
                            flat, "client_isolation")
                        data["enabled"] = _wifi_flag(flat, "enabled")
                        try:
                            store.upsert_ssid(org, data, device=device)
                        except (C.CapsmanError, ValueError) as exc:
                            return caps_page(error=str(exc))
                        note("capsman", "SSID saved")
                        return caps_page(flash="SSID saved")

                    if path == "/device/capsman/ssid-delete":
                        if not store.delete_ssid(
                                org, flat.get("id", ""), device=device):
                            return caps_page(
                                error="That SSID does not belong to this "
                                "device.")
                        note("capsman", "SSID removed")
                        return caps_page(flash="SSID removed")

                    if path == "/device/capsman/sync":
                        cfg = self._wifi_cfg(device, user)
                        if cfg is None:
                            return caps_page(
                                error="This router is no longer in your "
                                "company's inventory.")
                        try:
                            result = C.sync_controller(
                                org, store, cfg, connect_fn=_capsman_connect,
                                user=actor, audit=audit)
                        except Exception as exc:  # noqa: BLE001
                            log.exception("capsman: sync of %s failed", device)
                            return caps_page(error=problem(exc))
                        good = result.get("status") in ("ok", "unchanged")
                        return caps_page(
                            flash="Sync finished" if good else "",
                            error="" if good else str(result.get("error")
                                                      or result.get("summary")
                                                      or "Sync failed"),
                            sync_result=result)

                    if not path.startswith("/device/capsman/"):
                        return self._not_found(user)

                    cfg = self._wifi_cfg(device, user)
                    if cfg is None:
                        return caps_page(
                            error="This router is no longer in your "
                            "company's inventory.")
                    controller = store.get_controller(org, device) or {}
                    router_driver = str(controller.get("driver", "auto") or "auto")
                    api = None
                    flash = ""
                    try:
                        api = _capsman_connect(cfg)
                        if path == "/device/capsman/adopt":
                            plan = C.build_adopt_ap_plan(
                                api, cfg, ap_mac=flat.get("ap_mac", ""),
                                ap_name=flat.get("ap_name", ""),
                                driver_pref=router_driver)
                            pusher_for(cfg, api).apply(
                                plan, feature="capsman")
                            note("capsman",
                                 f"adopt AP {flat.get('ap_mac', '')}",
                                 mode="apply")
                            flash = "AP adopted"
                        elif path == "/device/capsman/client-disconnect":
                            client_id = flat.get("client_id", "")
                            mac = flat.get("mac", "")
                            C.disconnect_client(
                                api, client_id=client_id, mac=mac,
                                driver_pref=router_driver)
                            note("capsman", f"disconnect client {mac or client_id}",
                                 mode="apply")
                            flash = "Client disconnected"
                        elif path == "/device/capsman/client-unblock":
                            mac = flat.get("mac", "")
                            pusher = pusher_for(cfg, api)
                            plan = C.unblock_client_plan(
                                pusher, cfg, mac, driver_pref=router_driver)
                            pusher.apply(plan, feature="capsman")
                            store.unblock_mac(org, mac, device=device)
                            note("capsman", f"unblock client {mac}",
                                 mode="apply")
                            flash = "Client unblocked"
                        elif path == "/device/capsman/client-block":
                            mac = flat.get("mac", "")
                            reason = flat.get("reason", "")
                            pusher = pusher_for(cfg, api)
                            plan = C.block_client_plan(
                                pusher, cfg, mac, reason=reason,
                                driver_pref=router_driver)
                            pusher.apply(plan, feature="capsman")
                            # Remember the block only after the router agrees.
                            # A failed apply leaves no local row for a later
                            # sync to undo.
                            store.block_mac(
                                org, mac, device=device, reason=reason,
                                blocked_by=actor)
                            note("capsman", f"block client {mac}",
                                 mode="apply")
                            flash = "Client blocked"
                        else:
                            return self._not_found(user)
                    except Exception as exc:  # noqa: BLE001 - show on the tab
                        log.exception("capsman: %s on %s failed", path, device)
                        return caps_page(
                            error=problem(exc),
                            live=live_view(api, router_driver) if api else None)
                    finally:
                        if api is not None and hasattr(api, "close"):
                            try:
                                api.close()
                            except Exception:  # noqa: BLE001
                                log.exception("capsman: close failed")
                    return caps_page(flash=flash,
                                     live=live_view(api, router_driver))
                finally:
                    store.close()
            finally:
                if audit is not None:
                    audit.close()

        def _same_org(self, identifier, user) -> bool:
            """True if `identifier` (email or username) is a user in the acting
            owner's company."""
            target = auth.get_user(identifier) if identifier else None
            return bool(target) and target.get("org_id") == user.get("org_id")

        def _deny_manage(self, user, name, where=""):
            """A 403 that says which router was refused and why.

            A bare "forbidden" tells the person nothing they can act on and
            tells us nothing when they report it -- there are four separate
            device-management checks that all rendered the same one word, so
            a screenshot of it could not be traced to any of them.
            """
            org = None
            if devices_db:
                ds = self._devstore()
                try:
                    org = ds.org_of(name) if ds else None
                finally:
                    if ds:
                        ds.close()
            log.warning("denied management of %r for user=%r org=%r "
                        "device_org=%r at %s", name,
                        (user or {}).get("login") or (user or {}).get("email"),
                        (user or {}).get("org_id"), org, where or "?")
            if not name:
                detail = "No router was named in that request."
            elif org is not None and (user or {}).get("org_id") != org:
                detail = (f"&ldquo;{esc(name)}&rdquo; belongs to a different "
                          f"company than the one you are signed in to.")
            else:
                detail = (f"Your account is not allowed to manage "
                          f"&ldquo;{esc(name)}&rdquo;. A member can only "
                          f"manage the routers allocated to them.")
            return self._send(403, _page("Not allowed", (
                f'<div class="wrap" style="max-width:560px;margin-top:10vh">'
                f'<div class="box"><h1 style="margin-top:0">Not allowed</h1>'
                f'<p>{detail}</p>'
                f'<p class="muted">If that looks wrong, ask the account owner '
                f'to check which routers your login is allocated.</p>'
                f'<p><a class="btn ghost" href="/dashboard">Back to the '
                f'dashboard</a></p></div></div>')),
                "text/html; charset=utf-8")

        def _can_manage_device(self, user, name) -> bool:
            """Full device management is allowed for the company OWNER (any of
            their devices) and for a MEMBER the device is allocated to. Members
            get owner-level control — scripts, config push, backups, reboot — but
            only on their allocated units. Org-level actions (add/remove devices,
            manage users, billing) stay owner-only and are gated separately."""
            if auth is None:      # auth disabled (demo/open mode) -> allow
                return True
            if not user or not name:
                return False
            org = None
            if devices_db:
                ds = self._devstore()
                try:
                    org = ds.org_of(name) if ds else None
                finally:
                    if ds:
                        ds.close()
            # Owner of the device's org, or a member it is allocated to --
            # and, for a router shared in from another company, only when
            # that share was granted WITH management. Watching one is not
            # changing it.
            if AuthStore.shared_with(user, name) is not None:
                return AuthStore.can_manage_device(user, name, org)
            return AuthStore.can_see(user, name, org)

        def _free_device_name(self, name, user) -> str:
            """`name`, or -- when another company already has a device by
            that name -- "name (Company)", numbered if that is taken too."""
            if not name or not devices_db:
                return name
            ds = self._devstore()
            try:
                org = ds.org_of(name)
                if org is None or org == user.get("org_id"):
                    return name
                company = ((auth.org_name(user.get("org_id")) if auth else "")
                           or f"company {user.get('org_id')}").strip()
                n = 1
                while True:
                    cand = (f"{name} ({company})" if n == 1
                            else f"{name} ({company} {n})")
                    if ds.org_of(cand) is None:
                        return cand
                    n += 1
            finally:
                ds.close()

        def _owns_target(self, flat, user) -> bool:
            """For device-targeted POSTs, every *existing* device the request
            names must belong to the owner's company. New (not-yet-stored)
            names pass through — they'll be stamped with the owner's org.
            Non-device actions (admin/*) carry no device field and pass; they
            are scoped separately by _same_org."""
            if not devices_db:
                return True
            names = {flat.get(k, "") for k in
                     ("device", "name", "original_name")} - {""}
            if not names:
                return True
            ds = self._devstore()
            try:
                for n in names:
                    org = ds.org_of(n) if ds else None
                    if org is None or org == user.get("org_id"):
                        continue
                    # Another company's router. The only way through is a
                    # share that was explicitly granted WITH management --
                    # being able to watch one is not being able to change it.
                    if not AuthStore.can_manage_device(user, n, org):
                        return False
            finally:
                if ds:
                    ds.close()
            return True

        @staticmethod
        def _devices(flat, multi):
            if flat.get("all"):
                return "*"
            return multi.get("devices", [])

        def _post_signup(self):
            flat, _ = self._form()
            email = flat.get("email", "").strip().lower()
            phone = flat.get("phone", "").strip()
            import re as _re
            if len(_re.sub(r"\D", "", phone)) < 7:
                return self._redirect("/signup?error=" + quote(
                    "A valid mobile number is required (at least 7 digits)."))
            from .web_terms import TERMS_VERSION
            if flat.get("agree") != "1":
                return self._redirect("/signup?error=" + quote(
                    "Please read and accept the Terms & Conditions to create "
                    "an account."))
            alert_list = [e.strip().lower()
                          for e in flat.get("alert_emails", "").split(",")
                          if e.strip()]
            if auth.count_users() > 0:
                why = _signup_looks_automated(flat)
                if why == "trap":
                    # A bot: it is told nothing useful, and nothing is sent.
                    log.warning("signup: bot refused (hidden field filled) "
                                "for %s", email)
                    return self._redirect("/signup")
                if why:
                    log.info("signup: form refused (%s) for %s", why, email)
                    return self._redirect("/signup?error=" + quote(
                        "Please fill in the form again: it was sent too "
                        "quickly, or the page was open too long."))
                return self._start_signup(flat, email, phone, alert_list)
            # The very first account -- the platform's own superadmin, on a
            # server whose mail is not set up yet -- is made straight away;
            # every account after it confirms its address with a code.
            try:
                org_id = auth.signup(email, flat.get("password", ""),
                                     flat.get("company", ""), phone=phone)
                self._finish_new_account(org_id, email, TERMS_VERSION,
                                         alert_list)
            except Exception as exc:  # noqa: BLE001 — show the reason on the form
                return self._redirect("/signup?error=" + quote(str(exc)))
            token = sessions.create(email)
            return self._redirect("/dashboard", self._cookie_header(token))

        def _finish_new_account(self, org_id, email, terms_version,
                                alert_list):
            auth.accept_terms(email, terms_version)
            if billing:
                billing.start_trial(org_id)
            if alert_list:
                auth.set_alert_emails(org_id, alert_list)

        def _signup_smtp(self):
            from .notify.org_email import effective_smtp
            smtp = effective_smtp(auth, smtp_cfg)
            return smtp if smtp and getattr(smtp, "host", "") else None

        def _start_signup(self, flat, email, phone, alert_list):
            """Nothing is created yet: the signup waits, and a code goes to
            the address. The account exists only once the code comes back
            (/signup/verify) -- so nobody can sign up with an address that
            is not theirs."""
            from .auth import AuthError
            from .web_terms import TERMS_VERSION
            smtp = self._signup_smtp()
            if smtp is None:
                log.warning("signup: no mail server is configured, so no "
                            "sign-up code can be sent -- set one in "
                            "Platform admin")
                return self._redirect("/signup?error=" + quote(
                    "Sign-ups are paused for a moment: we cannot send the "
                    "confirmation email yet. Please try again later."))
            company = flat.get("company", "")
            try:
                t, code = auth.start_signup(
                    email, flat.get("password", ""), company, phone=phone,
                    extra={"alert_emails": alert_list,
                           "terms": TERMS_VERSION})
            except AuthError as exc:
                return self._redirect("/signup?error=" + quote(str(exc)))
            try:
                _send_signup_code(smtp, email, code, company.strip())
            except Exception:  # noqa: BLE001
                log.exception("signup: could not send the code to %s", email)
                auth.drop_pending_signup(t)
                return self._redirect("/signup?error=" + quote(
                    "We could not send a code to that address. Check it and "
                    "try again."))
            log.info("signup: code sent to %s", email)
            return self._redirect("/signup/verify?t=" + quote(t))

        def _signup_verify_page(self, query):
            q = parse_qs(query)
            t = q.get("t", [""])[0]
            p = auth.pending_signup(t)
            if p is None:
                return self._redirect("/signup?error=" + quote(
                    "That sign-up has expired. Please start again."))
            from .web_auth import _render_signup_verify
            notice = ("A new code is on its way."
                      if q.get("sent", [""])[0] == "1" else "")
            # The address names the waiting signup: keep it out of the
            # Referer of anything this page links to, and out of caches.
            return self._send(200, _render_signup_verify(
                t, p["email"], p["company"], q.get("error", [""])[0], notice),
                "text/html; charset=utf-8",
                {"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})

        def _post_signup_verify(self):
            from .auth import AuthError
            from .web_terms import TERMS_VERSION
            flat, _ = self._form()
            t = flat.get("t", "")
            try:
                org_id, email, extra = auth.finish_signup(
                    t, flat.get("code", ""))
            except AuthError as exc:
                if auth.pending_signup(t) is None:
                    return self._redirect("/signup?error=" + quote(str(exc)))
                return self._redirect(f"/signup/verify?t={quote(t)}&error="
                                      + quote(str(exc)))
            try:
                self._finish_new_account(
                    org_id, email, extra.get("terms") or TERMS_VERSION,
                    extra.get("alert_emails") or [])
            except Exception:  # noqa: BLE001 — the account exists; let them in
                log.exception("signup: finishing %s's account", email)
            log.info("signup: %s confirmed their address; account created",
                     email)
            token = sessions.create(email)
            return self._redirect("/dashboard", self._cookie_header(token))

        def _post_signup_resend(self):
            from .auth import AuthError
            flat, _ = self._form()
            t = flat.get("t", "")
            p = auth.pending_signup(t)
            back = f"/signup/verify?t={quote(t)}"
            smtp = self._signup_smtp()
            try:
                if smtp is None:
                    raise AuthError("We cannot send email just now. Please "
                                    "try again later.")
                email, code = auth.resend_signup_code(t)
            except AuthError as exc:
                if p is None:
                    return self._redirect("/signup?error=" + quote(str(exc)))
                return self._redirect(back + "&error=" + quote(str(exc)))
            try:
                _send_signup_code(smtp, email, code, p["company"])
            except Exception:  # noqa: BLE001
                log.exception("signup: could not resend the code to %s", email)
                return self._redirect(back + "&error=" + quote(
                    "We could not send a new code just now. Please try "
                    "again in a minute."))
            return self._redirect(back + "&sent=1")

        def _post_billing_itn(self):
            """PayFast Instant Transaction Notification handler.

            PayFast POSTs form-encoded payment data to this URL directly from
            their servers (server-to-server). No browser session is involved.
            We verify the MD5 signature and then update billing state.
            """
            if not billing:
                return self._send(200, "ok")
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            from urllib.parse import parse_qs as _pqs
            itn: dict = {k: v[0] for k, v in _pqs(raw).items() if v}
            from .billing import verify_itn
            if not verify_itn(itn, passphrase=_pf_passphrase,
                              sandbox=_pf_sandbox):
                log.warning("PayFast ITN signature mismatch — rejected")
                return self._send(400, "invalid signature")
            try:
                billing.apply_itn(itn)
                log.info("PayFast ITN applied: status=%s plan=%s org=%s",
                         itn.get("payment_status"), itn.get("custom_str1"),
                         itn.get("custom_int1"))
            except Exception:  # noqa: BLE001
                log.exception("billing.apply_itn failed")
            return self._send(200, "ok")

        def _post_billing_quote(self, flat, user):
            """A company past the last packet asking to be contacted."""
            if not billing:
                return self._redirect("/billing?error=" + quote(
                    "Could not send the request just now. Please email us "
                    "instead and we will pick it up."))
            from .billing import QUOTE_ABOVE_DEVICES
            try:
                devices = int(str(flat.get("devices", "")).strip() or 0)
            except ValueError:
                devices = 0
            # Bounded rather than trusted: this field is free text on a public
            # form, and an absurd number would sit in the admin panel looking
            # like a real lead.
            if devices <= QUOTE_ABOVE_DEVICES or devices > 100000:
                return self._redirect("/billing?error=" + quote(
                    f"Enter a device count above {QUOTE_ABOVE_DEVICES} "
                    f"— smaller sizes are covered by the packets above."))
            contact_txt = (flat.get("contact", "").strip()
                           or user.get("email", "") or "")
            try:
                billing.add_quote_request(user["org_id"], devices,
                                          contact_txt,
                                          flat.get("note", "").strip())
            except Exception:
                log.exception("could not record quote request")
                return self._redirect("/billing?error=" + quote(
                    "Could not send the request. Please try again."))
            log.info("quote request: org=%s devices=%s", user["org_id"], devices)
            return self._redirect("/billing?ok=" + quote(
                "Request sent — the team will be in touch shortly."))

        def _post_superadmin_quote_handled(self, user):
            """Superadmin-only: clear a quote request off the panel once the
            team has actually reached out."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if not billing:
                return self._redirect("/superadmin")
            try:
                billing.mark_quote_handled(int(flat.get("id", "0")))
            except Exception:
                log.exception("could not mark quote handled")
            return self._redirect("/superadmin?ok=" + quote("Quote marked handled"))

        def _pay_order(self, token):
            """(order, error) for a pay token. Never reveals why it failed."""
            if billing is None or auth is None:
                return None, "Card payment is not available here."
            from . import paylink
            try:
                order_id = paylink.read(auth, token)
            except Exception:  # noqa: BLE001
                log.exception("could not read a pay token")
                return None, "That payment link is not valid."
            if not order_id:
                return None, ("That payment link has expired or is not "
                              "valid. Ask us for a new one.")
            order = billing.order(int(order_id))
            if not order:
                return None, "That payment link is not valid."
            if order.get("paid"):
                return order, "PAID"
            if order.get("status") == "replaced":
                return None, ("This invoice was replaced by a newer one for "
                              "the packet you are on now; it has been "
                              "emailed. Sign in and open Billing to pay it.")
            if order.get("kind") != "upgrade" and order.get("status") == "lapsed":
                return None, ("This invoice is no longer payable: the month "
                              "it was for has ended. Sign in and open "
                              "Billing to pay from today to the 28th.")
            if order.get("kind") != "upgrade" and order.get("status") == "cancelled":
                return None, ("This invoice was withdrawn, so nothing is owed "
                              "on it. Sign in and open Billing to see your "
                              "account.")
            if order.get("kind") == "upgrade":
                from .billing import UPGRADE_HOLD_DAYS, upgrade_lapses_at
                if (order.get("status") not in ("cancelled", "lapsed")
                        and time.time() >= upgrade_lapses_at(order)):
                    billing.withdraw_order(int(order["id"]), "lapsed")
                    order = billing.order(int(order["id"]))
                if order.get("status") == "lapsed":
                    return None, (
                        f"This upgrade was not paid within {UPGRADE_HOLD_DAYS} "
                        f"days, so the request lapsed and nothing is owed. "
                        f"To upgrade, sign in and ask again from Billing.")
                if order.get("status") == "cancelled":
                    return None, ("This upgrade request was cancelled, so "
                                  "nothing is owed. To upgrade, sign in and "
                                  "ask again from Billing.")
            return order, ""

        def _serve_pay(self, url):
            """The page a customer lands on from the invoice."""
            from urllib.parse import parse_qs
            q = parse_qs(url.query)
            token = (q.get("t") or [""])[0]
            order, err = self._pay_order(token)

            from .web_auth import _pay_page
            if err == "PAID":
                return self._send(200, _pay_page(
                    order, "", paid=True), "text/html; charset=utf-8")
            if err:
                return self._send(200, _pay_page(None, err),
                                  "text/html; charset=utf-8")
            org = (auth.org(int(order["org_id"])) if auth else None) or {}
            return self._send(200, _pay_page(
                order, "", org_name=org.get("name", ""), token=token),
                "text/html; charset=utf-8")

        def _post_pay(self):
            """Start the card checkout for an invoice, from its own link."""
            flat, _ = self._form()
            order, err = self._pay_order(flat.get("t", ""))
            from .web_auth import _pay_page
            if err == "PAID":
                return self._send(200, _pay_page(order, "", paid=True),
                                  "text/html; charset=utf-8")
            if err:
                return self._send(200, _pay_page(None, err),
                                  "text/html; charset=utf-8")
            if not self._yoco_live():
                return self._send(200, _pay_page(
                    None, "Card payment is not switched on. Please pay by "
                          "bank transfer using the details on your invoice."),
                    "text/html; charset=utf-8")
            # The browser will not submit the form without the tick; this is
            # for anything that posts without one.
            from .web_terms import TERMS_VERSION
            if flat.get("agree") != "1":
                return self._send(200, _pay_page(
                    None, "Please go back, tick the box to accept the Terms "
                          "& Conditions, and pay again."),
                    "text/html; charset=utf-8")
            billing.record_order_terms(int(order["id"]), TERMS_VERSION,
                                       by="pay link")

            # The amount comes from the ORDER, never from the page. A price
            # that arrives from a browser is a price a customer can edit.
            from .yoco import YocoError, create_checkout
            cfg = auth.get_yoco() or {}
            cents = int(order.get("amount_cents") or 0)
            cur = str(order.get("currency") or "ZAR").upper()
            if cur != "ZAR":
                # Yoco settles in rands, so a USD invoice is charged its
                # published-rate equivalent -- recorded on a second order so
                # what was charged, and on what basis, is kept.
                from .billing import zar_amount
                from .fxrate import RateUnavailable, describe
                try:
                    fx = zar_amount(cents / 100.0)
                except RateUnavailable:
                    # Not "pay by bank transfer": with card payment on, the
                    # invoice that brought them here carries no bank details.
                    return self._send(200, _pay_page(
                        None, "Today's exchange rate could not be fetched, "
                              "and we will not convert at a rate we made up. "
                              "Please try this link again a little later."),
                        "text/html; charset=utf-8")
                cents = int(round(fx["amount"] * 100))
                # The rand charge and the rate behind it, on the order: the
                # receipt says both, so it matches the bank statement.
                billing.set_order_charge(int(order["id"]), cents, "ZAR",
                                         fx["rate"],
                                         describe({**fx, "pair": "USDZAR"}))
            # The address set for this server, not the request's Host header:
            # that is the sender's to choose, and a forged one would send the
            # payer to someone else's site once they have paid.
            base = _public_base(auth).rstrip("/") or (
                ("https" if self._is_https() else "http") + "://"
                + self.headers.get("Host", ""))
            try:
                res = create_checkout(
                    cfg["secret_key"], cents,
                    success_url=f"{base}/pay?t={quote(flat.get('t', ''))}",
                    cancel_url=f"{base}/pay?t={quote(flat.get('t', ''))}",
                    failure_url=f"{base}/pay?t={quote(flat.get('t', ''))}",
                    metadata={"order": str(order["id"])})
            except YocoError as exc:
                log.error("pay link checkout failed for order %s: %s",
                          order["id"], exc)
                return self._send(200, _pay_page(
                    None, f"Card payment could not be started: {exc}"),
                    "text/html; charset=utf-8")
            billing.set_order_checkout(int(order["id"]), res.get("id", ""))
            return self._redirect(res["redirectUrl"], external=True)

        def _checkout_owed(self, order, flat, user, cfg):
            """Send a company that has fallen behind to Yoco to pay the
            renewal invoice it owes -- that invoice, at its own amount, so
            paying it here and paying the emailed link are the same thing."""
            from .billing import money, plan_by_name, zar_amount
            from .fxrate import RateUnavailable
            from .web_terms import TERMS_VERSION
            from .yoco import YocoError, create_checkout

            plan = plan_by_name(order.get("plan", "")) or {}
            what = plan.get("label") or order.get("plan") or "your packet"
            total = money((order.get("amount_cents") or 0) / 100,
                          order.get("currency") or "USD")
            chosen = (flat.get("plan") or "").strip()
            if chosen and chosen != order.get("plan"):
                return self._redirect("/billing?error=" + quote(
                    f"The invoice for {what} ({total}) is still outstanding. "
                    f"Pay it first; you can change packet afterwards."))
            if flat.get("agree") != "1":
                return self._redirect("/billing?error=" + quote(
                    "Please tick the box to accept the Terms & Conditions, "
                    "then pay."))
            billing.record_order_terms(int(order["id"]), TERMS_VERSION,
                                       by=user.get("login", ""))
            cents = int(order.get("amount_cents") or 0)
            if str(order.get("currency") or "ZAR").upper() != "ZAR":
                from .fxrate import describe
                try:
                    fx = zar_amount(cents / 100.0)
                except RateUnavailable:
                    return self._redirect("/billing?error=" + quote(
                        "Card payment is unavailable right now: today's "
                        "exchange rate could not be fetched, and we will not "
                        "convert at a rate we made up. Please try shortly."))
                cents = int(round(fx["amount"] * 100))
                billing.set_order_charge(int(order["id"]), cents, "ZAR",
                                         fx["rate"],
                                         describe({**fx, "pair": "USDZAR"}))
            # The configured address first, as on /pay: not the Host header.
            base = _public_base(auth).rstrip("/") or (
                ("https" if self._is_https() else "http") + "://"
                + self.headers.get("Host", "localhost"))
            try:
                res = create_checkout(
                    cfg["secret_key"], cents,
                    metadata={"order": str(order["id"]),
                              "org": str(user["org_id"])},
                    success_url=base + "/billing?ok=" + quote(
                        "Thank you. Your payment is being confirmed - the "
                        "account switches back on within a minute."),
                    cancel_url=base + "/billing",
                    failure_url=base + "/billing?error=" + quote(
                        "That payment did not go through. Nothing was "
                        "charged."))
            except YocoError as exc:
                log.warning("Yoco checkout failed for org %s: %s",
                            user["org_id"], exc)
                return self._redirect("/billing?error=" + quote(str(exc)))
            if res.get("id"):
                billing.set_order_checkout(int(order["id"]), res["id"])
            url = res.get("redirectUrl") or res.get("redirect_url") or ""
            if not url:
                return self._redirect("/billing?error=" + quote(
                    "Yoco did not return a payment page. Nothing was "
                    "charged - please try again."))
            log.info("Yoco checkout %s: org %s pays its outstanding invoice "
                     "%s (R%.2f)", res.get("id"), user["org_id"], order["id"],
                     cents / 100)
            return self._redirect(url, external=True)

        def _post_billing_checkout(self, flat, user):
            """Send an owner to Yoco to pay for a packet.

            The order row is written BEFORE anyone is sent to pay, and the
            amount comes from our own plan table. The browser says which
            packet and nothing else; it never says a price or a length,
            because either one arriving from a browser is one a customer
            can edit.
            """
            from .billing import plan_by_name
            from .yoco import create_checkout, YocoError

            if not billing or auth is None:
                return self._redirect("/billing?error=" + quote(
                    "Card payment is not available on this server."))
            cfg = auth.get_yoco() or {}
            if not cfg.get("secret_key"):
                return self._redirect("/billing?error=" + quote(
                    "Card payment is not switched on yet - please pay by EFT "
                    "using the reference on this page."))
            # Behind on a renewal: the invoice that went out is what is owed,
            # in full, whichever button pays it -- not a fresh pro rata price
            # that only this page would charge, beside an invoice left open
            # to be paid a second time (billing.outstanding_renewal).
            owed = billing.outstanding_renewal(user["org_id"])
            if owed is not None:
                return self._checkout_owed(owed, flat, user, cfg)
            plan = plan_by_name((flat.get("plan") or "").strip())
            if plan is None:
                return self._redirect("/billing?error=" + quote(
                    "That packet no longer exists. Please pick one from the "
                    "list."))
            # Monthly, always. Nothing is read off the form: a length that
            # arrives from a browser is a length a customer can edit, and
            # there is no longer anything for them to choose anyway.
            months = 1

            # Yoco settles in ZAR and cannot take anything else, so this one
            # path converts -- at a PUBLISHED rate, recorded against the
            # order with its date and source. A rand figure derived from a
            # rate of our own choosing would make the relationship between
            # the advertised dollar price and the charge something we
            # asserted rather than something a customer can check.
            from .billing import first_payment_quote, prorata_applies, zar_amount
            from .fxrate import RateUnavailable, describe
            from .web_terms import TERMS_VERSION
            # Accepted with every payment, and recorded on the order. The
            # form will not submit without the tick; this is the real rule.
            if flat.get("agree") != "1":
                return self._redirect("/billing?error=" + quote(
                    "Please tick the box to accept the Terms & Conditions, "
                    "then pay."))
            # Everyone renews on the 28th. Pro rata — the days from today
            # to the next 28th — is only for a company signing up for the
            # first time. An existing customer pays the full month, including
            # one whose last period has already ended.
            org_id = user["org_id"]
            _row = billing.get(org_id) or {}
            if prorata_applies(_row):
                usd = first_payment_quote(plan["price_usd"])["amount"]
                kind = "first"
            else:
                usd, kind = float(plan["price_usd"]), "renewal"
            try:
                _fx = zar_amount(usd)
            except RateUnavailable as exc:
                log.error("no published USD/ZAR rate: %s", exc)
                return self._redirect("/billing?error=" + quote(
                    "Card payment is unavailable right now: today's exchange "
                    "rate could not be fetched, and we will not convert at a "
                    "rate we made up. Please pay by EFT, or try shortly."))
            amount_cents = int(round(_fx["amount"] * 100))
            _fx_basis = describe({**_fx, "pair": "USDZAR"})
            order_id = billing.create_order(org_id, plan["name"], amount_cents,
                                            months=months, currency="ZAR",
                                            kind=kind,
                                            fx_rate=_fx["rate"],
                                            fx_basis=_fx_basis,
                                            terms_version=TERMS_VERSION,
                                            terms_by=user.get("login", ""))
            # The configured address first, as on /pay: not the Host header.
            base = _public_base(auth).rstrip("/") or (
                ("https" if self._is_https() else "http") + "://"
                + self.headers.get("Host", "localhost"))
            try:
                res = create_checkout(
                    cfg["secret_key"], amount_cents,
                    # Only the order id travels through the browser. The plan
                    # and the amount are read back from our own row, so
                    # nothing the customer can reach decides what they get.
                    metadata={"order": str(order_id), "org": str(org_id)},
                    success_url=base + "/billing?ok=" + quote(
                        "Thank you. Your payment is being confirmed - this "
                        "page will show the new packet within a minute."),
                    cancel_url=base + "/billing",
                    failure_url=base + "/billing?error=" + quote(
                        "That payment did not go through. Nothing was "
                        "charged."))
            except YocoError as exc:
                log.warning("Yoco checkout failed for org %s: %s", org_id, exc)
                return self._redirect("/billing?error=" + quote(str(exc)))
            if res.get("id"):
                billing.set_order_checkout(order_id, res["id"])
            url = res.get("redirectUrl") or res.get("redirect_url") or ""
            if not url:
                return self._redirect("/billing?error=" + quote(
                    "Yoco did not return a payment page. Nothing was "
                    "charged - please try again."))
            log.info("Yoco checkout %s: org %s wants %s (%s), R%.2f (order %s)",
                     res.get("id"), org_id, plan["name"],
                     "pro rata to the 28th" if kind == "first" else "a month",
                     amount_cents / 100, order_id)
            return self._redirect(url, external=True)

        def _post_yoco_webhook(self):
            """Yoco telling us a payment settled. The only thing we trust.

            Server-to-server, no browser session. Yoco's own documentation is
            blunt about the alternative: a customer can reach the success URL
            without paying, but cannot forge the signature on this.

            Answers 200 for anything that verifies, including events we do
            nothing with, because a non-2xx makes Yoco retry, and retrying an
            event we have already handled is noise at best.
            """
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(length) if length else b""
            if not billing or auth is None:
                return self._send(200, "ok")
            from .yoco import verify_webhook, event_of
            secret = (auth.get_yoco() or {}).get("webhook_secret", "")
            if not verify_webhook(secret, self.headers, raw):
                # 401 rather than 200: an unsigned caller is either
                # misconfigured or trying it on, and neither should be told
                # "ok". Yoco retries a genuine event once the secret is right.
                log.warning("Yoco webhook rejected (bad or missing signature)")
                return self._send(401, "unverified")
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except ValueError:
                return self._send(200, "ok")
            kind, meta, payment_id, amount = event_of(payload)
            if kind != "payment.succeeded":
                return self._send(200, "ok")
            try:
                order_id = int(meta.get("order") or 0)
            except (TypeError, ValueError):
                order_id = 0
            order = billing.order(order_id) if order_id else None
            if not order:
                log.error("Yoco payment %s carries no known order (%r)",
                          payment_id, meta)
                return self._send(200, "ok")
            # A payment for less than the order asked for. Yoco would not do
            # this, but being wrong here gives away a packet, and the check is
            # one comparison.
            if amount and amount < int(order["amount_cents"]):
                log.error("Yoco payment %s is %s cents, order %s expects %s "
                          "- not applied", payment_id, amount, order_id,
                          order["amount_cents"])
                return self._send(200, "ok")
            if not billing.mark_order_paid(order_id, payment_id):
                log.info("Yoco webhook for order %s replayed - already "
                         "applied", order_id)
                return self._send(200, "ok")
            # What Yoco actually took, in rands: the figure on the bank
            # statement, and the one the receipt and the email give.
            billing.record_charged(order_id, amount, "ZAR")
            replaced = billing.apply_paid_order(order) or []
            self._send_repriced(replaced)
            # (A call here once told Zoho about the payment. Zoho went with
            # b8fe333 and the call stayed, failing with an ImportError on
            # every card payment; Yoco is now the only rail, so there is no
            # other provider to tell.)
            log.info("Order %s paid (%s, %s cents ZAR): org %s now on %s for "
                     "%s month(s)", order_id, payment_id, amount,
                     order["org_id"], order["plan"], order["months"])
            try:
                # Fire and forget: the packet is already granted, and the
                # acknowledgement Yoco is waiting for must not be held up by
                # a mail server. Read back, so it carries the charge just
                # recorded.
                self._email_invoice(billing.order(order_id) or order)
            except Exception:  # noqa: BLE001 - the packet is already granted
                log.exception("could not email the invoice for order %s",
                              order_id)
            return self._send(200, "ok")

        def _email_invoice(self, order) -> None:
            """Tell the company their payment landed, and where the invoice is.

            Sent on a background thread, because the caller is a payment
            webhook. It used to send inline, so the 200 that acknowledges
            the payment could not go out until the mail server answered --
            and the sender retries until it gets a 2xx, so a slow relay
            became repeated deliveries of the same payment and a mail outage
            became a payment-processing problem.

            Best effort on purpose either way: the packet is granted before
            this runs, so an SMTP problem must never undo a payment.
            """
            if auth is None:
                return
            import threading
            threading.Thread(target=self._email_invoice_now, args=(order,),
                             name="mikromon-invoice-mail",
                             daemon=True).start()

        def _email_invoice_now(self, order) -> None:
            """The actual send. Runs on a thread; never call from a handler."""
            if auth is None:
                return
            org_id = int(order["org_id"])
            to = list(auth.get_alert_emails(org_id) or [])
            for u in (auth.list_users(org_id) or []):
                addr = (u.get("email") or "").strip()
                if u.get("role") == "owner" and addr and addr not in to:
                    to.append(addr)
            if not to:
                return
            from email.message import EmailMessage
            from .notify.org_email import effective_smtp, _smtp_send
            smtp = effective_smtp(auth, smtp_cfg)
            if not smtp or not getattr(smtp, "host", ""):
                return
            org_name = auth.org_name(org_id) or "your company"
            prefix = (getattr(smtp, "subject_prefix", "") or "").strip()
            msg = EmailMessage()
            msg["Subject"] = (
                f"{prefix} Payment received - invoice "
                f"#{int(order['id']):05d}").strip()
            msg["From"] = smtp.from_addr
            msg["To"] = ", ".join(to)
            # Both documents for one payment: the invoice marked paid, and
            # the payslip saying what it bought and how long it runs.
            pdf = _invoice_pdf(auth, billing, order, "", to)
            slip = _payslip_pdf(auth, billing, order, to)
            msg.set_content(_payment_received_text(
                order, org_name,
                (billing.get(org_id) or {}).get("current_period_end")
                if billing else None, attached=bool(pdf),
                payslip=bool(slip)))
            _attach(msg, pdf)
            _attach(msg, slip)
            try:
                _smtp_send(smtp, msg)
            except Exception:  # noqa: BLE001 - the packet is already granted
                log.exception("could not email the payment receipt for order "
                              "%s", order["id"])

        def _serve_invoice_template(self, url, user):
            """Hand back a template to start from, or the current one.

            A blank page and a list of placeholder names is not a starting
            point. This is a working invoice that can be opened, changed and
            uploaded back.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            from . import invoice_template as tpl

            q = parse_qs(url.query)
            body = (tpl.example() if q.get("example")
                    else (tpl.load() or tpl.example()))
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition",
                             'attachment; filename="invoice_template.html"')
            data = body.encode("utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            return None

        def _serve_test_invoice(self, url, user):
            """Everything a customer receives for a renewal, on demand.

            Superadmin only, and read-only in the strongest sense: it writes
            no order, sends no mail and reads no company. The documents come
            out of the same functions the real ones do, because a preview
            rendered by a second code path is a picture of a document this
            system does not send.
            """
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            from .billing import (PLANS, first_billing_date, plan_by_name,
                                  payment_reference)
            from .billing_runner import _DEFAULT_DUE_DAYS
            from .web_auth import _pay_page, _sample_bar, _test_invoice_page

            q = parse_qs(url.query)
            plan = plan_by_name((q.get("plan", [""])[0] or "").strip()) \
                or PLANS[0]
            order = _sample_order(plan)
            doc = (q.get("doc", [""])[0] or "").strip()

            if doc == "pay":
                # A token that is deliberately not signed: pressing the
                # button reaches the "this link is not valid" page, which is
                # the right outcome for a payment nobody owes.
                html = _pay_page(order, "", org_name=_SAMPLE_ORG,
                                 token="sample")
                return self._send(200, _sample_bar(
                    html, "The page the pay link opens", plan["name"]),
                    "text/html; charset=utf-8")

            if doc == "pdf":
                # The PDF the invoice email carries, drawn by the same code.
                from . import invoice_pdf
                from .web_auth import _invoice_data
                shown = dict(order, paid=None, status="pending",
                             due=time.time() + _DEFAULT_DUE_DAYS * 86400)
                base = _public_base(auth) if self._yoco_live() else ""
                d = _invoice_data(
                    {"name": _SAMPLE_ORG, "email": "accounts@sample.example"},
                    shown, auth.get_billing_contact() if auth else None,
                    pay_link=f"{base}/pay?t=sample" if base else "",
                    due_days=_DEFAULT_DUE_DAYS,
                    local=self._local_currency(None))
                return self._send(200, invoice_pdf.render(d),
                                  "application/pdf")

            if doc == "payslip":
                # The confirmation that goes beside the receipt in the
                # payment email, drawn by the same renderer from the same
                # settled sample order. Still inert: no order, no mail.
                from . import payslip_pdf
                from .web_auth import _invoice_data
                d = _invoice_data(
                    {"name": _SAMPLE_ORG, "email": "accounts@sample.example"},
                    order, auth.get_billing_contact() if auth else None,
                    pay_link="", local=self._local_currency(None))
                return self._send(
                    200, payslip_pdf.render(
                        d, payment_id="sample_yoco",
                        paid_until=first_billing_date(), sample=True),
                    "application/pdf")

            if doc in ("invoice", "receipt"):
                paid = doc == "receipt"
                shown = dict(order)
                if not paid:
                    # The document that actually goes out: unpaid, with the
                    # Yoco button on it, which is the half nobody could see.
                    shown["paid"] = None
                    shown["status"] = "pending"
                    shown["due"] = time.time() + _DEFAULT_DUE_DAYS * 86400
                # A link only where a real invoice would get one: card
                # payment on and a public address to build it from. Without
                # card payment the preview shows the bank details instead,
                # because that is what customers are being sent.
                base = _public_base(auth) if self._yoco_live() else ""
                html = _render_invoice(
                    user, {"name": _SAMPLE_ORG,
                           "email": "accounts@sample.example"}, shown,
                    auth.get_billing_contact() if auth else None,
                    brand=_BRAND, due_days=_DEFAULT_DUE_DAYS,
                    pay_link=(f"{base}/pay?t=sample" if base and not paid
                              else ""),
                    local=self._local_currency(None))
                return self._send(200, _sample_bar(
                    html,
                    "The receipt sent after payment" if paid
                    else "The invoice, with the Yoco pay button on it" if base
                    else "The invoice: card payment is off, so it carries "
                         "the bank details",
                    plan["name"]),
                    "text/html; charset=utf-8")

            # The email, built by the same function that sends the real one.
            base = _public_base(auth) if self._yoco_live() else ""
            link = f"{base}/pay?t=sample" if base else ""
            renews = first_billing_date()
            subject, body = _renewal_email(
                _SAMPLE_ORG, plan, plan["price_usd"], "USD", renews,
                _DEFAULT_DUE_DAYS, link, payment_reference(0, _SAMPLE_ORG))
            to = user.get("email", "the company owner")
            return self._send(200, _test_invoice_page(
                user, plan, plan["name"], subject, body, to, link),
                "text/html; charset=utf-8")

        def _pay_order_link(self, order):
            """The signed pay link for an unpaid order, or "".

            Built here rather than stored so it cannot outlive the order it
            pays for, and empty for one already settled -- a paid invoice
            carrying a live Pay button is how somebody pays twice.
            """
            if not order or order.get("paid") or order.get("status") in (
                    "paid", "cancelled", "lapsed", "replaced"):
                return ""
            # The same rule the emailed invoice follows -- no card payment,
            # no link -- so the copy opened here offers what the email did.
            from . import billing_runner
            return billing_runner.pay_link(auth, int(order["id"]),
                                           _public_base(auth))

        def _serve_invoice(self, url, user):
            """One invoice, printable, for the company it belongs to.

            Before payment it is an invoice with a way to pay it; after, a
            receipt. Same document either way, because somebody filing these
            should not have to keep two kinds.
            """
            if not AuthStore.is_admin(user) or not billing or auth is None:
                return self._send(403, "forbidden")
            q = parse_qs(url.query)
            try:
                order_id = int(q.get("id", ["0"])[0])
            except ValueError:
                order_id = 0
            order = billing.order(order_id) if order_id else None
            # Org isolation: numbers in a URL are guessable, and an invoice
            # names the company and what it pays.
            if not order or int(order["org_id"]) != int(user["org_id"]):
                return self._send(404, "not found")
            from .billing_runner import _DEFAULT_DUE_DAYS
            org = {"name": auth.org_name(user["org_id"]) or "",
                   "email": user.get("email", "")}
            return self._send(200, _render_invoice(
                user, org, order, auth.get_billing_contact(), brand=_BRAND,
                pay_link=self._pay_order_link(order),
                due_days=_DEFAULT_DUE_DAYS,
                local=self._local_currency(user),
                pdf_href=f"/billing/invoice.pdf?id={int(order['id'])}",
                payslip_href=(f"/billing/payslip.pdf?id={int(order['id'])}"
                              if order.get("paid") else ""),
                plan=_plan_of_order(billing, order)),
                "text/html; charset=utf-8")

        def _local_currency(self, user) -> str:
            """The currency the reader's region uses: "ZAR" for South Africa,
            "" otherwise.

            Two signs, either enough: a browser whose region is South Africa
            (en-ZA, af-ZA, zu-ZA ... in Accept-Language), or a company that has
            already paid in rand -- a card here is only ever charged in rand,
            so a company that has paid by card is reading its bank statement
            in rand, whatever its browser says."""
            al = self.headers.get("Accept-Language", "") or ""
            if re.search(r"(?i)\b[a-z]{2,3}-za\b", al):
                return "ZAR"
            return _company_currency(billing, (user or {}).get("org_id"))

        def _serve_invoice_pdf(self, url, user):
            """The invoice as the PDF its email carries, to download from
            the invoice page. The same company check as the page."""
            if not AuthStore.is_admin(user) or not billing or auth is None:
                return self._send(403, "forbidden")
            try:
                order_id = int(parse_qs(url.query).get("id", ["0"])[0])
            except ValueError:
                order_id = 0
            order = billing.order(order_id) if order_id else None
            if not order or int(order["org_id"]) != int(user["org_id"]):
                return self._send(404, "not found")
            from . import invoice_pdf
            from .billing_runner import _DEFAULT_DUE_DAYS
            from .web_auth import _invoice_data
            d = _invoice_data(
                {"name": auth.org_name(user["org_id"]) or "",
                 "email": user.get("email", "")}, order,
                auth.get_billing_contact(), self._pay_order_link(order),
                _DEFAULT_DUE_DAYS, local=self._local_currency(user),
                plan=_plan_of_order(billing, order))
            return self._send(
                200, invoice_pdf.render(d), "application/pdf",
                headers={"Content-Disposition":
                         f'attachment; filename="{invoice_pdf.filename(d)}"'})

        def _serve_payslip_pdf(self, url, user):
            """Re-download the payslip for a settled order of this company.

            The confirmation travels in the payment email, but mail gets
            deleted and invoices get filed years later. Same company check as
            the invoice PDF, and unpaid orders have no payslip to hand out: a
            confirmation of money that was never received would be a lie.
            """
            if not AuthStore.is_admin(user) or not billing or auth is None:
                return self._send(403, "forbidden")
            try:
                order_id = int(parse_qs(url.query).get("id", ["0"])[0])
            except ValueError:
                order_id = 0
            order = billing.order(order_id) if order_id else None
            if not order or int(order["org_id"]) != int(user["org_id"]):
                return self._send(404, "not found")
            if not order.get("paid"):
                return self._send(404, "not found")
            from . import payslip_pdf
            from .billing_runner import _DEFAULT_DUE_DAYS
            from .web_auth import _invoice_data
            org_id = int(user["org_id"])
            try:
                d = _invoice_data(
                    {"name": auth.org_name(org_id) or "",
                     "email": user.get("email", "")}, order,
                    auth.get_billing_contact(), pay_link="",
                    due_days=_DEFAULT_DUE_DAYS,
                    local=self._local_currency(user),
                    plan=_plan_of_order(billing, order))
                paid_until = (billing.get(org_id) or {}).get(
                    "current_period_end")
                pdf = payslip_pdf.render(
                    d, payment_id=str(order.get("payment_id") or ""),
                    paid_until=paid_until)
            except Exception:  # noqa: BLE001
                log.exception("could not draw the payslip for order %s",
                              order_id)
                return self._send(500, "payslip unavailable")
            return self._send(
                200, pdf, "application/pdf",
                headers={"Content-Disposition":
                         f'attachment; filename="{payslip_pdf.filename(d)}"',
                         "Cache-Control": "no-store, private"})

        def _post_billing_subscribe(self, flat, user):
            """Redirect the owner to the PayFast payment page for their chosen plan."""
            if not billing or not _pf_merchant_id:
                return self._redirect("/billing?error=" + quote(
                    "Card payment is not available yet — please pay by EFT "
                    "using the reference on this page."))
            plan_name = flat.get("plan", "").strip()
            host = self.headers.get("Host", "localhost")
            scheme = "https" if self._is_https() else "http"
            base = f"{scheme}://{host}"
            owner_email = user.get("email") or user.get("username") or ""
            org_name = auth.org_name(user["org_id"]) if auth else ""
            from .billing import build_payment_data, payment_url
            try:
                data = build_payment_data(
                    merchant_id=_pf_merchant_id,
                    merchant_key=_pf_merchant_key,
                    passphrase=_pf_passphrase,
                    sandbox=_pf_sandbox,
                    org_id=user["org_id"],
                    plan_name=plan_name,
                    buyer_email=owner_email,
                    buyer_name=org_name,
                    notify_url=f"{base}/billing/itn",
                    return_url=f"{base}/billing?ok=Subscription+activated",
                    cancel_url=f"{base}/billing?error=Payment+cancelled",
                )
            except ValueError as exc:
                return self._redirect("/billing?error=" + quote(str(exc)))
            pf_url = payment_url(_pf_sandbox)
            # Render an auto-submitting form — PayFast requires a POST.
            fields = "".join(
                f'<input type="hidden" name="{esc(str(k))}" '
                f'value="{esc(str(v))}">'
                for k, v in data.items()
            )
            html = (f'<!doctype html><html lang="en"><head>'
                    f'<meta charset="utf-8"><title>Redirecting…</title>'
                    f'</head><body>'
                    f'<p style="font-family:sans-serif;margin:40px auto;'
                    f'text-align:center">Redirecting to secure checkout…</p>'
                    f'<form id="pf" method="POST" action="{pf_url}">{fields}</form>'
                    f'<script>document.getElementById("pf").submit();</script>'
                    f'</body></html>')
            return self._send(200, html, "text/html; charset=utf-8")

        def _post_cancel_at_period_end(self, flat, user):
            """Cancel (or un-cancel) a company's subscription. Owner only.

            Nothing stops today. On the paid-up date the daily billing pass
            suspends the company with no grace -- access to every unit ends --
            and paying the next invoice switches it back on.
            """
            if not billing:
                return self._redirect("/billing?error=" + quote(
                    "Billing is not enabled on this server."))
            org_id = user["org_id"]
            if (flat.get("action") or "") == "undo":
                billing.withdraw_cancel(org_id)
                log.info("org %s withdrew its cancellation (%s)", org_id,
                         user.get("login", "?"))
                return self._redirect("/billing?ok=" + quote(
                    "Your subscription carries on as normal."))
            try:
                end = billing.request_cancel(org_id)
            except ValueError as exc:
                return self._redirect("/billing?error=" + quote(str(exc)))
            when = time.strftime("%d %B %Y", time.localtime(end))
            log.info("org %s asked to cancel, effective %s (%s)", org_id, when,
                     user.get("login", "?"))
            return self._redirect("/billing?ok=" + quote(
                f"Subscription cancelled. You keep access until {when}; "
                f"after that you lose access to all of your units until you "
                f"pay the next invoice."))

        def _post_billing_cancel(self, flat, user):
            """Cancel the org's active PayFast subscription."""
            if not billing or not _pf_merchant_id:
                return self._redirect("/billing?error=" + quote(
                    "Billing is not configured."))
            bill = billing.get(user["org_id"])
            token = (bill or {}).get("pf_token") or ""
            if not token:
                return self._redirect("/billing?error=" + quote(
                    "No active subscription found."))
            from .billing import cancel_subscription
            ok = cancel_subscription(
                token,
                merchant_id=_pf_merchant_id,
                merchant_key=_pf_merchant_key,
                passphrase=_pf_passphrase,
                sandbox=_pf_sandbox,
            )
            if ok:
                billing.apply_itn({
                    "payment_status": "CANCELLED",
                    "custom_int1": str(user["org_id"]),
                    "custom_str1": (bill or {}).get("plan") or "",
                    "token": token,
                    "m_payment_id": (bill or {}).get("payment_id") or "",
                })
                return self._redirect("/billing?ok=" + quote(
                    "Subscription cancelled. Access continues until the grace period ends."))
            return self._redirect("/billing?error=" + quote(
                "Could not cancel the subscription. Please contact support."))

        def _client_address(self) -> str:
            """The visitor's address: the socket's, or the one nginx states
            for a request it forwarded (webguard.py says when that is
            believed)."""
            from .webguard import WebGuard
            return WebGuard.client_ip(self.client_address[0], self.headers) or ""

        def _signed_in(self, user: dict) -> None:
            """Remember where a sign-in came from, and email the owner of the
            login when it is an address it has never been used from."""
            ip = self._client_address()
            agent = self.headers.get("User-Agent", "")
            try:
                new = auth.note_login(user["id"], ip, agent)
            except Exception:  # noqa: BLE001 -- never stand between a person and their login
                log.exception("could not record the sign-in of %s", user.get("login"))
                return
            if not new:
                return
            log.info("sign-in to %s from a new address %s", user.get("login"), ip)
            when = time.time()

            def send():
                try:
                    _send_new_login_email(auth, smtp_cfg, user, ip, agent, when)
                except Exception:  # noqa: BLE001
                    log.exception("new sign-in email to %s failed", user.get("login"))
            import threading
            threading.Thread(target=send, name="mikromon-new-login",
                             daemon=True).start()

        def _post_forgot(self):
            """Email a reset link, or say we did, without revealing whether
            the address is on an account."""
            from .auth import AuthError
            flat, _ = self._form()
            email = (flat.get("email") or "").strip()
            smtp = self._signup_smtp()
            if smtp is None:
                return self._send(200, _render_forgot(
                    "Password reset is paused for a moment: we cannot send "
                    "email yet. Please try again later."),
                    "text/html; charset=utf-8",
                    {"Cache-Control": "no-store"})
            try:
                token, user = auth.start_password_reset(
                    email, ip=self._client_address())
            except AuthError:
                token, user = None, None
            if token and user and user.get("email"):
                base = (_public_base(auth) or self._request_base()).rstrip("/")
                reset_url = base + "/forgot/reset?t=" + quote(token, safe="")
                try:
                    _send_password_reset(smtp, user["email"], reset_url)
                except Exception:  # noqa: BLE001
                    log.exception("password reset: could not send mail to %s",
                                  user["email"])
                    auth.drop_password_reset(token)
                    return self._send(200, _render_forgot(
                        "We could not send email just now. Please try again "
                        "later."),
                        "text/html; charset=utf-8",
                        {"Cache-Control": "no-store"})
            return self._send(200, _render_forgot_sent(),
                "text/html; charset=utf-8",
                {"Cache-Control": "no-store"})

        def _post_forgot_reset(self):
            """Set a new password from a reset link, then send the person
            to sign in. No session is created here, so two-factor
            sign-in still applies on the next login."""
            from .auth import AuthError
            flat, _ = self._form()
            token = flat.get("t", "")
            new_pw = flat.get("password", "")
            confirm = flat.get("confirm", "")
            if auth.pending_password_reset(token) is None:
                time.sleep(0.5)
                return self._send(200, _render_forgot_invalid(),
                    "text/html; charset=utf-8",
                    {"Referrer-Policy": "no-referrer",
                     "Cache-Control": "no-store"})
            if new_pw != confirm:
                return self._send(200, _render_forgot_reset(
                    token, "The two passwords do not match."),
                    "text/html; charset=utf-8",
                    {"Referrer-Policy": "no-referrer",
                     "Cache-Control": "no-store"})
            try:
                ident = auth.reset_password_with_token(token, new_pw)
            except AuthError as exc:
                if auth.pending_password_reset(token) is None:
                    time.sleep(0.5)
                    return self._send(200, _render_forgot_invalid(),
                        "text/html; charset=utf-8",
                        {"Referrer-Policy": "no-referrer",
                         "Cache-Control": "no-store"})
                return self._send(200, _render_forgot_reset(
                    token, str(exc)),
                    "text/html; charset=utf-8",
                    {"Referrer-Policy": "no-referrer",
                     "Cache-Control": "no-store"})
            user = auth.get_user(ident)
            names = {ident}
            if user:
                names.update({user.get("email"), user.get("username"),
                              user.get("login")})
            ended = sessions.destroy_others(names, keep="")
            if ended:
                log.info("password reset for %s: signed out of %d "
                         "session(s)", ident, ended)
            return self._redirect("/login?reset=1")

        def _post_login(self):
            flat, _ = self._form()
            # Accept either an email or a (legacy) username as the identifier.
            ident = flat.get("email", "") or flat.get("username", "")
            user = auth.verify(ident, flat.get("password", ""),
                               ip=self._client_address())
            if not user:
                time.sleep(0.5)  # mild brute-force friction
                return self._redirect("/login?error=1")
            if user.get("totp_on"):
                # Password right; the code from the phone comes next.
                pending = sessions.begin_2fa(user["login"])
                return self._send(200, _render_login_2fa(pending),
                                  "text/html; charset=utf-8",
                                  {"Cache-Control": "no-store"})
            token = sessions.create(user["login"])
            self._signed_in(user)
            return self._redirect("/dashboard", self._cookie_header(token))

        def _post_login_2fa(self):
            """Second step of signing in. Five wrong codes and it is back to
            the password, so a stolen password buys only five guesses at a
            time (and the rate limit on top)."""
            from .auth import AuthError
            flat, _ = self._form()
            pending = flat.get("pending", "")
            p = sessions.get_2fa(pending)
            if not p:
                return self._redirect("/login?error=2")
            login = p["login"]
            from .auth import address_group
            here = (login, address_group(self._client_address()))
            now = time.time()
            with _twofa_lock:
                for k in (here, login):
                    kept = [t for t in _twofa_fails.get(k, ()) if now - t < _TWOFA_WINDOW]
                    if kept:
                        _twofa_fails[k] = kept
                    else:
                        _twofa_fails.pop(k, None)
                n_here = len(_twofa_fails.get(here, ()))
                n_all = len(_twofa_fails.get(login, ()))
                over = n_here >= _TWOFA_ADDR_MAX or n_all >= _TWOFA_LOGIN_MAX
                if not over:
                    # Counted now, before the check, and taken back if the
                    # code is right: guesses sent in parallel cannot all slip
                    # under the limit together.
                    for k in (here, login):
                        _twofa_fails.setdefault(k, []).append(now)
                    while len(_twofa_fails) > 20000:
                        _twofa_fails.pop(next(iter(_twofa_fails)))
            if over:
                # Starting over with the password again buys no more guesses.
                sessions.end_2fa(pending)
                log.warning("two-factor sign-in: %s has had too many wrong "
                            "codes in %d minutes; refused for now", login,
                            _TWOFA_WINDOW // 60)
                return self._redirect("/login?error=3")
            try:
                before = auth.totp_recovery_left(login)
                ok = auth.totp_check(login, flat.get("code", ""))
            except AuthError:           # the login was deleted meanwhile
                sessions.end_2fa(pending)
                return self._redirect("/login?error=1")
            if not ok:
                time.sleep(0.5)
                p["tries"] += 1
                if p["tries"] >= _TWOFA_TRIES:
                    sessions.end_2fa(pending)
                    log.warning("two-factor sign-in: too many wrong codes "
                                "for %s", login)
                    return self._redirect("/login?error=3")
                return self._send(200, _render_login_2fa(
                    pending, "That code is not right. Type the code the app "
                             "shows now."),
                    "text/html; charset=utf-8", {"Cache-Control": "no-store"})
            sessions.end_2fa(pending)
            with _twofa_lock:
                _twofa_fails.pop(here, None)
                mine = _twofa_fails.get(login) or []
                if now in mine:
                    mine.remove(now)          # this one was right after all
            token = sessions.create(login)
            signed = auth.get_user(login)
            if signed:
                self._signed_in(signed)
            left = auth.totp_recovery_left(login)
            if left < before:
                return self._redirect("/account?ok=" + quote(
                    f"Signed in with a recovery code. {left} left: if the "
                    f"phone is gone for good, turn two-factor sign-in off "
                    f"and set it up again on the new phone, or make new "
                    f"recovery codes.") + "#twofa",
                    self._cookie_header(token))
            return self._redirect("/dashboard", self._cookie_header(token))

        def _needs_2fa_setup(self, user) -> bool:
            if auth is None or not user or user.get("totp_on"):
                return False
            if user.get("is_superadmin") and admin_2fa:
                return True
            return auth.org_requires_2fa(user.get("org_id"))

        def _twofa_view(self, user):
            org_req = auth.org_requires_2fa(user.get("org_id"))
            on = bool(user.get("totp_on"))
            return {"on": on, "org_required": org_req,
                    "why": _two_factor_why(user, org_req, admin_2fa),
                    "left": auth.totp_recovery_left(user["login"]) if on else 0}

        def _account_2fa_page(self, user, error: str = ""):
            from . import totp
            if user.get("totp_on"):
                return self._redirect("/account#twofa")
            secret = auth.totp_begin(user["login"])
            account = user.get("email") or user.get("username") or "account"
            qr = totp.qr_svg(totp.uri(secret, account, _BRAND))
            why = _two_factor_why(
                user, auth.org_requires_2fa(user.get("org_id")), admin_2fa)
            body = _render_2fa_setup(self._session()["csrf"], secret, qr,
                                     why=why, error=error)
            return self._send(200, _page("Two-factor sign-in", _header(
                user, "/account") + body), "text/html; charset=utf-8",
                {"Cache-Control": "no-store"})

        def _post_account_2fa(self):
            """Turn two-factor sign-in on with the first code from the app."""
            user = self._user()
            if not user:
                return self._redirect("/login")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if user.get("totp_on"):
                return self._redirect("/account#twofa")
            codes = auth.totp_confirm(user["login"], flat.get("code", ""))
            if not codes:
                time.sleep(0.5)
                return self._account_2fa_page(
                    user, error="That code is not right. Type the 6-digit "
                                "code the app shows now.")
            log.info("two-factor sign-in turned on for %s", user["login"])
            return self._send(200, _page("Recovery codes", _header(
                user, "/account") + _render_recovery_codes(codes, first=True)),
                "text/html; charset=utf-8", {"Cache-Control": "no-store"})

        def _notify_2fa_off(self, target, by) -> None:
            """Tell the person their second factor went: if it was not them,
            this is how they find out."""
            if not target or not target.get("email"):
                return
            who = ("you" if by and by.get("login") == target.get("login")
                   else (by or {}).get("email") or "an administrator")
            self._mail_bg(
                [target["email"]], "Two-factor sign-in was turned off",
                f"Two-factor sign-in on your {_BRAND} account "
                f"({target['email']}) was turned off by {who} on "
                f"{time.strftime('%d %b %Y at %H:%M')}.\n\n"
                f"Your password alone now signs you in. If your company or "
                f"your role requires two-factor sign-in, you will be asked "
                f"to set it up again the next time you sign in; otherwise "
                f"set it up again under My account.\n\n"
                f"If you did not expect this, change your password now and "
                f"tell your company owner.\n")

        def _post_superadmin_reset_2fa(self, user):
            """Platform admin: reset somebody's two-factor sign-in (lost
            phone and recovery codes)."""
            if not (user and user.get("is_superadmin")):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            back = "/superadmin"
            who = (flat.get("email") or "").strip()
            target = auth.get_user(who) if who else None
            if not target:
                return self._redirect(back + "?error=" + quote(
                    "No account with that email or username.") + "#twofa-reset")
            if target["login"] == user["login"]:
                return self._redirect(back + "?error=" + quote(
                    "That is your own account. Another platform admin can "
                    "reset it, or run 'python -m mikromon reset-2fa' on the "
                    "server.") + "#twofa-reset")
            if not target.get("totp_on"):
                return self._redirect(back + "?ok=" + quote(
                    f"{who} does not have two-factor sign-in on; nothing to "
                    f"reset.") + "#twofa-reset")
            auth.totp_disable(target["login"])
            log.warning("two-factor sign-in reset for %s by platform admin %s",
                        target["login"], user["login"])
            self._notify_2fa_off(target, user)
            return self._redirect(back + "?ok=" + quote(
                f"Two-factor sign-in reset for {who}. They have been "
                f"emailed; their password alone signs them in until they set "
                f"it up again.") + "#twofa-reset")

        def _post_tips_seen(self):
            """Dismiss a first-visit tip, or all of them.

            Recorded against the person, not the browser, so signing in from
            somewhere else does not teach them the same thing again.
            """
            user = self._user()
            if not user:
                return self._redirect("/login")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            back = self.headers.get("Referer") or "/dashboard"
            if not back.startswith("/"):
                # Only ever return somewhere on this site: Referer is
                # attacker-controllable and this is a redirect target.
                from urllib.parse import urlparse as _up
                _p = _up(back)
                back = (_p.path + ("?" + _p.query if _p.query else "")) or "/dashboard"
            if auth is None:
                return self._redirect(back)
            try:
                if flat.get("mode") == "all":
                    auth.mute_all_tips(user["login"])
                else:
                    auth.mark_tip_seen(user["login"], flat.get("tip", ""))
            except Exception:  # noqa: BLE001 — a tip must never break a page
                log.exception("could not record tip dismissal")
            return self._redirect(back)

        def _company_api(self, method):
            """JSON REST for a company's own routers, authenticated by API key."""
            from . import web_api

            def host_problem(host, names, current, user):
                if not devices_db:
                    return ""
                hub = _hub_load(_hub_path(devices_db))
                return _device_host_problem(
                    host, names, current, hub,
                    server_ips=_server_own_ips(hub))

            def provision_placeholder(raw):
                raw = dict(raw)
                hub_file = _hub_path(devices_db)
                hub = _hub_load(hub_file)
                hub.setdefault("subnet", _HUB_SUBNET_DEFAULT)
                raw["host"] = _alloc_tunnel_ip(hub, raw["name"])
                _hub_save(hub_file, hub)
                raw["use_ssl"] = False
                raw["api_port"] = 8728
                return raw

            def safe_apply(pusher, plan, *, slug, device, user="", org_id=None):
                hub_ip = (_hub_tunnel_ip(_hub_load(_hub_path(devices_db)))
                          if devices_db else "")
                return _safe_apply(
                    pusher, plan, slug=slug, device=device, hub_ip=hub_ip,
                    safe=False, tracker=safemode, user=user, org_id=org_id)

            helpers = {
                "free_device_name": self._free_device_name,
                "host_problem": host_problem,
                "device_cap": self._device_cap,
                "org_device_count": self._org_device_count,
                "provision_placeholder": provision_placeholder,
                "carry_identity": self._carry_identity,
                "try_offboard": self._try_offboard,
                "shared_release": self._shared_release,
                "purge_device_data": self._purge_device_data,
                "auditlog": self._auditlog,
                "safe_apply": safe_apply,
            }
            return web_api.handle(
                self, method, auth=auth, billing=billing,
                devices_db=devices_db, defaults=defaults,
                metrics_db=metrics_db, state_file=state_file,
                helpers=helpers)

        def _post_api_key_create(self, flat, user):
            if not AuthStore.is_owner(user):
                return self._send(403, "forbidden")
            try:
                rec = auth.create_api_key(
                    user["org_id"], user["id"], flat.get("label", ""))
            except ValueError as exc:
                return self._redirect("/account?error=" + quote(str(exc))
                                      + "#api-keys")
            log.info("API key %s created for org %s by %s",
                     rec["id"], user["org_id"], user.get("login"))
            return self._send(
                200, _render_new_api_key(user, rec["key"], rec["label"]),
                "text/html; charset=utf-8",
                {"Cache-Control": "no-store"})

        def _post_api_key_revoke(self, flat, user):
            if not AuthStore.is_owner(user):
                return self._send(403, "forbidden")
            try:
                kid = int(flat.get("key_id") or 0)
            except (TypeError, ValueError):
                kid = 0
            if not kid or not auth.revoke_api_key(user["org_id"], kid):
                return self._redirect("/account?error=" + quote(
                    "That API key could not be revoked.") + "#api-keys")
            log.info("API key %s revoked for org %s by %s",
                     kid, user["org_id"], user.get("login"))
            return self._redirect("/account?ok=" + quote(
                "API key revoked.") + "#api-keys")

        def _post_account(self):
            user = self._user()
            if not user:
                return self._redirect("/login")
            flat, _ = self._form()
            if flat.get("csrf") != self._session()["csrf"]:
                return self._send(400, "bad csrf token")
            action = flat.get("action", "personal")
            if action == "company":
                if not AuthStore.is_owner(user):
                    return self._send(403, "forbidden")
                return self._post_company(flat, user)
            if action == "api_key_create":
                return self._post_api_key_create(flat, user)
            if action == "api_key_revoke":
                return self._post_api_key_revoke(flat, user)
            if action == "alerts":
                # Any logged-in person sets this for themselves; what they
                # then receive is decided by what they are allowed to see,
                # not by this switch.
                on = flat.get("alert_optin") == "1"
                try:
                    auth.set_alert_optin(user["login"], on)
                except Exception as exc:  # noqa: BLE001
                    return self._redirect("/account?error=" + quote(str(exc)))
                if on and not (user.get("email") or "").strip():
                    return self._redirect("/account?ok=" + quote(
                        "Saved, but there is no email address on this account "
                        "yet — add one above or nothing can be sent."))
                return self._redirect("/account?ok=" + quote(
                    "Alert emails on." if on else "Alert emails off."))
            if action == "2fa_off":
                why = self._twofa_view(user)["why"]
                if why:
                    return self._redirect("/account?error=" + quote(
                        f"Two-factor sign-in cannot be turned off. {why}")
                        + "#twofa")
                if not (auth.verify(user["login"], flat.get("password", ""))
                        and auth.totp_check(user["login"],
                                            flat.get("code", ""))):
                    time.sleep(0.5)
                    return self._redirect("/account?error=" + quote(
                        "Password or code not right: two-factor sign-in is "
                        "still on.") + "#twofa")
                auth.totp_disable(user["login"])
                log.warning("two-factor sign-in turned off by %s",
                            user["login"])
                self._notify_2fa_off(user, user)
                return self._redirect("/account?ok=" + quote(
                    "Two-factor sign-in is off.") + "#twofa")
            if action == "2fa_codes":
                if not user.get("totp_on"):
                    return self._redirect("/account/2fa")
                if not auth.totp_check(user["login"], flat.get("code", "")):
                    time.sleep(0.5)
                    return self._redirect("/account?error=" + quote(
                        "That code is not right; the recovery codes are "
                        "unchanged.") + "#twofa")
                codes = auth.totp_new_recovery(user["login"])
                log.info("new recovery codes made by %s", user["login"])
                return self._send(200, _page("Recovery codes", _header(
                    user, "/account") + _render_recovery_codes(codes)),
                    "text/html; charset=utf-8", {"Cache-Control": "no-store"})
            if action == "2fa_require":
                if not AuthStore.is_owner(user):
                    return self._send(403, "forbidden")
                on = flat.get("require_2fa") == "1"
                if on and not user.get("totp_on"):
                    return self._redirect("/account?error=" + quote(
                        "Set up two-factor sign-in for yourself first, then "
                        "require it for everyone.") + "#twofa")
                auth.set_require_2fa(user["org_id"], on)
                log.info("company %s: two-factor sign-in %s by %s",
                         user["org_id"], "required" if on else "optional",
                         user["login"])
                return self._redirect("/account?ok=" + quote(
                    "Two-factor sign-in is now required for everyone in the "
                    "company. Anyone without it is asked to set it up the "
                    "next time they open a page." if on else
                    "Two-factor sign-in is now optional in this company.")
                    + "#twofa")
            # personal details
            new_email = flat.get("email", "").strip().lower()
            new_pw = flat.get("password", "")
            ident = user["login"]
            changing_email = bool(new_email
                                  and new_email != (user.get("email") or ""))
            # Either change is enough to take the account over, so a session
            # alone (a browser left open, a stolen cookie) is not enough.
            if (new_pw or changing_email) and not auth.verify(
                    ident, flat.get("current_password", "")):
                time.sleep(0.5)
                return self._redirect("/account?error=" + quote(
                    "Your current password is not right: nothing was "
                    "changed."))
            try:
                if new_pw:
                    auth.set_password(ident, new_pw)
                    ended = sessions.destroy_others(
                        {user.get("email"), user.get("username"),
                         user.get("login")}, keep=self._token())
                    if ended:
                        log.info("password changed by %s: signed out of %d "
                                 "other session(s)", ident, ended)
                if changing_email:
                    auth.set_email(ident, new_email)
                    sess = self._session()
                    if sess and sess.get("login") == user.get("email"):
                        sess["login"] = new_email
            except Exception as exc:  # noqa: BLE001
                return self._redirect("/account?error=" + quote(str(exc)))
            return self._redirect("/account?ok=" + quote("Saved."))

        def _post_test_email(self):
            import json as _json

            def _json_resp(ok, **kw):
                return self._send(200, _json.dumps({"ok": ok, **kw}),
                                  "application/json")

            user = self._user()
            if not user:
                return _json_resp(False, error="Not logged in.")
            flat, _ = self._form()
            sess = self._session()
            if not sess or flat.get("csrf") != sess["csrf"]:
                return _json_resp(False, error="Bad CSRF token — please reload the page.")
            if not AuthStore.is_owner(user):
                return _json_resp(False, error="Only the account owner can send test emails.")
            from .notify.org_email import effective_smtp, send_test_email
            eff = effective_smtp(auth, smtp_cfg)
            if not eff:
                return _json_resp(False,
                                  error="SMTP is not configured. Ask the platform "
                                        "superadmin to add email settings under "
                                        "Platform → Email settings.")
            recipients = auth.get_alert_emails(user["org_id"]) if auth else []
            if not recipients:
                return _json_resp(False,
                                  error="No alert email addresses are set for your company. "
                                        "Add at least one address in the WAN alert recipients "
                                        "field above and save first.")
            try:
                prefix = eff.subject_prefix or "[EasyMikrotik]"
                org_name = auth.org_name(user["org_id"]) if auth else ""
                send_test_email(eff, recipients, org_name, prefix)
            except Exception as exc:  # noqa: BLE001
                return _json_resp(False,
                                  error=f"SMTP error ({type(exc).__name__}): {exc}")
            return _json_resp(True,
                              msg=f"Test email sent to: {', '.join(recipients)}")

        def _post_account_telegram(self):
            """Owner-only: connect, save, or test this company's Telegram."""
            user = self._user()
            if not user:
                return self._redirect("/login")
            if not AuthStore.is_owner(user):
                return self._send(403, "forbidden")
            flat, _ = self._form()
            sess = self._session()
            if sess is None or flat.get("csrf") != sess["csrf"]:
                return self._send(400, "bad csrf token")
            if auth is None:
                return self._redirect("/account?error=" + quote(
                    "Accounts are not enabled on this server.") + "#telegram")
            action = flat.get("action") or "save"
            org_id = user["org_id"]
            if action == "link":
                from .notify.telegram import platform_bot_token
                if not platform_bot_token(auth, telegram_cfg):
                    return self._redirect("/account?error=" + quote(
                        "Telegram is not set up on this server yet. Ask the "
                        "platform admin to add the bot under Platform.")
                        + "#telegram")
                _org_telegram.new_connect_code(auth, org_id)
                return self._redirect("/account?ok=" + quote(
                    "Link ready. Open it, tap Start in Telegram, then "
                    "press Check connection.") + "#telegram")
            if action == "check":
                ok, text = _org_telegram.check_connection(
                    auth, org_id, telegram_cfg)
                return self._redirect("/account?" + ("ok=" if ok else "error=")
                                      + quote(text) + "#telegram")
            if action == "test":
                from .notify.org_telegram import send_org_test
                ok, text = send_org_test(auth, org_id, telegram_cfg)
                return self._redirect("/account?" + ("ok=" if ok else "error=")
                                      + quote(text) + "#telegram")
            if action == "frequency":
                ok, text = _org_telegram.save_frequency(auth, org_id, flat)
                return self._redirect("/account?" + ("ok=" if ok else "error=")
                                      + quote(text) + "#telegram")
            if action == "prefs":
                ok, text = _org_telegram.save_prefs(auth, org_id, flat)
                return self._redirect("/account?" + ("ok=" if ok else "error=")
                                      + quote(text) + "#telegram")
            text = _org_telegram.save_from_form(auth, org_id, flat)
            return self._redirect("/account?ok=" + quote(text) + "#telegram")

        # ---- Temp Access tab ----
        def _device_tempaccess_page(self, name, user, creds=None,
                                    msg="", error=""):
            raw = self._device_raw(name)
            if raw is None:
                return self._send(400, "Device not managed in the dashboard.")
            facts = (_load_state(state_file).get("devices", {})
                     .get(name, {}).get("facts", {}))
            sess = self._session()
            csrf = sess["csrf"] if sess else ""
            tabbar = _device_tabbar(name, "tempaccess", True, csrf)
            host = facts.get("host") or raw.get("host", "")
            note = _flash(msg, error)
            creds_html = ""
            if creds:
                if creds.get("webfig_url") or creds.get("winbox_addr"):
                    # Public hub-proxy addresses — no VPN needed by the user.
                    wb = creds.get("winbox_addr", "")
                    wf = creds.get("webfig_url", "")
                    winbox_row = (
                        f'<tr><td style="padding:5px 16px 5px 0;color:var(--text-faint)">Winbox</td>'
                        f'<td><code style="font-weight:700">{esc(wb)}</code>'
                        f'<span style="color:var(--text-faint);font-size:12px;margin-left:8px">'
                        f'(enter in the desktop Winbox app — "Connect To")</span>'
                        f'</td></tr>') if wb else ""
                    webfig_row = (
                        f'<tr><td style="padding:5px 16px 5px 0;color:var(--text-faint)">WebFig</td>'
                        f'<td><a href="{esc(wf)}" target="_blank" rel="noopener">'
                        f'{esc(wf)}</a>'
                        f'<span style="color:var(--text-faint);font-size:12px;margin-left:8px">'
                        f'(browser)</span></td></tr>') if wf else ""
                    how_note = (
                        '<div style="margin:14px 0 0;padding:10px 12px;background:#dcfce7;'
                        'border-left:3px solid #16a34a;border-radius:4px;font-size:13px">'
                        '<b>No VPN needed.</b> These addresses are proxied through the '
                        'hub and work from anywhere on the internet. The connection '
                        'closes automatically when the timer runs out.</div>')
                else:
                    winbox_row = (
                        f'<tr><td style="padding:5px 16px 5px 0;color:var(--text-faint)">Winbox</td>'
                        f'<td><code>{esc(host)}:8291</code>'
                        f'<span style="color:var(--text-faint);font-size:12px;margin-left:8px">'
                        f'(desktop Winbox app)</span></td></tr>')
                    webfig_row = (
                        f'<tr><td style="padding:5px 16px 5px 0;color:var(--text-faint)">WebFig</td>'
                        f'<td><code>http://{esc(host)}</code>'
                        f'<span style="color:var(--text-faint);font-size:12px;margin-left:8px">'
                        f'(browser)</span></td></tr>')
                    how_note = (
                        f'<div style="margin:14px 0 0;padding:10px 12px;background:#fef9c3;'
                        f'border-left:3px solid #ca8a04;border-radius:4px;font-size:13px">'
                        f'<b>&#9888; You must be connected to WireGuard</b> to reach '
                        f'<code>{esc(host)}</code>. '
                        f'These are tunnel-only addresses — they are unreachable from the '
                        f'public internet without an active WireGuard VPN session to this hub.'
                        f'</div>')
                creds_html = (
                    f'<div class="box" style="border-left:4px solid #d97706">'
                    f'<h2 style="margin-top:0">&#9888; Copy these now — shown once</h2>'
                    f'<table style="font-size:14px;width:auto;border:0">'
                    f'<tr><td style="padding:5px 16px 5px 0;color:var(--text-faint)">Username</td>'
                    f'<td><code style="font-size:15px;font-weight:700">'
                    f'{esc(creds["username"])}</code></td></tr>'
                    f'<tr><td style="padding:5px 16px 5px 0;color:var(--text-faint)">Password</td>'
                    f'<td><code style="font-size:15px;font-weight:700">'
                    f'{esc(creds["password"])}</code></td></tr>'
                    f'<tr><td style="padding:5px 16px 5px 0;color:var(--text-faint)">Group</td>'
                    f'<td>{esc(creds["group"])}</td></tr>'
                    f'<tr><td style="padding:5px 16px 5px 0;color:var(--text-faint)">Expires</td>'
                    f'<td>{esc(creds["exp_time"])} on router clock '
                    f'({esc(str(creds["duration_mins"]))} min)</td></tr>'
                    f'{winbox_row}{webfig_row}'
                    f'</table>'
                    f'{how_note}'
                    f'<p class="muted" style="margin:10px 0 0;font-size:13px">Credentials '
                    f'are automatically deleted from the router when they expire.</p>'
                    f'</div>')
            if access_cfg.get("hub_host") and _device_tunnel_ip(name, devices_db):
                sec_note = (
                    f'<p class="muted" style="margin:0;font-size:13px;padding:10px 12px;'
                    f'background:var(--surface-2);border-radius:6px;border-left:3px solid #38bdf8">'
                    f'<b>No VPN needed:</b> along with the login, you will get public '
                    f'Winbox and WebFig addresses proxied through '
                    f'<code>{esc(self._link_host())}</code>. They close '
                    f'automatically when the login expires.</p>')
            else:
                sec_note = (
                    '<p class="muted" style="margin:0;font-size:13px;padding:10px 12px;'
                    'background:var(--surface-2);border-radius:6px;border-left:3px solid #38bdf8">'
                    '<b>Network security:</b> Access is via the WireGuard tunnel '
                    '(address <code>10.10.0.x</code>). Only devices enrolled as WireGuard '
                    'peers can reach the router &mdash; so no additional IP restriction is '
                    'needed.</p>')
            form = (
                f'<div class="box"><h2>Create temporary login</h2>'
                f'<p class="muted" style="margin-top:0">Generates a random username '
                f'and password on the router that expires automatically. '
                f'The credentials are deleted from the router when the timer runs out.</p>'
                f'<form method="POST" action="/device/tempaccess">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="device" value="{esc(name)}">'
                f'<div class="fields">'
                f'<label class="f">Duration'
                f'<select name="duration_mins" style="width:100%">'
                f'<option value="15">15 minutes</option>'
                f'<option value="30" selected>30 minutes</option>'
                f'<option value="60">1 hour</option>'
                f'</select></label>'
                f'<label class="f">Access level'
                f'<select name="group" style="width:100%">'
                f'<option value="read" selected>Read-only (monitor, cannot change settings)</option>'
                f'<option value="write">Write (can change most settings)</option>'
                f'<option value="full">Full (complete router access)</option>'
                f'</select></label>'
                f'{sec_note}'
                f'</div>'
                f'<div style="margin-top:16px">'
                f'<button class="btn" type="submit">Create credentials</button>'
                f'</div></form></div>')
            inner = (f'<div class="wrap"><h1>Temp Access — {esc(name)}</h1>'
                     f'{tabbar}{note}{creds_html}{form}</div>')
            return self._send(200,
                              _page(f"Temp Access — {name}",
                                    _header(user, "") + inner),
                              "text/html; charset=utf-8")

        def _post_tempaccess(self, flat, user):
            if not self._can_manage_device(user, flat.get("device", "")):
                return self._send(403, "forbidden")
            name = flat.get("device", "")
            raw = self._device_raw(name)
            if raw is None:
                return self._send(400, "Device not managed in the dashboard.")
            duration_mins = int(flat.get("duration_mins", "30") or "30")
            duration_mins = max(5, min(120, duration_mins))
            group = flat.get("group", "read").strip()
            if group not in ("read", "write", "full"):
                group = "read"
            allowed_ip = ""  # WireGuard tunnel is the security boundary
            import secrets as _sec
            username = "tmp" + _sec.token_hex(4)
            # Build a 16-char password with guaranteed uppercase, lowercase,
            # digit, and symbol so it meets complexity requirements.
            import string as _str
            _pool = _str.ascii_letters + _str.digits + "!@#$%&*-"
            _pwd = [
                _sec.choice(_str.ascii_uppercase),
                _sec.choice(_str.ascii_lowercase),
                _sec.choice(_str.digits),
                _sec.choice("!@#$%&*-"),
                *[_sec.choice(_pool) for _ in range(12)],
            ]
            _sec.SystemRandom().shuffle(_pwd)
            password = "".join(_pwd)
            from .config import build_device
            from .device import DeviceError
            from .push import Pusher, PushError, rw_device
            from .push.api import PushApi
            cfg = build_device(raw, defaults)
            dev = rw_device(cfg)
            api = PushApi(dev)
            try:
                api.connect()
                pusher = Pusher(cfg, api, dry_run=False,
                                audit=self._auditlog(),
                                user=user.get("login", ""))
                plan = pusher.plan_tempuser(
                    username=username, password=password,
                    group=group, allowed_ip=allowed_ip,
                    duration_mins=duration_mins)
                pusher.apply(plan, feature="tempaccess")
                # Read back router time for the expiry display
                from .push.runner import _router_datetime
                import datetime as _dt
                rdt = _router_datetime(api) or _dt.datetime.now()
                exp = (rdt + _dt.timedelta(minutes=duration_mins)).strftime("%H:%M:%S")
            except (DeviceError, PushError) as exc:
                dev.close()
                q = quote(name)
                return self._redirect(
                    f"/device?name={q}&tab=tempaccess&error=" + quote(str(exc)))
            finally:
                dev.close()
            creds = {"username": username, "password": password,
                     "group": group, "allowed_ip": allowed_ip,
                     "duration_mins": duration_mins, "exp_time": exp}
            # If the on-demand hub proxy is configured, open public Winbox +
            # WebFig ports for the same duration so the user never needs a VPN.
            astore = self._access_store()
            if astore is not None:
                tunnel_ip = _device_tunnel_ip(name, devices_db)
                if tunnel_ip:
                    hub = self._link_host()
                    ttl = duration_mins * 60
                    try:
                        wb = astore.open(name, "winbox", tunnel_ip, ttl=ttl)
                        creds["winbox_addr"] = f"{hub}:{wb['port']}"
                    except (ValueError, RuntimeError) as exc:
                        log.warning("%s: could not open winbox grant: %s",
                                    name, exc)
                    try:
                        wf = astore.open(name, "webfig", tunnel_ip, ttl=ttl)
                        creds["webfig_url"] = f"https://{hub}:{wf['port']}"
                    except (ValueError, RuntimeError) as exc:
                        log.warning("%s: could not open webfig grant: %s",
                                    name, exc)
            return self._device_tempaccess_page(name, user, creds=creds)

        # ---- Company details (admin/owner only) ----
        def _roadwarrior_add_post(self, flat, user):
            """Owner-only: issue a new personal WireGuard peer of the hub for
            someone on this company's team — generates the keypair
            server-side (mirrors how Provision generates a router's own),
            registers it on the hub, and shows the ready-to-import config
            once (see _render_roadwarrior_config_page)."""
            if not devices_db:
                return self._redirect("/admin?error=" + quote(
                    "Device management is not enabled on this server."))
            label = (flat.get("label") or "").strip()
            if not label:
                return self._redirect("/admin?error=" + quote(
                    "Give this VPN peer a label (e.g. whose laptop it is)."))
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            hub.setdefault("subnet", _HUB_SUBNET_DEFAULT)
            hub_pubkey = hub.get("hub_pubkey", "")
            hub_ip = hub.get("hub_ip") or _detect_server_ip()
            hub_port = hub.get("listen_port", _WG_PORT_DEFAULT)
            if not hub_pubkey:
                return self._redirect("/admin?error=" + quote(
                    "The WireGuard hub isn't set up on this server yet — "
                    "run deploy/install.sh, then try again."))
            priv, pub = _wg_keypair()
            if priv is None:
                return self._redirect("/admin?error=" + quote(
                    f"Could not generate a WireGuard keypair: {pub}"))
            import secrets as _sec
            key = _sec.token_hex(8)
            org_id = user["org_id"]
            ip = _alloc_roadwarrior_ip(hub, key, label, org_id)
            hub["roadwarriors"][key]["pubkey"] = pub
            _hub_save(hub_file, hub)
            _write_wg_peers(hub.get("wg_peers") or _WG_PEERS_DEFAULT,
                            _hub_wg_leases(hub))
            allowed = _rw_allowed_subnets(hub, devices_db, org_id)
            conf = _roadwarrior_conf_text(label, priv, ip, hub_ip, hub_port,
                                          hub_pubkey, allowed)
            return self._send(200, _render_roadwarrior_config_page(
                user, label, conf), "text/html; charset=utf-8")

        def _roadwarrior_revoke_post(self, flat, user):
            """Owner-only: revoke a personal VPN peer — org-scoped so nobody
            can revoke (or even address, since the key is never shown to the
            browser outside this company's own Team page) another
            company's peer."""
            if not devices_db:
                return self._send(400, "device management not enabled")
            key = flat.get("key", "")
            hub_file = _hub_path(devices_db)
            hub = _hub_load(hub_file)
            rw = (hub.get("roadwarriors") or {}).get(key)
            if rw is None or rw.get("org_id") != user["org_id"]:
                return self._send(404, "no such VPN peer")
            label = rw.get("label", "")
            del hub["roadwarriors"][key]
            _hub_save(hub_file, hub)
            _write_wg_peers(hub.get("wg_peers") or _WG_PEERS_DEFAULT,
                            _hub_wg_leases(hub))
            return self._redirect("/admin?ok=" +
                                  quote(f"Revoked {label}'s VPN access."))

        def _post_company(self, flat, user):
            new_name = flat.get("org_name", "").strip()
            if not new_name:
                return self._redirect("/account?error=" + quote(
                    "Company name cannot be empty."))
            try:
                auth.set_org_name(user["org_id"], new_name)
                auth.set_org_details(
                    user["org_id"],
                    contact=flat.get("org_contact", ""),
                    phone=flat.get("org_phone", ""),
                    address=flat.get("org_address", ""),
                    vat_number=flat.get("org_vat", ""),
                )
                alert_raw = flat.get("alert_emails", "")
                alert_list = [e.strip().lower() for e in alert_raw.split(",")
                              if e.strip()]
                auth.set_alert_emails(user["org_id"], alert_list)
                sched = flat.get("report_schedule", "none")
                if sched in ("none", "weekly", "biweekly", "monthly"):
                    auth.set_report_schedule(user["org_id"], sched)
                hrs = (flat.get("backup_reminder_hours") or "").strip()
                if hrs.isdigit():
                    from .auth import BACKUP_REMINDER_CHOICES
                    if int(hrs) in BACKUP_REMINDER_CHOICES:
                        auth.set_backup_reminder_hours(user["org_id"], int(hrs))
                auth.set_cause_emails(user["org_id"],
                                      flat.get("cause_emails") == "1")
            except Exception as exc:  # noqa: BLE001
                return self._redirect("/account?error=" + quote(str(exc)))
            return self._redirect("/account?ok=" + quote("Company details saved."))

    return Handler


def _register_hub_peer(device_name: str, api, flat: dict, devices_db: str) -> None:
    """After a successful hubtunnel apply, read the router's WireGuard public key
    and add it as a peer in hub.json + wg-peers.conf so the server side is in sync.
    Best-effort: any failure is silently swallowed so it never blocks the response."""
    try:
        from .push.features import _HUB_WG, _HUB_NAME
        tunnel_ip = flat.get("tunnel_ip", "").strip().split("/")[0]
        if not tunnel_ip:
            return
        # A device riding on another account's connection has no record of
        # its own to register -- that key belongs to the other device.
        if device_name in (_hub_load(_hub_path(devices_db)).get("joined")
                           or {}):
            return
        ifaces = api.fetch(_HUB_WG)
        router_pub = next(
            (w.get("public-key", "") for w in ifaces if w.get("name") == _HUB_NAME),
            "")
        if not router_pub:
            return  # keypair still generating — Provision tab handles the async case
        hub_file = _hub_path(devices_db)
        hub = _hub_load(hub_file)
        peers_path = hub.get("wg_peers") or _WG_PEERS_DEFAULT
        hub.setdefault("leases", {})[device_name] = tunnel_ip
        hub.setdefault("leases_meta", {})[device_name] = {
            "ip": tunnel_ip, "pubkey": router_pub}
        _write_wg_peers(peers_path, _hub_wg_leases(hub))
        _hub_save(hub_file, hub)
    except Exception:  # noqa: BLE001
        pass


def serve(metrics_db, state_file, host="127.0.0.1", port=8080, auth_db=None,
          secure_cookies=False, metrics_token=None, devices_db=None,
          defaults=None, push_log_db=None, access_cfg=None, billing_cfg=None,
          smtp_cfg=None, config_path=None, alert_log_db=None,
          admin_2fa=True, telegram_cfg=None, provision_fetch_insecure=False):
    if metrics_db and not os.path.exists(metrics_db):
        log.warning("metrics DB %s not found yet — start the monitor first",
                    metrics_db)
    auth = AuthStore(auth_db) if auth_db else None
    if auth and not auth.count_users():
        log.info("No accounts yet — open the dashboard and create a company "
                 "account at /signup.")
    sessions = SessionManager()
    from .webguard import GuardedHTTPServer
    httpd = GuardedHTTPServer(
        (host, port), make_handler(metrics_db, state_file, auth, sessions,
                                   secure_cookies, metrics_token, devices_db,
                                   defaults, push_log_db, access_cfg,
                                   billing_cfg, smtp_cfg, config_path,
                                   alert_log_db, admin_2fa=admin_2fa,
                                   telegram_cfg=telegram_cfg,
                                   provision_fetch_insecure=provision_fetch_insecure))
    scheme = "auth ON" if auth else "auth OFF (open)"
    billing_note = "  billing ON" if (billing_cfg or {}).get("db") else ""
    log.info("Dashboard at http://%s:%d  [%s]%s  Prometheus: /metrics",
             host, port, scheme, billing_note)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        if auth:
            auth.close()
