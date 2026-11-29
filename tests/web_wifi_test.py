"""Per-device Wi-Fi tabs, wired over real HTTP.

The stores and planners have their own tests. This suite covers what a person
actually touches: each unit's own Guest Wi-Fi and Wi-Fi / CAPsMAN tabs, the
forms under those tabs, the CSV export, the public guest portals that stay
unauthenticated, and the org/CSRF gates around every write.

Run:  .venv/bin/python tests/web_wifi_test.py
"""
from __future__ import annotations

import copy
import http.cookiejar
import json
import os
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import capsman as C  # noqa: E402
from mikromon import guide_tabs  # noqa: E402
from mikromon import guest_wifi as W  # noqa: E402
from mikromon import web  # noqa: E402
from mikromon import web_wifi as WW  # noqa: E402
from mikromon.auth import AuthStore  # noqa: E402
from mikromon.config import SmtpConfig  # noqa: E402
from mikromon.device import DeviceError  # noqa: E402
from mikromon.devices_store import DevicesStore  # noqa: E402
from mikromon.metrics import MetricsStore  # noqa: E402
from mikromon.push import Pusher  # noqa: E402
from mikromon.push.api import PushError  # noqa: E402
from mikromon.push.audit import AuditLog  # noqa: E402
from mikromon.web_shared import _nav_items  # noqa: E402

FAILS = []


def check(name, ok):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILS.append(name)


print("Navigation and guide: Wi-Fi lives on each device, not in the sidebar")

OWNER = {"role": "owner", "email": "owner@alpha.test", "org_name": "Alpha"}
MEMBER = {"role": "member", "email": "member@alpha.test", "org_name": "Alpha"}
nav_owner = dict(_nav_items(OWNER))
nav_member = dict(_nav_items(MEMBER))
check("neither owners nor members get top-level Wi-Fi sidebar links",
      "/capsman" not in nav_owner and "/guest-wifi" not in nav_owner
      and "/capsman" not in nav_member and "/guest-wifi" not in nav_member)
check("the ordinary navigation is still intact",
      nav_owner.get("/devices") == "Devices"
      and nav_owner.get("/guide") == "Guide")

TABBAR = web._device_tabbar("R1", "capsman", True, "tok")
GUEST_TABBAR = web._device_tabbar("R1", "guest-wifi", True, "tok")
check("both Wi-Fi tabs are on every manageable device's tab bar",
      'class="on" href="/device?name=R1&tab=capsman">Wi-Fi</a>' in TABBAR
      and 'class="" href="/device?name=R1&tab=guest-wifi">Guest Wi-Fi</a>'
      in TABBAR
      and 'class="" href="/device?name=R1&tab=capsman">Wi-Fi</a>'
      in GUEST_TABBAR
      and 'class="on" href="/device?name=R1&tab=guest-wifi">Guest Wi-Fi</a>'
      in GUEST_TABBAR)
check("the ? buttons point at real, per-router guide sections",
      "/guide#tab-capsman" in TABBAR and "/guide#tab-guest-wifi" in GUEST_TABBAR
      and guide_tabs.BY_SLUG["capsman"]["steps"]
      and guide_tabs.BY_SLUG["guest-wifi"]["steps"]
      and "router" in guide_tabs.BY_SLUG["capsman"]["what"].lower()
      and "router" in guide_tabs.BY_SLUG["guest-wifi"]["what"].lower())
check("a user who cannot manage the device gets neither tab",
      'tab=capsman">Wi-Fi</a>' not in web._device_tabbar(
          "R1", "capsman", False, "tok")
      and 'tab=guest-wifi">Guest Wi-Fi</a>' not in web._device_tabbar(
          "R1", "capsman", False, "tok"))

print("Renderers: the two device cockpits escape everything hostile")

PORTAL = {
    "id": 4, "org_id": 7, "slug": "alpha-guest", "device": "R1",
    "brand_name": "<script>brand()</script> Alpha",
    "headline": "Welcome, <b>guests</b>", "enabled": 1,
    "guest_password": "welcome2026", "guest_username": "guest",
    "hotspot_iface": "vlan-guest", "accent_color": "#2563eb",
}
LEADS = [{"id": 1, "name": "<script>lead()</script>", "email": "jane@x.test",
          "phone": "", "company": "", "marketing_optin": 1,
          "client_mac": "aa:bb:cc:dd:ee:ff", "created_at": 1000.0}]
STATS = {"total": 9, "last_24h": 2, "last_7d": 5, "last_30d": 9,
         "optin_count": 4, "optin_pct": 44.4}
GUEST_PAGE = WW.render_device_guest_wifi_page(
    OWNER, "tok", "R1", GUEST_TABBAR, [PORTAL], LEADS, STATS,
    base_url="https://em.test", flash="Portal saved", search="jane")
check("the device Guest Wi-Fi tab is a full cockpit page with its own CSS",
      "<!doctype html>" in GUEST_PAGE and "<style>.wifi-grid" in GUEST_PAGE
      and "<h1>R1 &middot; Guest Wi-Fi</h1>" in GUEST_PAGE
      and GUEST_TABBAR in GUEST_PAGE and 'name="csrf" value="tok"' in GUEST_PAGE)
check("its studio, delete and push forms are pinned to this one router",
      'action="/device/guest-wifi/save"' in GUEST_PAGE
      and 'action="/device/guest-wifi/delete"' in GUEST_PAGE
      and 'action="/device/guest-wifi/push"' in GUEST_PAGE
      and GUEST_PAGE.count('name="device" value="R1"') >= 3
      and 'name="portal_id" value="4"' in GUEST_PAGE
      and '<select name="device">' not in GUEST_PAGE)
check("its KPIs, lead search, CSV link and overview link are device-scoped",
      "Portal status" in GUEST_PAGE and "Leads captured" in GUEST_PAGE
      and "New in 24h" in GUEST_PAGE and "Marketing opt-in" in GUEST_PAGE
      and 'action="/device"' in GUEST_PAGE
      and 'name="tab" value="guest-wifi"' in GUEST_PAGE
      and 'name="search" value="jane"' in GUEST_PAGE
      and 'href="/device/guest-wifi/leads.csv?name=R1&portal_id=4"' in GUEST_PAGE
      and 'href="/device?name=R1">&larr; overview</a>' in GUEST_PAGE)
check("hostile portal and lead copy is escaped before it reaches HTML",
      "<script>brand()" not in GUEST_PAGE and "<script>lead()" not in GUEST_PAGE
      and "&lt;script&gt;brand()" in GUEST_PAGE
      and "&lt;b&gt;guests&lt;/b&gt;" in GUEST_PAGE)
XSS_BASE = 'https://portal.test/" onmouseover="alert(1)'
XSS_PAGE = WW.render_device_guest_wifi_page(
    OWNER, "tok", "R1", GUEST_TABBAR, [PORTAL], [], STATS, base_url=XSS_BASE)
check("a hostile portal URL cannot break out of the preview link",
      'onmouseover="alert(1)' not in XSS_PAGE
      and "&quot; onmouseover" in XSS_PAGE)
check("unchecked boxes publish zero and stored secrets stay masked",
      '<input type="hidden" name="require_name" value="0">' in XSS_PAGE
      and '<input type="hidden" name="enabled" value="0">' in XSS_PAGE
      and 'type="password" name="guest_password"' in XSS_PAGE
      and 'type="password" name="shared_secret"' in XSS_PAGE)

LIVE = {
    "device": "R1", "driver": "wifi", "capsman_enabled": True,
    "aps": [{"name": "AP-One", "state": "pending", "pending": True,
             "radio_mac": "AA:BB:CC:DD:EE:01", "clients_count": 2}],
    "ssids": [{"name": "mm-cfg-staff", "ssid": "Alpha Staff"}],
    "clients": [{"mac": "11:22:33:44:55:66", "ip": "10.0.0.9",
                 "ssid": "Alpha Staff", "ap": "AP-One",
                 "signal_dbm": -55, "signal_pct": 78, "uptime": "1h"}],
    "blocked": [], "error": "<script>read()</script>",
}
SYNC_RESULT = {"device": "R1", "status": "error", "changes": 0,
               "summary": "sync failed", "error": "<script>sync()</script>"}
CAPS_SSIDS = [
    {"id": 1, "name": "staff", "ssid": "Alpha Staff", "purpose": "staff",
     "vlan_id": 22, "security_mode": "wpa2-psk", "enabled": 1,
     "passphrase": "longenough"},
    {"id": 2, "name": "iot", "ssid": "Alpha IoT", "purpose": "iot",
     "vlan_id": 33, "security_mode": "wpa2-psk", "enabled": 1},
]
CAPS_CONTROLLER = {"device": "R1", "driver": "wifi", "enabled": 1,
                   "last_sync_status": "error",
                   "last_sync_summary": "<script>bad()</script>"}
BLOCKED = [{"id": 2, "mac": "de:ad:be:ef:00:01", "reason": "<script>x()</script>"}]

CAPS_PAGE = WW.render_device_capsman_page(
    OWNER, "tok", "R1", TABBAR, CAPS_CONTROLLER, CAPS_SSIDS, BLOCKED, LIVE,
    flash="Synced", sync_result=SYNC_RESULT, edit_ssid=2)
check("the device CAPsMAN tab is a full cockpit page with its own CSS",
      "<!doctype html>" in CAPS_PAGE and "<style>.wifi-grid" in CAPS_PAGE
      and "<h1>R1 &middot; Wi-Fi / CAPsMAN</h1>" in CAPS_PAGE
      and TABBAR in CAPS_PAGE and 'name="csrf" value="tok"' in CAPS_PAGE)
check("its controller, sync, SSID and ACL forms are pinned to this router",
      'action="/device/capsman/controller"' in CAPS_PAGE
      and 'action="/device/capsman/sync"' in CAPS_PAGE
      and 'action="/device/capsman/ssid-save"' in CAPS_PAGE
      and 'action="/device/capsman/ssid-delete"' in CAPS_PAGE
      and 'action="/device/capsman/adopt"' in CAPS_PAGE
      and 'action="/device/capsman/client-disconnect"' in CAPS_PAGE
      and 'action="/device/capsman/client-block"' in CAPS_PAGE
      and 'action="/device/capsman/client-unblock"' in CAPS_PAGE
      and CAPS_PAGE.count('name="device" value="R1"') >= 6
      and '<select name="device">' not in CAPS_PAGE)
check("both SSIDs render, with an Edit link and one hidden id only when editing",
      "/device?name=R1&tab=capsman&edit_ssid=1" in CAPS_PAGE
      and "/device?name=R1&tab=capsman&edit_ssid=2" in CAPS_PAGE
      and "Alpha Staff" in CAPS_PAGE and "Alpha IoT" in CAPS_PAGE
      and 'name="id" value="2"' in CAPS_PAGE)
save_form = re.search(
    r'<form method="post" action="/device/capsman/ssid-save".*?</form>',
    CAPS_PAGE, re.S)
check("the add form stays clean when no SSID is being edited",
      bool(save_form) and 'name="id" value="2"' in save_form.group(0))
ADD_PAGE = WW.render_device_capsman_page(
    OWNER, "tok", "R1", TABBAR, {}, CAPS_SSIDS, [], LIVE)
add_form = re.search(
    r'<form method="post" action="/device/capsman/ssid-save".*?</form>',
    ADD_PAGE, re.S)
check("adding a second or third SSID does not inherit the first one's id",
      bool(add_form) and "name=\"id\"" not in add_form.group(0))
check("live APs, adoptable state, clients, signal and blocked MACs are shown",
      "AP-One" in CAPS_PAGE and 'name="ap_mac" value="AA:BB:CC:DD:EE:01"' in CAPS_PAGE
      and "11:22:33:44:55:66" in CAPS_PAGE and "-55" in CAPS_PAGE
      and 'name="client_id" value=""' not in CAPS_PAGE
      and "de:ad:be:ef:00:01" in CAPS_PAGE)
check("sync results, controller summaries and read errors are escaped",
      "<script>sync()" not in CAPS_PAGE and "<script>read()" not in CAPS_PAGE
      and "<script>bad()" not in CAPS_PAGE and "<script>x()" not in CAPS_PAGE
      and "&lt;script&gt;sync()" in CAPS_PAGE
      and "&lt;script&gt;read()" in CAPS_PAGE
      and "&lt;script&gt;bad()" in CAPS_PAGE
      and "&lt;script&gt;x()" in CAPS_PAGE)
check("CAPsMAN checkboxes publish zero and the passphrase is masked",
      '<input type="hidden" name="client_isolation" value="0">' in CAPS_PAGE
      and '<input type="hidden" name="enabled" value="0">' in CAPS_PAGE
      and 'type="password" name="passphrase"' in CAPS_PAGE)

print("Over HTTP: two routers in one org stay completely separate")

tmp = tempfile.mkdtemp(prefix="web-wifi-")
wdir = os.path.join(tmp, "web")
os.makedirs(wdir)
mdb, sfile, adb, ddb, pdb = (os.path.join(wdir, name) for name in
                             ("m.db", "state.json", "auth.db", "devices.db",
                              "push.db"))
MetricsStore(mdb).close()
with open(sfile, "w", encoding="utf-8") as fh:
    json.dump({"devices": {}}, fh)
auth = AuthStore(adb)
alpha = auth.signup("owner@alpha.test", "secret123", "Alpha")
beta = auth.signup("owner@beta.test", "secret123", "Beta")
auth.add_member(alpha, "member@alpha.test", "secret123", devices=["R1"])
auth.set_setting("public_base_url", "https://portal.test")
auth.share_device("R1", "owner@beta.test", alpha, False,
                  "owner@alpha.test")
ds = DevicesStore(ddb)
ds.upsert({"name": "R1", "host": "10.0.0.2"}, {}, org_id=alpha)
ds.upsert({"name": "R2", "host": "10.0.1.2"}, {}, org_id=alpha)
ds.upsert({"name": "B1", "host": "10.0.2.2"}, {}, org_id=beta)
ds.close()
gw = W.GuestWifiStore(os.path.join(wdir, "guest_wifi.db"))
caps = C.CapsmanStore(os.path.join(wdir, "capsman.db"))

W_MGR = ("interface", "wifi", "capsman")
W_RCAP = ("interface", "wifi", "capsman", "remote-cap")
W_RADIO = ("interface", "wifi", "radio")
W_IFACE = ("interface", "wifi")
W_REG = ("interface", "wifi", "registration-table")
W_CFG = ("interface", "wifi", "configuration")
W_ACL = ("interface", "wifi", "access-list")
ROUTER1 = {
    W_MGR: [{".id": "*1", "enabled": False}],
    W_RCAP: [{".id": "*2", "name": "cap-ap1", "identity": "AP-One",
              "address": "10.0.0.2", "mac-address": "AA:BB:CC:DD:EE:01",
              "radio-mac": "AA:BB:CC:DD:EE:01", "state": "pending",
              "version": "7.15.2", "board-name": "hAP ax^3"}],
    W_RADIO: [{".id": "*4", "name": "radio1", "radio-mac": "AA:BB:CC:DD:EE:01",
               "state": "running"}],
    W_IFACE: [{".id": "*6", "name": "wifi-staff",
               "mac-address": "AA:BB:CC:DD:EE:01",
               "radio-mac": "AA:BB:CC:DD:EE:01", "mode": "ap",
               "disabled": False, "ssid": "Alpha Staff",
               "configuration": "mm-cfg-staff"}],
    W_REG: [{".id": "*8", "interface": "wifi-staff",
             "mac-address": "11:22:33:44:55:66", "signal-strength": "-55dBm",
             "tx-rate": "866Mbps", "rx-rate": "780Mbps", "uptime": "1h2m"}],
    W_CFG: [{".id": "*12", "name": "mm-cfg-staff", "ssid": "Alpha Staff",
             "comment": C.TAG + "cfg:staff"}],
    W_ACL: [],
    ("ip", "dhcp-server", "lease"): [
        {".id": "*10", "mac-address": "11:22:33:44:55:66",
         "address": "10.30.0.23", "status": "bound"}],
}
ROUTER2 = copy.deepcopy(ROUTER1)
ROUTER2[W_RCAP] = []
ROUTER2[W_RADIO] = []
ROUTER2[W_IFACE] = []
ROUTER2[W_REG] = []
ROUTER2[W_CFG] = []
ROUTER2[("ip", "dhcp-server", "lease")] = []
HOTSPOT_STATE = {
    ("ip", "hotspot", "user", "profile"): [],
    ("ip", "hotspot", "profile"): [],
    ("ip", "hotspot"): [],
    ("ip", "hotspot", "user"): [],
    ("ip", "hotspot", "walled-garden"): [],
}


class FakeApi:
    """RouterOS menus in memory, with the fetch/execute shape Pusher expects."""

    def __init__(self, state):
        self.state = state
        self.executed = []
        self.closed = False
        self._n = 200

    def fetch(self, path):
        return [dict(row) for row in self.state.get(tuple(path), [])]

    def execute(self, op):
        self.executed.append(op)
        rows = self.state.setdefault(tuple(op.path), [])
        if op.action == "add":
            self._n += 1
            rid = f"*{self._n}"
            rows.append({**{k: str(v) for k, v in op.params.items()},
                         ".id": rid})
            return rid
        if op.action == "set":
            for row in rows:
                if row.get(".id") == str(op.params.get(".id")):
                    row.update({k: str(v) for k, v in op.params.items()
                                if k != ".id"})
                    return None
            rows.append({**{k: str(v) for k, v in op.params.items()},
                         ".id": f"*{self._n + 1}"})
            return None
        if op.action == "remove":
            self.state[tuple(op.path)] = [
                row for row in rows
                if row.get(".id") != str(op.params.get(".id"))]
            return None
        raise PushError("unknown action " + op.action)

    def close(self):
        self.closed = True


real_caps_connect = web._capsman_connect
real_wifi_connect = web._wifi_connect
opened = []
apis = []
wifi_apis = []


def caps_connect(cfg):
    name = getattr(cfg, "name", "")
    opened.append(name)
    api = FakeApi(copy.deepcopy(ROUTER1 if name == "R1" else ROUTER2))
    apis.append(api)
    return api


def wifi_connect(cfg):
    api = FakeApi(copy.deepcopy(HOTSPOT_STATE))
    wifi_apis.append(api)
    return api


web._capsman_connect = caps_connect
web._wifi_connect = wifi_connect

srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
    mdb, sfile, auth, web.SessionManager(), secure_cookies=False,
    devices_db=ddb, defaults={}, push_log_db=pdb, admin_2fa=False,
    rate_limit=False,
    smtp_cfg=SmtpConfig(host="smtp.test", from_addr="noc@test.test")))
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def opener(no_redirect=False):
    handlers = [urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
    if no_redirect:
        handlers.append(NoRedirect())
    return urllib.request.build_opener(*handlers)


def req(op, path, data=None, headers=None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    try:
        r = op.open(urllib.request.Request(BASE + path, data=body,
                                           headers=headers or {}), timeout=15)
        return r.status, r.read().decode("utf-8", "replace"), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), e.headers


def login(email, no_redirect=False):
    o = opener(no_redirect)
    req(o, "/login", {"email": email, "password": "secret123"})
    return o


def csrf_of(page):
    m = re.search(r'name="csrf" value="([^"]+)"', page)
    return m.group(1) if m else ""


try:
    anon = opener()
    owner = login("owner@alpha.test")
    member = login("member@alpha.test")
    beta_owner = login("owner@beta.test")
    owner_nr = login("owner@alpha.test", no_redirect=True)
    member_nr = login("member@alpha.test", no_redirect=True)
    beta_nr = login("owner@beta.test", no_redirect=True)

    st, page, headers = req(owner_nr, "/capsman?device=R1")
    check("the old /capsman link is now a 302 into R1's tab",
          st == 302 and headers.get("Location") == "/device?name=R1&tab=capsman")
    st, page, headers = req(owner_nr, "/guest-wifi?device=R1")
    check("the old /guest-wifi link is now a 302 into R1's tab",
          st == 302 and headers.get("Location") ==
          "/device?name=R1&tab=guest-wifi")
    st, page, headers = req(owner_nr, "/capsman")
    check("a legacy link without a device goes to the dashboard",
          st == 302 and headers.get("Location") == "/dashboard")
    st, page, headers = req(member_nr, "/capsman?device=R1")
    check("an allocated member's legacy link still lands on R1",
          st == 302 and headers.get("Location") == "/device?name=R1&tab=capsman")
    st, page, headers = req(member_nr, "/capsman?device=R2")
    check("a member's legacy link to an unallocated router lands safely",
          st == 302 and headers.get("Location") == "/dashboard")
    st, page, headers = req(beta_nr, "/guest-wifi?device=R1")
    check("another company's legacy link cannot reach Alpha's router",
          st == 302 and headers.get("Location") == "/dashboard")

    st, r1_guest, _ = req(owner, "/device?name=R1&tab=guest-wifi")
    token = csrf_of(r1_guest)
    check("the owner opens R1's guest tab with a real CSRF token",
          st == 200 and bool(token) and "Guest Wi-Fi" in r1_guest
          and "Portal status" in r1_guest
          and 'action="/device/guest-wifi/save"' in r1_guest)
    st, r2_guest, _ = req(owner, "/device?name=R2&tab=guest-wifi")
    check("R2's guest tab exists and starts empty",
          st == 200 and "Guest Wi-Fi" in r2_guest and "alpha-guest" not in r2_guest)

    st, saved, _ = req(owner, "/device/guest-wifi/save", {
        "csrf": token, "device": "R1", "slug": "alpha-guest",
        "brand_name": "Alpha Guest", "headline": "Welcome, guests!",
        "guest_password": "welcome2026", "hotspot_iface": "vlan-guest",
        "down_mbps": "10", "up_mbps": "5", "require_name": "1",
        "require_email": "1", "show_marketing_optin": "1", "enabled": "1"})
    portal = gw.get_portal(alpha, exact_device=True, device="R1")
    check("saving a portal on R1 is scoped to R1 and sealed at rest",
          st == 200 and "Portal saved" in saved and portal is not None
          and portal["org_id"] == alpha and portal["device"] == "R1"
          and portal["guest_password"] == "welcome2026"
          and gw.get_portal(alpha, exact_device=True, device="R2") is None)
    st, r1_guest, _ = req(owner, "/device?name=R1&tab=guest-wifi")
    st, r2_guest, _ = req(owner, "/device?name=R2&tab=guest-wifi")
    check("the saved portal shows on R1's tab only",
          "alpha-guest" in r1_guest and "Live" in r1_guest
          and "alpha-guest" not in r2_guest and "Off" in r2_guest)

    st, _, _ = req(owner, "/device/guest-wifi/save", {
        "csrf": token, "device": "R1", "id": portal["id"],
        "slug": "alpha-guest", "brand_name": "Alpha Guest"})
    off = gw.get_portal(alpha, exact_device=True, device="R1")
    check("unchecked portal boxes really turn those features off",
          st == 200 and off["require_name"] == 0 and off["require_email"] == 0
          and off["show_marketing_optin"] == 0 and off["enabled"] == 0)
    st, _, _ = req(owner, "/device/guest-wifi/save", {
        "csrf": token, "device": "R1", "id": portal["id"],
        "slug": "alpha-guest", "brand_name": "Alpha Guest",
        "require_name": "1", "require_email": "1",
        "show_marketing_optin": "1", "enabled": "1"})
    check("the portal can be switched back on again",
          gw.get_portal(alpha, exact_device=True, device="R1")["enabled"] == 1)

    st, splash, _ = req(anon, "/portal/alpha-guest")
    check("a guest opens the branded portal without a dashboard session",
          st == 200 and "Alpha Guest" in splash and "Connect to Wi-Fi" in splash)
    st, legacy_splash, _ = req(anon, "/guest/alpha-guest")
    check("the backend's /guest URL still reaches the same portal",
          st == 200 and "Alpha Guest" in legacy_splash)
    st, connected, _ = req(anon, "/portal/alpha-guest/connect", {
        "name": "Jane Doe", "email": " Jane@Example.test ",
        "terms": "1", "marketing_optin": "1",
        "link-login-only": "http://10.0.0.2/cgi-bin/hotspot/login?dst=1",
        "link-orig": "http://example.test/welcome",
        "mac": "aa:bb:cc:dd:ee:ff", "ip": "10.9.0.4"})
    leads = gw.list_leads(alpha, device="R1")
    check("a public POST records a lead against the portal's router",
          st == 200 and ("Connecting" in connected or "connected" in connected)
          and len(leads) == 1 and leads[0]["device"] == "R1"
          and leads[0]["email"] == "jane@example.test"
          and leads[0]["marketing_optin"] == 1)
    st, poisoned, _ = req(anon, "/portal/alpha-guest/connect", {
        "name": "Mallory", "email": "mallory@example.test", "terms": "1",
        "link-login-only": "https://attacker.test/login"})
    check("a forged hotspot login host is refused before a lead is stored",
          st == 400 and "not trusted" in poisoned.lower()
          and len(gw.list_leads(alpha, device="R1")) == 1)
    st, bad, _ = req(anon, "/portal/alpha-guest/connect", {
        "name": "Bad Email", "email": "not-an-email", "terms": "1"})
    check("a bad submission is refused without storing a lead",
          st == 400 and "valid email" in bad
          and len(gw.list_leads(alpha, device="R1")) == 1)
    st, no_terms, _ = req(anon, "/portal/alpha-guest/connect", {
        "name": "No Terms", "email": "no@example.test"})
    check("the guest must accept the terms before we keep their details",
          st == 400 and "terms" in no_terms.lower()
          and len(gw.list_leads(alpha, device="R1")) == 1)
    st, legacy_conn, _ = req(anon, "/guest/alpha-guest/connect", {
        "name": "Legacy Guest", "email": "legacy@example.test", "terms": "1",
        "link-login-only": "http://10.0.0.2/cgi-bin/hotspot/login"})
    check("the rendered /guest form action reaches the same public route",
          st == 200 and "Connecting" in legacy_conn
          and len(gw.list_leads(alpha, device="R1")) == 2)
    gw.upsert_portal(alpha, {"slug": "off-guest", "brand_name": "Off",
                             "enabled": 0})
    check("disabled and unknown portals do not render a splash page",
          req(anon, "/portal/off-guest")[0] == 404
          and req(anon, "/portal/does-not-exist")[0] == 404)

    st, r1_search, _ = req(owner, "/device?name=R1&tab=guest-wifi&search=Jane")
    st2, r2_find, _ = req(owner, "/device?name=R2&tab=guest-wifi&search=Jane")
    check("lead search, KPIs and CSV belong to R1 alone",
          st == 200 and 'name="search" value="Jane"' in r1_search
          and "Jane Doe" in r1_search and "Leads captured" in r1_search
          and "jane@example.test" not in r2_find)
    st, r1_csv, h = req(
        owner, f"/device/guest-wifi/leads.csv?name=R1&portal_id={portal['id']}")
    st2, r2_csv, h2 = req(owner, "/device/guest-wifi/leads.csv?name=R2")
    check("R1 exports its leads and R2 exports nothing",
          st == 200 and "text/csv" in h.get("Content-Type", "")
          and "attachment" in h.get("Content-Disposition", "")
          and "Jane Doe" in r1_csv and "jane@example.test" in r1_csv
          and st2 == 200 and "Jane Doe" not in r2_csv
          and "jane@example.test" not in r2_csv and "R2" not in r2_csv)

    st, _, _ = req(owner, "/device/guest-wifi/save", {
        "csrf": token, "device": "R2", "slug": "r2-guest",
        "brand_name": "R2 Guest", "headline": "R2", "enabled": "1"})
    r2_portal = gw.get_portal(alpha, exact_device=True, device="R2")
    gw.record_lead(r2_portal, name="R2 Only", email="r2@example.test",
                   client_mac="aa:bb:cc:dd:ee:01")
    mpage = req(member, "/device?name=R1&tab=guest-wifi")[1]
    mtok = csrf_of(mpage)
    st, hijack, _ = req(member, "/device/guest-wifi/save", {
        "csrf": mtok, "device": "R1", "slug": "r2-guest",
        "brand_name": "Stolen", "enabled": "1"})
    moved = gw.get_portal(alpha, portal_id=r2_portal["id"])
    check("a router cannot claim another router's portal slug or its leads",
          st == 200 and "another router" in hijack.lower()
          and moved is not None and moved["device"] == "R2"
          and moved["brand_name"] == "R2 Guest"
          and gw.get_portal(alpha, exact_device=True, device="R1")["slug"]
          != "r2-guest"
          and any(x["email"] == "r2@example.test" and x["device"] == "R2"
                  for x in gw.list_leads(alpha, device="R2"))
          and not any(x["device"] == "R1"
                      for x in gw.list_leads(alpha, portal_id=r2_portal["id"])))
    st, bad_csv, _ = req(
        owner, f"/device/guest-wifi/leads.csv?name=R1&portal_id={r2_portal['id']}")
    check("a CSV portal id from another router is refused",
          st == 403 and "R2 Only" not in bad_csv)

    st, r2_guest_beta, _ = req(beta_owner, "/device?name=R1&tab=guest-wifi")
    st2, beta_csv, _ = req(
        beta_owner, f"/device/guest-wifi/leads.csv?name=R1&portal_id={portal['id']}")
    check("a view-only share cannot open Alpha's Wi-Fi tab or export its leads",
          st == 403 and st2 == 403 and "Jane Doe" not in beta_csv)

    st, r1_caps, _ = req(owner, "/device?name=R1&tab=capsman")
    check("the owner opens R1's Wi-Fi tab with its own controls",
          st == 200 and 'action="/device/capsman/controller"' in r1_caps
          and "Sync to router" in r1_caps and "<select name=\"device\">" not in r1_caps)

    st, ctrl_body, _ = req(owner, "/device/capsman/controller", {
        "csrf": token, "device": "R1", "driver": "wifi", "enabled": "1"})
    check("R1's controller is saved on R1, with its live fleet still shown",
          st == 200 and "Controller saved" in ctrl_body
          and "AP-One" in ctrl_body and "11:22:33:44:55:66" in ctrl_body
          and caps.get_controller(alpha, "R1")["driver"] == "wifi"
          and caps.get_controller(alpha, "R2") is None)
    st, _, _ = req(owner, "/device/capsman/ssid-save", {
        "csrf": token, "device": "R1", "name": "staff", "ssid": "Alpha Staff",
        "purpose": "staff", "vlan_id": "22", "security_mode": "wpa2-psk",
        "passphrase": "longenough", "client_isolation": "1", "enabled": "1"})
    st, _, _ = req(owner, "/device/capsman/ssid-save", {
        "csrf": token, "device": "R1", "name": "iot", "ssid": "Alpha IoT",
        "purpose": "iot", "vlan_id": "33", "security_mode": "wpa2-psk",
        "passphrase": "longenough", "enabled": "1"})
    check("several SSIDs can be added to R1 without colliding",
          sorted(s["name"] for s in caps.list_ssids(alpha, device="R1"))
          == ["iot", "staff"]
          and caps.list_ssids(alpha, device="R2") == [])
    st, r1_caps, _ = req(owner, "/device?name=R1&tab=capsman")
    st2, r2_caps, _ = req(owner, "/device?name=R2&tab=capsman")
    check("R1's SSIDs appear only on R1's Wi-Fi tab",
          "Alpha Staff" in r1_caps and "Alpha IoT" in r1_caps
          and "Alpha Staff" not in r2_caps and "Alpha IoT" not in r2_caps)
    st, _, _ = req(owner, "/device/capsman/controller", {
        "csrf": token, "device": "R2", "driver": "wifi", "enabled": "1"})
    st, _, _ = req(owner, "/device/capsman/ssid-save", {
        "csrf": token, "device": "R2", "name": "staff", "ssid": "R2 Staff",
        "purpose": "staff", "security_mode": "wpa2-psk",
        "passphrase": "longenough", "enabled": "1"})
    check("R2 independently holds its own controller and staff SSID",
          caps.get_controller(alpha, "R2") is not None
          and [s["ssid"] for s in caps.list_ssids(alpha, device="R2")]
          == ["R2 Staff"])

    staff = caps.list_ssids(alpha, device="R1")[0]
    st, page, _ = req(owner, "/device/capsman/ssid-save", {
        "csrf": token, "device": "R2", "id": staff["id"], "name": "staff",
        "ssid": "Stolen", "purpose": "staff", "security_mode": "wpa2-psk"})
    check("a form posted as R2 cannot take over R1's SSID",
          st == 200 and "this device" in page.lower()
          and [s["ssid"] for s in caps.list_ssids(alpha, device="R1")]
          == ["Alpha Staff", "Alpha IoT"])
    st, page, _ = req(owner, "/device/capsman/ssid-delete", {
        "csrf": token, "device": "R2", "id": staff["id"]})
    check("a form posted as R2 cannot delete R1's SSID",
          caps.get_controller(alpha, "R1") is not None
          and len(caps.list_ssids(alpha, device="R1")) == 2)
    st, _, _ = req(owner, "/device/capsman/ssid-save", {
        "csrf": token, "device": "R1", "id": staff["id"], "name": "staff",
        "ssid": "Alpha Staff", "purpose": "staff", "vlan_id": "22",
        "security_mode": "wpa2-psk", "passphrase": "longenough"})
    check("unchecked SSID boxes are saved as off, not defaulted back on",
          caps.list_ssids(alpha, device="R1")[0]["enabled"] == 0)
    st, _, _ = req(owner, "/device/capsman/ssid-save", {
        "csrf": token, "device": "R1", "id": staff["id"], "name": "staff",
        "ssid": "Alpha Staff", "purpose": "staff", "vlan_id": "22",
        "security_mode": "wpa2-psk", "passphrase": "longenough",
        "enabled": "1"})
    temp = caps.upsert_ssid(alpha, {"name": "temp", "ssid": "Temp",
                                    "purpose": "guest", "security_mode": "open"},
                            device="R1")
    st, page, _ = req(owner, "/device/capsman/ssid-delete", {
        "csrf": token, "device": "R1", "id": temp["id"]})
    check("an unwanted SSID can be deleted from its own device",
          st == 200 and "SSID removed" in page
          and "temp" not in [s["name"] for s in
                             caps.list_ssids(alpha, device="R1")])

    st, _, _ = req(owner, "/device/capsman/controller", {
        "csrf": token, "device": "R1", "driver": "wifi"})
    check("an unchecked controller box really pauses R1",
          caps.get_controller(alpha, "R1")["enabled"] == 0)
    st, _, _ = req(owner, "/device/capsman/controller", {
        "csrf": token, "device": "R1", "driver": "wifi", "enabled": "1"})

    st, page, _ = req(owner, "/device/capsman/client-block", {
        "csrf": token, "device": "R1", "mac": "11:22:33:44:55:66",
        "reason": "test"})
    check("a live client is blocked on R1 and lands in R1's ACL only",
          st == 200 and "Client blocked" in page
          and [b["mac"] for b in caps.list_blocked_macs(alpha, device="R1")]
          == ["11:22:33:44:55:66"]
          and caps.list_blocked_macs(alpha, device="R2") == [])

    opened.clear()
    apis.clear()
    st, page, _ = req(owner, "/device/capsman/sync", {
        "csrf": token, "device": "R1"})
    check("single-router sync opens R1 only and records its status there",
          st == 200 and opened and set(opened) == {"R1"}
          and "AP-One" in page
          and caps.get_controller(alpha, "R1")["last_sync_status"] in
          ("ok", "unchanged")
          and not caps.get_controller(alpha, "R2")["last_sync_status"])
    # The first API is the sync itself; the second only fills the result's
    # live panels. Assertions below are about what was pushed, not re-read.
    sync_api = apis[0] if apis else None
    executed = str([op.params for op in (sync_api.executed if sync_api else [])])
    final_cfg = str(sync_api.state.get(W_CFG, [])) if sync_api else ""
    check("R1's sync publishes R1's SSIDs and blocked MACs, not R2's",
          "mm-dp-staff" in executed and "mm-dp-iot" in executed
          and "Alpha IoT" in executed and "11:22:33:44:55:66" in executed
          and "Alpha Staff" in final_cfg
          and "R2 Staff" not in executed and "R2 Staff" not in final_cfg)

    def boom(cfg):
        raise PushError("<script>evil()</script>")

    web._capsman_connect = boom
    st, page, _ = req(owner, "/device/capsman/sync", {
        "csrf": token, "device": "R1"})
    check("a failed single-router sync records an error and escapes raw text",
          st == 200 and "&lt;script&gt;evil()&lt;/script&gt;" in page
          and "<script>evil()" not in page
          and caps.get_controller(alpha, "R1")["last_sync_status"] == "error")
    web._capsman_connect = caps_connect

    st, page, _ = req(owner, "/device/capsman/adopt", {
        "csrf": token, "device": "R1", "ap_mac": "AA:BB:CC:DD:EE:01",
        "ap_name": "AP-One"})
    check("a pending AP can be adopted from R1's tab",
          st == 200 and "AP adopted" in page and "AP-One" in page)
    st, page, _ = req(owner, "/device/capsman/client-disconnect", {
        "csrf": token, "device": "R1", "client_id": "*8",
        "mac": "11:22:33:44:55:66"})
    check("a client can be disconnected from R1's tab",
          st == 200 and "Client disconnected" in page
          and not [r for r in apis[-1].state[W_REG]
                   if r.get(".id") == "*8"])
    st, page, _ = req(owner, "/device/capsman/client-unblock", {
        "csrf": token, "device": "R1", "mac": "11:22:33:44:55:66"})
    check("the same MAC can be unblocked on R1 again",
          st == 200 and "Client unblocked" in page
          and caps.list_blocked_macs(alpha, device="R1") == [])

    class FailingBlockApi(FakeApi):
        def execute(self, op):
            if tuple(op.path) == W_ACL:
                raise PushError("block refused")
            return super().execute(op)

    web._capsman_connect = lambda cfg: FailingBlockApi(
        copy.deepcopy(ROUTER1))
    st, page, _ = req(owner, "/device/capsman/client-block", {
        "csrf": token, "device": "R1", "mac": "22:22:22:22:22:22",
        "reason": "fail"})
    check("a failed router block is rolled back out of R1's local ACL",
          st == 200 and "block refused" in page
          and "22:22:22:22:22:22" not in [
              b["mac"] for b in caps.list_blocked_macs(alpha, device="R1")])
    web._capsman_connect = caps_connect

    st, r1_live, _ = req(owner, "/device?name=R1&tab=capsman")
    st2, r2_live, _ = req(owner, "/device?name=R2&tab=capsman")
    check("live APs and clients are read from one router at a time",
          st == 200 and "AP-One" in r1_live
          and "11:22:33:44:55:66" in r1_live and "-55" in r1_live
          and "AP-One" not in r2_live)

    st, page, _ = req(owner, "/device/guest-wifi/push", {
        "csrf": token, "portal_id": portal["id"], "device": "R1"})
    check("Push provisions R1's hotspot through the write engine",
          st == 200 and "Hotspot provisioned" in page
          and any("mm-guest-alpha-guest" in str(row)
                  for rows in wifi_apis[-1].state.values() for row in rows))

    def offline(cfg):
        raise DeviceError("Connection failed: router offline")

    web._wifi_connect = offline
    st, page, _ = req(owner, "/device/guest-wifi/push", {
        "csrf": token, "portal_id": portal["id"], "device": "R1"})
    check("an offline router during hotspot push shows an error, not a 500",
          st == 200 and "router offline" in page)
    web._wifi_connect = wifi_connect

    activity = AuditLog(pdb).recent(device="R1")
    check("device Wi-Fi writes land in the shared audit log",
          any(x["feature"] == "guestwifi" and x["mode"] == "apply"
              for x in activity)
          and any(x["feature"] == "capsman" and x["mode"] == "apply"
                  for x in activity)
          and any("adopt" in x["summary"].lower() for x in activity)
          and any("disconnect" in x["summary"].lower() for x in activity)
          and any("block" in x["summary"].lower() for x in activity))
    check("the legacy top-level POST endpoints are gone",
          req(owner, "/guest-wifi/save", {"csrf": token, "slug": "legacy"})[0]
          == 404
          and req(owner, "/capsman/controller", {
              "csrf": token, "device": "R1"})[0] == 404)

    print("Permissions: allocation, companies, shares and CSRF")

    st, member_r1_guest, _ = req(member, "/device?name=R1&tab=guest-wifi")
    st2, member_r1_caps, _ = req(member, "/device?name=R1&tab=capsman")
    mtoken = csrf_of(member_r1_guest)
    check("a member allocated R1 can open and manage both of R1's tabs",
          st == 200 and st2 == 200 and bool(mtoken)
          and 'action="/device/guest-wifi/save"' in member_r1_guest
          and 'action="/device/capsman/sync"' in member_r1_caps)
    check("that member cannot open R2's tabs or export R2's leads",
          req(member, "/device?name=R2&tab=guest-wifi")[0] == 403
          and req(member, "/device?name=R2&tab=capsman")[0] == 403
          and req(member, "/device/guest-wifi/leads.csv?name=R2")[0] == 403)
    wifi_posts = {
        "/device/guest-wifi/save": {"device": "R2", "slug": "nope"},
        "/device/guest-wifi/delete": {"device": "R2", "id": portal["id"]},
        "/device/guest-wifi/push": {"device": "R2", "portal_id": portal["id"]},
        "/device/capsman/controller": {"device": "R2"},
        "/device/capsman/ssid-save": {"device": "R2", "name": "nope"},
        "/device/capsman/ssid-delete": {"device": "R2", "id": staff["id"]},
        "/device/capsman/sync": {"device": "R2"},
        "/device/capsman/adopt": {"device": "R2", "ap_mac": "AA:BB:CC:DD:EE:01"},
        "/device/capsman/client-disconnect": {"device": "R2", "client_id": "*8"},
        "/device/capsman/client-block": {"device": "R2", "mac": "33:33:33:33:33:33"},
        "/device/capsman/client-unblock": {"device": "R2", "mac": "11:22:33:44:55:66"},
    }
    denied = [req(member, path, {**data, "csrf": mtoken})[0]
              for path, data in wifi_posts.items()]
    check("all eleven Wi-Fi write routes refuse an unallocated router",
          all(code == 403 for code in denied))
    st, member_csv, _ = req(member, "/device/guest-wifi/leads.csv?name=R1")
    check("the allocated member can still export R1's leads",
          st == 200 and "Jane Doe" in member_csv)

    check("another company gets 403/404 on Alpha's device tabs and CSV",
          req(beta_owner, "/device?name=R1&tab=guest-wifi")[0] in (403, 404)
          and req(beta_owner, "/device?name=R1&tab=capsman")[0] in (403, 404)
          and req(beta_owner, "/device/guest-wifi/leads.csv?name=R1")[0]
          in (403, 404))
    bpage = req(beta_owner, "/device?name=B1&tab=guest-wifi")[1]
    btoken = csrf_of(bpage)
    st, b_save, _ = req(beta_owner, "/device/guest-wifi/save", {
        "csrf": btoken, "device": "B1", "id": portal["id"],
        "slug": "beta-guest", "brand_name": "Beta"})
    check("Beta cannot edit, delete or export an Alpha portal by id",
          "does not belong" in b_save.lower()
          and gw.get_portal_by_slug("beta-guest") is None
          and gw.get_portal(alpha, exact_device=True, device="R1") is not None
          and "Jane Doe" not in req(
              beta_owner, "/device/guest-wifi/leads.csv?name=B1")[1])
    st, b_caps, _ = req(beta_owner, "/device?name=B1&tab=capsman")
    btoken = csrf_of(b_caps) or btoken
    req(beta_owner, "/device/capsman/client-block", {
        "csrf": btoken, "device": "R1", "mac": "44:44:44:44:44:44"})
    check("Beta cannot block a MAC on Alpha's router",
          "44:44:44:44:44:44" not in [
              b["mac"] for b in caps.list_blocked_macs(alpha, device="R1")])

    no_csrf = [req(owner, path, data)[0] for path, data in wifi_posts.items()]
    check("every Wi-Fi write route enforces CSRF before touching a store",
          all(code == 400 for code in no_csrf))

    gw.upsert_portal(alpha, {"slug": "ratelimit-guest", "brand_name": "Rate",
                             "enabled": 1})
    codes = [req(anon, "/portal/ratelimit-guest/connect", {
        "name": f"Rate {i}", "email": f"rate{i}@example.test",
        "terms": "1"})[0] for i in range(6)]
    check("public portal posts are still rate limited per guest portal",
          codes[-1] == 429 and all(code in (200, 400) for code in codes[:-1]))
    check("a forwarded guest gets their own rate-limit bucket",
          req(anon, "/portal/ratelimit-guest/connect", {
              "name": "Forwarded Guest", "email": "forwarded@example.test",
              "terms": "1"}, headers={"X-Real-IP": "198.51.100.77"})[0] == 200)
finally:
    web._capsman_connect = real_caps_connect
    web._wifi_connect = real_wifi_connect
    srv.shutdown()
    srv.server_close()
    gw.close()
    caps.close()
    auth.close()

print()
if FAILS:
    print(f"FAILED: {len(FAILS)}: {', '.join(FAILS)}")
    sys.exit(1)
print("ALL WEB WIFI TESTS PASSED")
