"""Per-org Telegram alerts: storage, the connect-by-link flow, manual chat
ids, test send, and routing of offline / back-online / WAN-switch alerts.

The platform bot token is never stored on the org, never rendered, and never
logged. A Telegram failure does not stop the org's email alert.

Run:  python tests/org_telegram_test.py
"""
from __future__ import annotations

import http.cookiejar
import time
import json
import logging
import os
import sys
import tempfile
import threading
import types
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import web  # noqa: E402
from mikromon.alert import Alert, Severity  # noqa: E402
from mikromon.auth import AuthStore  # noqa: E402
from mikromon.config import DEFAULT_THRESHOLDS, SmtpConfig  # noqa: E402
from mikromon.devices_store import DevicesStore  # noqa: E402
from mikromon.guide_tabs import TABS  # noqa: E402
from mikromon.metrics import MetricsStore  # noqa: E402
from mikromon.notify import build_notifiers  # noqa: E402
from mikromon.notify.org_email import OrgEmailNotifier  # noqa: E402
from mikromon.notify.org_telegram import (OrgTelegramNotifier,  # noqa: E402
                                          send_org_test)
from mikromon.notify.telegram import (TelegramNotifier,  # noqa: E402
                                      effective_telegram, platform_bot_token)
from mikromon.notify.telegram_prefs import default_prefs  # noqa: E402
from mikromon.web import _render_device_provision  # noqa: E402
from mikromon.web_auth import _render_guide  # noqa: E402
from mikromon.web_org_telegram import (check_connection, deep_link,  # noqa: E402
                                      new_connect_code, save_from_form,
                                      settings_box)
import mikromon.notify.org_email as org_email  # noqa: E402
import mikromon.web_org_telegram as org_tg  # noqa: E402

failures = []
TOKEN = "111:SECRETTOKEN"


def check(name, ok):
    print(("PASS: " if ok else "FAIL: ") + name)
    if not ok:
        failures.append(name)


class Grab(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.msgs = []

    def emit(self, record):
        self.msgs.append(record.getMessage())


grab = Grab()
logging.getLogger("mikromon").addHandler(grab)
logging.getLogger("mikromon").setLevel(logging.DEBUG)


def ns(payload: dict):
    raw = json.dumps(payload).encode()
    return types.SimpleNamespace(read=lambda: raw)


class Api:
    """Stand-in for urllib that answers getMe / getUpdates / sendMessage."""

    def __init__(self, updates=None, fail_send=False, fail_ack=False,
                 explode=False):
        self.updates = list(updates or [])
        self.fail_send = fail_send
        self.fail_ack = fail_ack
        self.explode = explode
        self.sent = []
        self.acks = []
        self.calls = []

    def __call__(self, req, timeout=10):
        self.calls.append(req.full_url)
        if self.explode:
            raise RuntimeError("down " + req.full_url)
        if req.full_url.endswith("/getMe"):
            return ns({"ok": True, "result": {"username": "EasyBot"}})
        if req.full_url.endswith("/getUpdates"):
            body = json.loads(req.data or b"{}")
            if "offset" in body:
                if self.fail_ack:
                    raise RuntimeError("ack " + req.full_url)
                self.acks.append(body["offset"])
                return ns({"ok": True, "result": []})
            return ns({"ok": True, "result": self.updates})
        if req.full_url.endswith("/sendMessage"):
            if self.fail_send:
                raise RuntimeError("send " + req.full_url)
            self.sent.append(json.loads(req.data))
            return ns({"ok": True})
        raise AssertionError("unexpected " + req.full_url)


def alert(device, key, title, recovery=False, sev=Severity.CRITICAL):
    return Alert(device=device, key=key, severity=sev, title=title,
                 cause="why", detail="what", recovery=recovery)


# ---------------------------------------------------------------------------
# storage
tmp = tempfile.mkdtemp()
adb = os.path.join(tmp, "auth.db")
wdb = os.path.join(tmp, "devices.db")
auth = AuthStore(adb)
org_a = auth.signup("a@org.test", "secret123", "Alpha")
org_b = auth.signup("b@org.test", "secret123", "Beta")

blank = auth.get_org_telegram(org_a)
check("a new org has Telegram off and no chats",
      blank == {"chat_ids": [], "enabled": False, "connect": None,
                "frequency": 0, "message_types": default_prefs()})

saved = auth.set_org_telegram(org_a, chat_ids=["42", "42", " 77 "],
                              enabled=False)
check("chat ids are trimmed and de-duplicated",
      saved["chat_ids"] == ["42", "77"] and saved["enabled"] is False)
raw = auth.db.execute("SELECT telegram FROM orgs WHERE id=?",
                      (org_a,)).fetchone()[0]
check("the org blob is sealed and holds neither the token nor the chat id",
      "enc1:" in raw and TOKEN not in raw and "77" not in raw)
check("it round-trips",
      auth.get_org_telegram(org_a)["chat_ids"] == ["42", "77"])
check("the other org is untouched",
      auth.get_org_telegram(org_b)["chat_ids"] == [])

code = new_connect_code(auth, org_a, now=1000)
kept = auth.set_org_telegram(org_a, enabled=True)
check("saving enabled leaves the connect code in place",
      kept["connect"]["code"] == code and kept["enabled"] is True
      and kept["chat_ids"] == ["42", "77"])
check("the code is pending only for that org",
      auth.pending_telegram_codes(1000) == {code: org_a})
cleared = auth.set_org_telegram(org_a, chat_ids=[], connect=None)
check("an empty list disconnects and drops the code",
      cleared["chat_ids"] == [] and cleared["connect"] is None)
check("an expired code is not pending",
      auth.pending_telegram_codes(1000 + 20 * 60) == {})

auth.set_setting("telegram", {"bot_token": TOKEN, "chat_ids": ["900"],
                              "enabled": True, "min_severity": "WARNING"})
check("the platform token is not copied onto the org",
      TOKEN not in json.dumps(auth.get_org_telegram(org_a)))

# ---------------------------------------------------------------------------
# deep link and check-connection
org_tg._username_cache.clear()
api = Api()
box = settings_box(auth, org_a, "csrf", opener=api)
check("with a bot but no link yet, the page offers to make one",
      "Get a Telegram link" in box and "t.me/" not in box
      and "tg_chat_ids" in box and 'name="tg_enabled"' in box
      and "checked" not in box.split('name="tg_enabled"')[0][-40:])
check("getMe ran once and the token is not in the html",
      len(api.calls) == 1 and api.calls[0].endswith("/getMe")
      and TOKEN not in box)

issued = time.time()
code = new_connect_code(auth, org_a, now=issued)
box = settings_box(auth, org_a, "csrf", opener=api)
link = deep_link("EasyBot", code)
check("the deep link is the bot plus the one-time code",
      link == f"https://t.me/EasyBot?start={code}" and link in box
      and "Check connection" in box)
check("the username was cached, so the page did not call Telegram again",
      len(api.calls) == 1)

api.updates = [{
    "update_id": 7,
    "message": {"text": "/start " + code, "chat": {"id": -100555}},
}]
ok, text = check_connection(auth, org_a, opener=api, now=issued + 1)
got = auth.get_org_telegram(org_a)
check("check connection saves the chat and turns alerts on",
      ok and got["chat_ids"] == ["-100555"] and got["enabled"] is True
      and got["connect"] is None and "-100555" in text)
check("the used update is acknowledged", api.acks == [8])
check("the same code cannot be claimed again",
      not check_connection(auth, org_b, opener=api, now=5002)[0]
      and auth.get_org_telegram(org_b)["chat_ids"] == [])

# a still-waiting org is not dropped when someone else checks first
code_b = new_connect_code(auth, org_b, now=6000)
code_a = new_connect_code(auth, org_a, now=6000)
api2 = Api(updates=[
    {"update_id": 5, "message": {"text": "/start " + code_b,
                                 "chat": {"id": 200}}},
    {"update_id": 7, "message": {"text": "hello", "chat": {"id": 1}}},
    {"update_id": 9, "message": {"text": "/start " + code_a,
                                 "chat": {"id": 100}}},
])
ok, _ = check_connection(auth, org_a, opener=api2, now=6001)
check("org A is connected from its own /start",
      ok and auth.get_org_telegram(org_a)["chat_ids"] == ["-100555", "100"])
check("org B's earlier /start was not acknowledged away",
      api2.acks == [] and code_b in auth.pending_telegram_codes(6001))
ok, _ = check_connection(auth, org_b, opener=api2, now=6002)
check("org B then connects to its own chat only",
      ok and auth.get_org_telegram(org_b)["chat_ids"] == ["200"])
check("once nobody is waiting, the queue is acknowledged",
      api2.acks == [10])

# ack failing still keeps the chat
code = new_connect_code(auth, org_a, now=7000)
api3 = Api(updates=[{"update_id": 3, "message": {
    "text": "/start " + code, "chat": {"id": 303}}}], fail_ack=True)
ok, _ = check_connection(auth, org_a, opener=api3, now=7001)
check("a failed acknowledge still saves the chat",
      ok and "303" in auth.get_org_telegram(org_a)["chat_ids"])

# expired, missing, and a Telegram error that must not reveal the token
auth.set_org_telegram(org_a, connect={"code": "old", "expires": 10})
ok, text = check_connection(auth, org_a, opener=api, now=100)
check("an expired link is refused and cleared",
      not ok and "expired" in text
      and auth.get_org_telegram(org_a)["connect"] is None)
auth.set_org_telegram(org_a, connect=None)
ok, text = check_connection(auth, org_a, opener=api, now=100)
check("check without a link asks for one", not ok and "Open the link" in text)

boom = Api(explode=True)
code = new_connect_code(auth, org_a, now=8000)
ok, text = check_connection(auth, org_a, opener=boom, now=8001)
check("a Telegram error is shown without the bot token",
      not ok and "Could not reach Telegram" in text and TOKEN not in text)
check("the token never appears in a log line",
      not any(TOKEN in m for m in grab.msgs))

# no platform bot
bare = AuthStore(os.path.join(tmp, "bare.db"))
bare_org = bare.signup("c@org.test", "secret123", "Gamma")
box = settings_box(bare, bare_org, "csrf")
check("without a platform bot the page says so and still offers manual entry",
      "not set up on this server" in box and "Platform admin" in box
      and "tg_chat_ids" in box and "Get a Telegram link" not in box)
ok, text = check_connection(bare, bare_org)
check("check connection without a bot explains that",
      not ok and "not set up" in text)

# ---------------------------------------------------------------------------
# manual chat ids and the test send
msg = save_from_form(auth, org_a, {"tg_chat_ids": "42, 43 44",
                                   "tg_enabled": "1"})
got = auth.get_org_telegram(org_a)
check("manual entry saves every chat id and enables",
      got["chat_ids"] == ["42", "43", "44"] and got["enabled"] is True
      and "saved" in msg)
box = settings_box(auth, org_a, "csrf", opener=api)
check("the saved ids are shown, escaped, and the switch is on",
      'value="42, 43, 44"' in box and 'name="tg_enabled" value="1" checked'
      in box)

api = Api()
ok, text = send_org_test(auth, org_a, opener=api)
check("the test goes to every saved chat and not to the platform chat",
      ok and "sent" in text
      and [m["chat_id"] for m in api.sent] == ["42", "43", "44"]
      and all("SECRETTOKEN" not in m["text"] for m in api.sent)
      and all(u.endswith("/sendMessage") for u in api.calls))
api = Api(fail_send=True)
ok, text = send_org_test(auth, org_a, opener=api)
check("a failed test reports the error without the token",
      not ok and "failed" in text.lower() and TOKEN not in text)

cleared_msg = save_from_form(auth, org_a, {"tg_chat_ids": ""})
ok, text = send_org_test(auth, org_a)
check("clearing the box disconnects, and the test says so",
      auth.get_org_telegram(org_a)["chat_ids"] == []
      and "disconnected" in cleared_msg.lower()
      and not ok and "no telegram chat" in text.lower())

# disabled platform channel: platform alerts stop, the org bot still works
auth.set_setting("telegram", {"bot_token": TOKEN, "chat_ids": ["900"],
                              "enabled": False})
check("platform alerts stay off when Platform admin disables them",
      effective_telegram(auth, None) is None)
check("the org flow still has the bot token",
      platform_bot_token(auth, None) == TOKEN)
auth.set_setting("telegram", {"bot_token": TOKEN, "chat_ids": ["900"],
                              "enabled": True, "min_severity": "WARNING"})

# ---------------------------------------------------------------------------
# routing: offline, back online, WAN switch, and isolation
auth.set_org_telegram(org_a, chat_ids=["42"], enabled=True)
auth.set_org_telegram(org_b, chat_ids=["77"], enabled=True)
ds = DevicesStore(wdb)
ds.upsert({"name": "R1", "host": "10.0.0.1"}, {}, org_id=org_a)
ds.upsert({"name": "R2", "host": "10.0.0.2"}, {}, org_id=org_b)
ds.close()

api = Api()
notes = OrgTelegramNotifier(adb, wdb, opener=api)
down = alert("R1", "reachability", "Device UNREACHABLE")
back = alert("R1", "reachability", "Device reachable again", recovery=True)
failover = alert("R2", "wan_failover",
                 'Primary WAN "fibre" is DOWN — running on backup "lte"',
                 sev=Severity.WARNING)
failback = alert("R2", "wan_failover",
                 "WAN restored — back on primary uplink fibre",
                 recovery=True, sev=Severity.WARNING)


def _texts(chat):
    return [m["text"] for m in api.sent if m["chat_id"] == chat]


notes.send([down])
check("offline goes only to the owning org",
      _texts("42") and "UNREACHABLE" in _texts("42")[0]
      and "Alpha" in _texts("42")[0] and not _texts("77"))
notes.send([back])
check("back online is delivered too, and reads as resolved",
      "reachable again" in _texts("42")[-1]
      and "RESOLVED" in _texts("42")[-1] and not _texts("77"))
notes.send([failover])
check("WAN failover goes only to the other org",
      _texts("77") and "backup" in _texts("77")[0] and "Beta" in _texts("77")[0]
      and not any("fibre" in t for t in _texts("42")))
notes.send([failback])
check("WAN failback is delivered to that org",
      "restored" in _texts("77")[-1].lower()
      and "RESOLVED" in _texts("77")[-1])

api.sent.clear()
notes.send([alert("R2", "internet_down", "All WAN links down"),
            alert("R2", "wan_link:lte", "Backup line lte is down",
                  sev=Severity.WARNING),
            alert("R1", "router_user:backdoor",
                  "New login 'backdoor' created on the router",
                  sev=Severity.WARNING)])
chats = {m["chat_id"] for m in api.sent}
check("internet-down, a WAN line, and a new login are routed to the owner",
      chats == {"42", "77"} and any("backdoor" in m["text"]
                                    and m["chat_id"] == "42"
                                    for m in api.sent))
api.sent.clear()
notes.send([alert("R1", "security:login", "Admin logged in",
                  sev=Severity.INFO)])
check("an ordinary security event is not telegraphed", api.sent == [])

api.sent.clear()
auth.set_org_telegram(org_a, enabled=False)
notes.send([down])
check("a disabled org is skipped", api.sent == [])
auth.set_org_telegram(org_a, enabled=True)

api.sent.clear()
notes.send([alert("Nobody", "reachability", "Device UNREACHABLE")])
check("a router with no org is not delivered", api.sent == [])

# a Telegram outage must not raise, must not log the token, and must not
# stop the email that carries the same alert
auth.set_alert_emails(org_a, ["it@alpha.test"])
api = Api(fail_send=True)
notes = OrgTelegramNotifier(adb, wdb, opener=api)
mailed = []
real_send = org_email._smtp_send
org_email._smtp_send = lambda cfg, msg: mailed.append(msg)
try:
    email = OrgEmailNotifier(
        SmtpConfig(host="smtp.example.test", port=587,
                   from_addr="alerts@example.test"), adb, wdb)
    raised = False
    for notifier in (email, notes):
        try:
            notifier.send([down])
        except Exception:  # noqa: BLE001
            raised = True
finally:
    org_email._smtp_send = real_send
check("a Telegram failure does not raise and the email still goes out",
      not raised and mailed and mailed[0]["To"])
check("the failure is logged without the bot token",
      any("failed" in m for m in grab.msgs)
      and not any(TOKEN in m for m in grab.msgs))

# platform channel is unchanged: its own chat still receives the alert
plat = Api()
TelegramNotifier(auth_db=adb, devices_db=wdb, opener=plat).send([down])
OrgTelegramNotifier(adb, wdb, opener=plat).send([down])
check("platform alerts still go to the platform chat",
      [m["chat_id"] for m in plat.sent] == ["900", "42"])

# wiring
cfg = types.SimpleNamespace(
    smtp=SmtpConfig(host="smtp.example.test", port=587, from_addr="a@b.c"),
    outbox_dir=None, telegram=None, auth_db=adb, devices_db=wdb,
    alert_log_db=None, billing=None)
built = build_notifiers(cfg)
check("the engine gets both the platform channel and the per-org channel",
      any(isinstance(n, TelegramNotifier) for n in built)
      and any(isinstance(n, OrgTelegramNotifier) for n in built))

# suspended companies are quiet, same as email
from mikromon.billing import BillingStore  # noqa: E402
bdb = os.path.join(tmp, "billing.db")
billed = BillingStore(bdb)
billed.set_plan(org_a, "d5")
billed.suspend(org_a)
quiet = Api()
OrgTelegramNotifier(adb, wdb, billing_db=bdb, opener=quiet).send([down])
check("a suspended org is not told on Telegram", quiet.sent == [])
billed.unsuspend(org_a)
OrgTelegramNotifier(adb, wdb, billing_db=bdb, opener=quiet).send([down])
check("...and is told again once the suspension lifts",
      [m["chat_id"] for m in quiet.sent] == ["42"])
billed.db.close()
auth.close()

# ---------------------------------------------------------------------------
# provision warning and the guide
WARN = ("The script sets the password in plain text — paste it, then clear "
        "your clipboard.")
page = _render_device_provision(
    "r1", {"username": "a", "role": "owner", "is_superadmin": True},
    {"host": "10.0.0.1"}, "csrf", script="SECRET-SCRIPT",
    creds={"user": "u", "pwd": "p"},
    fetch_url="https://srv.example/provision/s/T.rsc")
check("the provision page no longer warns about a plain-text password",
      WARN not in page and "plain text" not in page)
check("the one-line command is still there",
      "/tool fetch url=" in page and "SECRET-SCRIPT" in page)
page = _render_device_provision(
    "r1", {"username": "a", "role": "owner", "is_superadmin": True},
    {"host": "10.0.0.1"}, "csrf", script="SECRET-SCRIPT",
    creds={"user": "u", "pwd": "p"})
check("the warning is gone from the full-script layout too", WARN not in page)

prov = next(t for t in TABS if t["slug"] == "provision")
check("the guide no longer says to copy the whole script",
      "Copy the whole thing" not in " ".join(prov["steps"])
      and "one-line" in " ".join(prov["steps"]))
guide = _render_guide({"username": "a", "role": "owner", "org_name": "Alpha",
                       "is_superadmin": False})
check("the guide page documents per-org Telegram alerts",
      "Copy the whole thing" not in guide and "Telegram" in guide
      and "Check connection" in guide and "chat id" in guide.lower()
      and "offline" in guide.lower())

# ---------------------------------------------------------------------------
# the Settings page, end to end
site = tempfile.mkdtemp()
P = {k: os.path.join(site, v) for k, v in (
    ("auth", "auth.db"), ("metrics", "metrics.db"), ("state", "state.json"),
    ("devices", "devices.db"))}
MetricsStore(P["metrics"]).close()
with open(P["state"], "w") as fh:
    fh.write("{}")
web_auth = AuthStore(P["auth"])
web_auth.signup("owner@alpha.test", "secret123", "Alpha")
web_auth.add_member(1, "member@alpha.test", "secret123")
org_tg._username_cache.clear()

srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
    P["metrics"], P["state"], web_auth, web.SessionManager(),
    secure_cookies=False, devices_db=P["devices"],
    defaults=dict(DEFAULT_THRESHOLDS), admin_2fa=False, telegram_cfg=None))
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()


def client():
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(op, path, data=None):
    body = urllib.parse.urlencode(data).encode() if data else None
    try:
        r = op.open(urllib.request.Request(BASE + path, data=body), timeout=15)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


owner = client()
live = {"updates": []}
real_urlopen = urllib.request.urlopen


def fake_urlopen(req, timeout=10):
    return Api(live["updates"])(req, timeout)


try:
    call(owner, "/login", {"email": "owner@alpha.test", "password": "secret123"})
    code, page = call(owner, "/account")
    check("before the bot is configured the owner sees the note",
          code == 200 and "not set up on this server" in page
          and "Telegram alerts" in page and TOKEN not in page)
    csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]

    web_auth.set_setting("telegram", {"bot_token": TOKEN, "chat_ids": ["900"],
                                     "enabled": True, "min_severity": "WARNING"})
    urllib.request.urlopen = fake_urlopen
    code, page = call(owner, "/account")
    check("once the bot exists the owner can ask for a link, and the token "
          "stays off the page",
          "Get a Telegram link" in page and TOKEN not in page
          and "EasyBot" in page)

    code, page = call(owner, "/account/telegram",
                      {"csrf": csrf, "action": "link"})
    connect = web_auth.get_org_telegram(1)["connect"]
    check("the link is minted and shown",
          connect and f"https://t.me/EasyBot?start={connect['code']}" in page
          and "Check connection" in page and TOKEN not in page)

    code, page = call(owner, "/account/telegram",
                      {"csrf": csrf, "action": "check"})
    check("checking before Start says there is no connection yet",
          "No connection yet" in page and TOKEN not in page)

    live["updates"] = [{"update_id": 4, "message": {
        "text": "/start " + connect["code"], "chat": {"id": 4242}}}]
    code, page = call(owner, "/account/telegram",
                      {"csrf": csrf, "action": "check"})
    saved = web_auth.get_org_telegram(1)
    check("checking after Start saves the chat and enables alerts",
          saved["chat_ids"] == ["4242"] and saved["enabled"] is True
          and saved["connect"] is None and "4242" in page
          and "Connected" in page and TOKEN not in page)

    code, page = call(owner, "/account/telegram", {
        "csrf": csrf, "action": "save", "tg_chat_ids": "4242, 88",
        "tg_enabled": "1"})
    check("manual chat ids are saved from the form",
          web_auth.get_org_telegram(1)["chat_ids"] == ["4242", "88"]
          and "saved" in page.lower() and TOKEN not in page)

    code, page = call(owner, "/account/telegram",
                      {"csrf": csrf, "action": "test"})
    check("the test button tells the owner it was sent, without the token",
          "test message sent" in page and TOKEN not in page)

    code, page = call(owner, "/account/telegram",
                      {"csrf": "nope", "action": "save", "tg_chat_ids": "1"})
    check("a bad csrf token changes nothing",
          code == 400
          and web_auth.get_org_telegram(1)["chat_ids"] == ["4242", "88"])

    code, page = call(owner, "/account/telegram",
                      {"csrf": csrf, "action": "save", "tg_chat_ids": ""})
    check("clearing the box disconnects from the page",
          web_auth.get_org_telegram(1)["chat_ids"] == []
          and "disconnected" in page.lower())

    member = client()
    call(member, "/login", {"email": "member@alpha.test",
                            "password": "secret123"})
    code, page = call(member, "/account")
    check("a member does not get the company Telegram settings",
          "tg_chat_ids" not in page and "Get a Telegram link" not in page)
    code, _ = call(member, "/account/telegram",
                   {"csrf": csrf, "action": "save", "tg_chat_ids": "5"})
    check("a member cannot save them either", code == 403)
finally:
    urllib.request.urlopen = real_urlopen
    srv.shutdown()

print()
if failures:
    print(f"{len(failures)} FAILED:")
    for f in failures:
        print(" -", f)
sys.exit(1 if failures else 0)
