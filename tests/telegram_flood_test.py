"""Telegram alert flood: our own API logins, old notifications, and frequency.

The live symptom was one "Admin login from 10.10.0.1" per site, every poll,
because the monitoring account's API session is outside the LAN and RouterOS
writes a new /log line for it each time. Old problems already stored before
startup, and lines already in the router's log, must not be logged or sent
again. Platform and per-company Telegram each have a frequency the operator
can switch with one click.

Run:  python tests/telegram_flood_test.py
"""
from __future__ import annotations

import http.cookiejar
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

from mikromon.alert import Alert, Severity  # noqa: E402
from mikromon.alert_log import AlertLog  # noqa: E402
from mikromon.auth import AuthStore  # noqa: E402
from mikromon.checks.security import SecurityCheck  # noqa: E402
from mikromon.config import DEFAULT_THRESHOLDS, AppConfig  # noqa: E402
from mikromon.engine import Engine  # noqa: E402
from mikromon.metrics import MetricsStore  # noqa: E402
from mikromon.notify.org_email import OrgEmailNotifier  # noqa: E402
from mikromon.notify.org_telegram import OrgTelegramNotifier  # noqa: E402
from mikromon.notify.telegram import TelegramNotifier  # noqa: E402
from mikromon.state import StateStore  # noqa: E402
from mikromon.web_org_telegram import save_frequency, settings_box  # noqa: E402
from mikromon.web_telegram import frequency_controls, save_from_form  # noqa: E402
from mikromon import web  # noqa: E402

failures = []
LABELS = ("Instant", "Every 5 min", "Every 15 min", "Every 30 min",
          "Hourly", "Every 6 hours", "Daily")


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


class Api:
    def __init__(self):
        self.sent = []

    def __call__(self, req, timeout=10):
        self.sent.append(json.loads(req.data))
        return types.SimpleNamespace(read=lambda: b'{"ok": true}')


def titles(events):
    return [e["title"] for e in events]


class Ctx:
    def __init__(self):
        self.events = []
        self.mem = {}

    def memory(self, ns):
        return self.mem.setdefault(ns, {})

    def event(self, key, sev, title, **kw):
        self.events.append({"key": key, "sev": sev, "title": title,
                            "detail": kw.get("detail", ""),
                            "cause": kw.get("cause", "")})


class Snap:
    def __init__(self, log=None, active=None):
        self.data = {}
        self.errors = {}
        if log is not None:
            self.data["log"] = log
        if active is not None:
            self.data["active"] = active

    def rows(self, key):
        return list(self.data.get(key) or [])


def line(when, message, topics="system,info,account"):
    return {"time": when, "topics": topics, "message": message}


DEV = types.SimpleNamespace(
    username="mkmonitor", push_username="mkm-1",
    lan_subnets=["192.168.88.0/24"])
OWN_API = "user mkmonitor logged in from 10.10.0.1 via api"
PUSH_API = "user mkm-1 logged in from 10.10.0.1 via api"
PUSH_SSL = "user mkm-1 logged in from 10.10.0.1 via api-ssl"


def wan(device, title, key="reachability"):
    return Alert(device=device, key=key, severity=Severity.CRITICAL,
                 title=title, cause="why", detail="what")


# ---------------------------------------------------------------------------
print("Own API logins are not admin-login or new-session alerts")

chk = SecurityCheck()
ctx = Ctx()
buf = [
    line("10:00:01", OWN_API),
    line("10:00:02", PUSH_API),
    line("10:00:03", "user admin logged in from 203.0.113.8 via winbox"),
]
chk.run(Snap(log=buf, active=[
    {"name": "mkmonitor", "address": "10.10.0.1", "via": "api"},
    {"name": "admin", "address": "203.0.113.8", "via": "winbox"},
]), DEV, ctx)
check("the first poll seeds the existing log and sessions, including a "
      "real admin session that was already open", ctx.events == [])

ctx.events = []
chk.run(Snap(log=buf, active=[
    {"name": "mkmonitor", "address": "10.10.0.1", "via": "api"},
    {"name": "admin", "address": "203.0.113.8", "via": "winbox"},
]), DEV, ctx)
check("the same lines and sessions on the next poll stay quiet",
      ctx.events == [])

ctx.events = []
later = buf + [
    line("10:01:00", OWN_API),
    line("10:01:01", PUSH_API),
    line("10:01:02", PUSH_SSL),
    line("10:01:03", "user mkm-2 logged in from 10.10.0.1 via api"),
    line("10:01:04", "user mkmonitor logged in from 8.8.8.8 via winbox"),
    line("10:01:05", "user admin logged in from 10.10.0.1 via api"),
    line("10:01:06", "user admin logged in from 192.168.88.50 via winbox"),
    line("10:01:07", "login failure for user mkmonitor from 10.10.0.1 via api",
         topics="system,error,account"),
]
chk.run(Snap(log=later, active=[
    {"name": "mkmonitor", "address": "10.10.0.1", "via": "api"},
    {"name": "mkm-1", "address": "10.10.0.1", "via": "api"},
    {"name": "admin", "address": "203.0.113.8", "via": "winbox"},
    {"name": "mkmonitor", "address": "8.8.8.8", "via": "winbox"},
    {"name": "admin", "address": "10.10.0.1", "via": "ssh"},
]), DEV, ctx)
got = titles(ctx.events)
check("a fresh monitoring or push API login is not an admin-login alert",
      not any(e["detail"] in (OWN_API, PUSH_API, PUSH_SSL) for e in ctx.events))
check("...and neither is the API session those logins open",
      not any("mkmonitor" in t and "via api" in t and t.startswith("New session")
              for t in got)
      and not any("mkm-1" in t and t.startswith("New session") for t in got))
check("a different user over the API is still an admin login",
      any(e["detail"].startswith("user mkm-2 ") for e in ctx.events)
      and any(e["detail"].startswith("user admin logged in from 10.10.0.1 via api")
              for e in ctx.events))
check("the monitoring user over Winbox, from outside the LAN, is still an alert",
      any("via winbox" in e["detail"] and "mkmonitor" in e["detail"]
          for e in ctx.events))
check("a failed API login of the monitoring user is still an alert",
      any(e["title"].startswith("Failed login") for e in ctx.events))
check("an admin SSH session from outside the LAN is a new session",
      any("via ssh" in t and "admin" in t for t in got))
check("an in-LAN admin login is recorded, quietly, as informational",
      any(e["sev"] == Severity.INFO and "192.168.88.50" in e["title"]
          for e in ctx.events))

# Five more polls of only our own API logins: the production flood.
ctx.events = []
rolling = list(later)
for n in range(5):
    rolling.append(line(f"10:0{n + 2}:00", OWN_API))
    rolling.append(line(f"10:0{n + 2}:01", PUSH_API))
    chk.run(Snap(log=rolling[-300:], active=[
        {"name": "mkmonitor", "address": "10.10.0.1", "via": "api"},
    ]), DEV, ctx)
check("repeated polling logins do not alert, one per site per poll",
      ctx.events == [])


print("\nOld log lines and sessions are not announced")

ctx = Ctx()
old = line("09:00:00", "user admin logged in from 203.0.113.9 via winbox")
mid = line("09:05:00", "user admin logged in from 198.51.100.8 via ssh")
chk.run(Snap(log=[old, mid]), DEV, ctx)
check("seeding a pre-existing buffer alerts nothing", ctx.events == [])
seen = ctx.memory("security")["log"]
seen.pop(0)  # the older line's signature falls out of the remembered list
fresh = line("09:10:00", "user admin logged in from 203.0.113.10 via winbox")
ctx.events = []
chk.run(Snap(log=[old, mid, fresh]), DEV, ctx)
check("a line still in the buffer whose signature was forgotten is not re-sent",
      not any("203.0.113.9" in e["title"] or "203.0.113.9" in e["detail"]
              for e in ctx.events))
check("a line that arrived after one we still remember is sent",
      any("203.0.113.10" in e["title"] for e in ctx.events))

ctx = Ctx()
ctx.mem["security"] = {"initialized": True, "log": ["deadbeefdeadbeef"]}
ctx.events = []
chk.run(Snap(log=[old, mid]), DEV, ctx)
check("a log buffer that continues nothing we remember is seeded, not sent",
      ctx.events == [])
ctx.events = []
chk.run(Snap(log=[old, mid, fresh]), DEV, ctx)
check("...and the next poll sends only what is newer than that baseline",
      [e["title"] for e in ctx.events] == ["Admin login from 203.0.113.10"])

mem = {"initialized": True}
ctx = Ctx()
chk._scan_sessions(Snap(active=[
    {"name": "admin", "address": "203.0.113.8", "via": "winbox"},
]), DEV, ctx, mem, False)
check("sessions with no stored list are a baseline, not new sessions",
      ctx.events == [])
ctx.events = []
chk._scan_sessions(Snap(active=[
    {"name": "admin", "address": "203.0.113.8", "via": "winbox"},
    {"name": "mkmonitor", "address": "10.10.0.1", "via": "api"},
    {"name": "eugene", "address": "198.51.100.4", "via": "winbox"},
]), DEV, ctx, mem, False)
check("after that baseline, only a session that actually appeared is sent",
      titles(ctx.events) == ["New session: user 'eugene' from 198.51.100.4 via winbox"])


print("\nStartup does not re-log or re-send problems that were already open")

tmp = tempfile.mkdtemp()


def engine_for(name, since, notifiers, devices):
    path = os.path.join(tmp, name + ".json")
    st = StateStore(path)
    st.condition(name, "reachability").update({
        "status": "problem", "since": since,
        "title": f"{name} was already down",
        "severity": int(Severity.CRITICAL)})
    st.save()
    cfg = AppConfig(state_file=path, defaults=dict(DEFAULT_THRESHOLDS),
                    devices=[], startup_grace_minutes=20)
    eng = Engine(cfg, notifiers=notifiers, devices=devices)
    clock = [1_000_000.0]
    eng.now_fn = lambda c=clock: c[0]
    eng._start_ts = clock[0]
    return eng, clock


alog = os.path.join(tmp, "alerts.db")
adb = os.path.join(tmp, "auth.db")
wdb = os.path.join(tmp, "devices.db")
AuthStore(adb).close()
email = OrgEmailNotifier(None, adb, wdb, alert_log_db=alog)
api = Api()
tg = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 0},
    opener=api)
eng, clock = engine_for(
    "OldSite", 50.0, [email, tg], [types.SimpleNamespace(name="OldSite")])
grab.msgs.clear()
clock[0] += 21 * 60
eng._maybe_resync_after_grace()
check("a problem already open at startup is not sent to Telegram",
      api.sent == [])
check("...and is not written to the alert log",
      AlertLog(alog).recent() == [])
check("...and is not logged as a new alert",
      not any(m.startswith("ALERT") for m in grab.msgs))

api2 = Api()
tg2 = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 0},
    opener=api2)
eng2, clock2 = engine_for(
    "Held", 50.0, [email, tg2], [types.SimpleNamespace(name="Held")])
# Went bad again during this run: a different incident, `since` moved.
eng2.state.condition("Held", "reachability")["since"] = clock2[0] + 30
eng2.state.condition("Fresh", "reachability").update({
    "status": "problem", "since": clock2[0] + 10,
    "title": "Fresh went down during grace",
    "severity": int(Severity.CRITICAL)})
clock2[0] += 21 * 60
grab.msgs.clear()
eng2._maybe_resync_after_grace()
sent_titles = [m["text"] for m in api2.sent]
check("a condition that becomes unhealthy during grace is sent when grace ends",
      any("Fresh went down during grace" in t for t in sent_titles))
check("a condition that clears and fails again during grace is sent too",
      any("Held was already down" in t for t in sent_titles))
logged = [r["title"] for r in AlertLog(alog).recent()]
check("those new conditions are logged; the untouched old one still is not",
      "Fresh went down during grace" in logged
      and "Held was already down" in logged
      and "OldSite was already down" not in logged)


print("\nTelegram frequency: store, batch, and do not replay")

auth = AuthStore(os.path.join(tmp, "freq-auth.db"))
org = auth.signup("owner@freq.test", "secret123", "FreqCo")
# An older row, sealed as plain JSON, with no frequency key.
auth.db.execute(
    "UPDATE orgs SET telegram = ? WHERE id = ?",
    (json.dumps({"chat_ids": ["5"], "enabled": True}), org))
auth.db.commit()
legacy = auth.get_org_telegram(org)
check("an existing org row with no frequency reads as Instant",
      legacy["frequency"] == 0 and legacy["chat_ids"] == ["5"]
      and legacy["enabled"] is True)
auth.set_org_telegram(org, frequency=900)
auth.set_org_telegram(org, enabled=False)
kept = auth.get_org_telegram(org)
check("saving other fields keeps the chosen frequency",
      kept["frequency"] == 900 and kept["enabled"] is False
      and kept["chat_ids"] == ["5"])
auth.set_org_telegram(org, frequency=42)
check("an unknown frequency is ignored",
      auth.get_org_telegram(org)["frequency"] == 900)
ok, msg = save_frequency(auth, org, {"frequency": "300"})
check("the company frequency endpoint stores Every 5 min",
      ok and "Every 5 min" in msg
      and auth.get_org_telegram(org)["frequency"] == 300
      and auth.get_org_telegram(org)["chat_ids"] == ["5"])
ok, msg = save_frequency(auth, org, {"frequency": "nope"})
check("a bad company frequency does not change what is stored",
      not ok and auth.get_org_telegram(org)["frequency"] == 300)

box = settings_box(auth, org, "csrf-token")
check("the company Telegram box lists every frequency and shows the active one",
      all(label in box for label in LABELS)
      and 'name="frequency" value="300" aria-pressed="true"' in box
      and 'name="frequency" value="0" aria-pressed="false"' in box
      and 'name="action" value="frequency"' in box
      and "How often" in box)

plat = frequency_controls(0, "csrf", "/superadmin/telegram")
check("the platform box shows Instant until a choice is saved",
      all(label in plat for label in LABELS)
      and 'name="frequency" value="0" aria-pressed="true"' in plat
      and 'name="set_frequency" value="1"' in plat)
said = save_from_form(auth, {"set_frequency": "1", "frequency": "3600"})
check("the platform frequency endpoint stores Hourly without a bot token",
      "Hourly" in said and auth.get_setting("telegram")["frequency"] == 3600)
save_from_form(auth, {"bot_token": "111:SECRET", "chat_ids": "42, 43",
                      "min_severity": "WARNING", "enabled": "1"})
saved = auth.get_setting("telegram")
check("saving the token keeps the frequency",
      saved["frequency"] == 3600 and saved["bot_token"] == "111:SECRET"
      and saved["chat_ids"] == ["42", "43"])
said = save_from_form(auth, {"set_frequency": "1", "frequency": "999"})
check("a bad platform frequency is refused and the token stays",
      "Choose one" in said and auth.get_setting("telegram")["frequency"] == 3600
      and auth.get_setting("telegram")["bot_token"] == "111:SECRET")

clock = [10_000.0]

def now():
    return clock[0]


f = Api()
note = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 900},
    opener=f, now_fn=now)
note.send([wan("A", "first")])
check("Every 15 min holds the first alert", f.sent == [])
clock[0] = 10_000 + 899
note.send([wan("A", "second")])
check("a second alert inside the window is held with it", f.sent == [])
note.send_test()
check("the test button sends immediately and does not include held alerts",
      len(f.sent) == 1 and "test" in f.sent[0]["text"]
      and "first" not in f.sent[0]["text"])
clock[0] = 10_000 + 900
note.flush()
body = f.sent[-1]["text"]
check("when the window elapses, one message carries both new alerts",
      len(f.sent) == 2 and "2 new alerts" in body
      and "first" in body and "second" in body)
note.flush()
check("that batch is not sent again", len(f.sent) == 2)
clock[0] = 10_000 + 900 + 900
note.send([wan("A", "third")])
check("the next window sends only what is still waiting",
      len(f.sent) == 3 and "third" in f.sent[-1]["text"]
      and "first" not in f.sent[-1]["text"]
      and "second" not in f.sent[-1]["text"])

# Turning Telegram off drops what was waiting. Turning it on does not dump it.
clock[0] += 1
note._fixed = {"bot_token": "", "chat_ids": []}
note.send([wan("A", "while off")])
note._fixed = {"bot_token": "111:TOKEN", "chat_ids": ["42"],
               "min_severity": Severity.WARNING, "frequency": 0}
before = len(f.sent)
note.flush()
check("alerts from before Telegram was enabled are not sent when it is",
      len(f.sent) == before)
note.send([wan("A", "after on")])
check("only an alert that arrives after it is enabled is sent",
      len(f.sent) == before + 1 and "after on" in f.sent[-1]["text"]
      and "while off" not in f.sent[-1]["text"])

# A restart is a new notifier: the in-memory queue is gone.
held = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 300},
    opener=Api(), now_fn=now)
held.send([wan("A", "dies with the process")])
restarted = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 300},
    opener=f, now_fn=now)
clock[0] += 10_000
restarted.flush()
check("a restart does not dump alerts that were waiting",
      not any("dies with the process" in m["text"] for m in f.sent))

# Per-company frequency, independent of the platform choice.
from mikromon.devices_store import DevicesStore  # noqa: E402
wdb2 = os.path.join(tmp, "org-devices.db")
ds = DevicesStore(wdb2)
org_b = auth.signup("b@freq.test", "secret123", "OtherCo")
ds.upsert({"name": "R1", "host": "10.0.0.1"}, {}, org_id=org)
ds.upsert({"name": "R2", "host": "10.0.0.2"}, {}, org_id=org_b)
ds.close()
auth.set_setting("telegram", {"bot_token": "111:TOKEN", "chat_ids": ["900"],
                              "enabled": True, "min_severity": "WARNING",
                              "frequency": 0})
auth.set_org_telegram(org, chat_ids=["42"], enabled=True, frequency=0)
auth.set_org_telegram(org_b, chat_ids=["77"], enabled=True, frequency=900)
org_api = Api()
orgs = OrgTelegramNotifier(auth.path, wdb2, opener=org_api, now_fn=now)
orgs.send([wan("R1", "Alpha down"), wan("R2", "Beta down")])
check("Instant company Telegram sends now; a 15-minute company waits",
      [m["chat_id"] for m in org_api.sent] == ["42"]
      and "Alpha down" in org_api.sent[0]["text"]
      and "Beta down" not in org_api.sent[0]["text"])
clock[0] += 900
orgs.flush()
check("the waiting company then gets its own batch, once",
      [m["chat_id"] for m in org_api.sent] == ["42", "77"]
      and "Beta down" in org_api.sent[-1]["text"]
      and "Alpha down" not in org_api.sent[-1]["text"])
orgs.flush()
check("the company batch is not sent again", len(org_api.sent) == 2)

auth.set_org_telegram(org_b, enabled=False)
clock[0] += 1
orgs.send([wan("R2", "Beta while off")])
auth.set_org_telegram(org_b, enabled=True)
clock[0] += 900
orgs.flush()
check("disabling a company drops what was waiting instead of sending it later",
      not any("Beta while off" in m["text"] for m in org_api.sent))

# The engine flushes a held platform digest on a later poll, even with no
# new alerts, and not during the startup grace window.
grace_api = Api()
gclock = [50_000.0]
gnote = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 300},
    opener=grace_api, now_fn=lambda: gclock[0])
gcfg = AppConfig(state_file=os.path.join(tmp, "flush.json"),
                 defaults=dict(DEFAULT_THRESHOLDS), devices=[],
                 startup_grace_minutes=20)
geng = Engine(gcfg, notifiers=[gnote], devices=[])
geng.now_fn = lambda: gclock[0]
geng._start_ts = gclock[0]
geng.dispatch([wan("R1", "during grace")])
geng._flush_notifiers()
check("startup grace does not deliver, and does not queue for later",
      grace_api.sent == [] and gnote._hold.pending == [])
gclock[0] += 21 * 60
geng._grace_resynced = True  # this case is about flush, not resync
geng.dispatch([wan("R1", "after grace")])
check("after grace, a non-instant frequency holds the new alert",
      grace_api.sent == [])
gclock[0] += 299
geng._flush_notifiers()
check("the engine does not send the digest early", grace_api.sent == [])
gclock[0] += 1
geng.run_once()
check("a later poll sends the held digest once, with no new alerts required",
      len(grace_api.sent) == 1 and "after grace" in grace_api.sent[0]["text"]
      and "during grace" not in grace_api.sent[0]["text"])
geng.run_once()
check("the following poll does not send it again", len(grace_api.sent) == 1)
auth.close()


print("\nThe pages")

site = tempfile.mkdtemp()
P = {k: os.path.join(site, v) for k, v in (
    ("auth", "auth.db"), ("metrics", "metrics.db"), ("state", "state.json"),
    ("devices", "devices.db"))}
MetricsStore(P["metrics"]).close()
with open(P["state"], "w") as fh:
    fh.write("{}")
web_auth = AuthStore(P["auth"])
web_auth.signup("boss@platform.test", "secret123", "Platform")
srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
    P["metrics"], P["state"], web_auth, web.SessionManager(),
    secure_cookies=False, devices_db=P["devices"],
    defaults=dict(DEFAULT_THRESHOLDS), admin_2fa=False, telegram_cfg=None))
base = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()
op = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def req(path, data=None):
    body = urllib.parse.urlencode(data).encode() if data else None
    try:
        r = op.open(urllib.request.Request(base + path, data=body), timeout=15)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def pressed(page, seconds):
    return f'name="frequency" value="{seconds}" aria-pressed="true"' in page


try:
    req("/login", {"email": "boss@platform.test", "password": "secret123"})
    _, page = req("/superadmin")
    csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    check("Platform → Telegram alerts shows every frequency, Instant active",
          "Telegram alerts" in page and "How often" in page
          and all(label in page for label in LABELS) and pressed(page, 0)
          and page.count('aria-pressed="true"') == 1)

    _, page = req("/superadmin/telegram", {
        "csrf": csrf, "set_frequency": "1", "frequency": "900"})
    check("one click on Every 15 min saves it and shows that choice",
          "Every 15 min" in page and pressed(page, 900)
          and not pressed(page, 0)
          and web_auth.get_setting("telegram")["frequency"] == 900)

    _, page = req("/superadmin/telegram", {
        "csrf": csrf, "bot_token": "111:SECRETTOKEN", "chat_ids": "42",
        "min_severity": "WARNING", "enabled": "1"})
    s = web_auth.get_setting("telegram")
    check("saving the bot keeps Every 15 min and still masks the token",
          s["frequency"] == 900 and s["bot_token"] == "111:SECRETTOKEN"
          and "SECRETTOKEN" not in page and pressed(page, 900))

    _, page = req("/account")
    check("Company details → Telegram alerts has the same selector",
          "Telegram alerts" in page and "How often" in page
          and all(label in page for label in LABELS) and pressed(page, 0))
    csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    req("/account/telegram", {
        "csrf": csrf, "action": "save", "tg_chat_ids": "42, 43",
        "tg_enabled": "1"})
    _, page = req("/account/telegram", {
        "csrf": csrf, "action": "frequency", "frequency": "86400"})
    got = web_auth.get_org_telegram(1)
    check("one click on Daily saves it and leaves the chats connected",
          got["frequency"] == 86400 and got["chat_ids"] == ["42", "43"]
          and got["enabled"] is True and "Daily" in page and pressed(page, 86400))
    _, page = req("/account/telegram", {
        "csrf": csrf, "action": "frequency", "frequency": "15"})
    check("a frequency that is not one of the choices is refused",
          "Choose one" in page and web_auth.get_org_telegram(1)["frequency"] == 86400)
finally:
    srv.shutdown()
    web_auth.close()

sys.exit(1 if failures else 0)
