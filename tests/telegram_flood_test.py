"""Telegram alert flood: our own API logins, old notifications, and follow-ups.

The live symptom was one "Admin login from 10.10.0.1" per site, every poll,
because the monitoring account's API session is outside the LAN and RouterOS
writes a new /log line for it each time. Old problems already stored before
startup, and lines already in the router's log, must not be logged or sent
again. The first Telegram alert always goes out immediately. The frequency
setting is how often a follow-up says a site is still offline, until it
comes back. Platform and company each have presets and a custom time.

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
from mikromon.devices_store import DevicesStore  # noqa: E402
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
LABELS = ("Off", "15 min", "30 min", "1 hour", "6 hours", "Daily")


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


def wan(device, title, key="reachability", recovery=False):
    return Alert(device=device, key=key, severity=Severity.CRITICAL,
                 title=title, cause="why", detail="what", recovery=recovery)


class MemState:
    """Just enough state for offline_devices: .data['devices']."""

    def __init__(self):
        self.data = {"devices": {}}

    def down(self, name, since, identity=None):
        self.data["devices"][name] = {
            "conditions": {"reachability": {
                "status": "problem", "since": since,
                "title": f"{name} unreachable"}},
            "facts": {"identity": identity or name, "host": "10.1.1.1",
                      "model": "RB4011"},
        }
        return self

    def up(self, name):
        dev = self.data["devices"].setdefault(
            name, {"conditions": {}, "facts": {"identity": name}})
        dev["conditions"]["reachability"] = {"status": "ok"}
        return self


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


print("\nTelegram follow-ups: store, deliver immediately, remind while down")

auth = AuthStore(os.path.join(tmp, "freq-auth.db"))
org = auth.signup("owner@freq.test", "secret123", "FreqCo")
# An older row, sealed as plain JSON, with no frequency key.
auth.db.execute(
    "UPDATE orgs SET telegram = ? WHERE id = ?",
    (json.dumps({"chat_ids": ["5"], "enabled": True}), org))
auth.db.commit()
legacy = auth.get_org_telegram(org)
check("an existing org row with no frequency reads as Off",
      legacy["frequency"] == 0 and legacy["chat_ids"] == ["5"]
      and legacy["enabled"] is True)
auth.set_org_telegram(org, frequency=900)
auth.set_org_telegram(org, enabled=False)
kept = auth.get_org_telegram(org)
check("saving other fields keeps the chosen follow-up interval",
      kept["frequency"] == 900 and kept["enabled"] is False
      and kept["chat_ids"] == ["5"])
auth.set_org_telegram(org, frequency=42)
check("an interval under a minute is ignored",
      auth.get_org_telegram(org)["frequency"] == 900)
auth.set_org_telegram(org, frequency=300)
check("a 5 minute value saved by the old presets is still stored",
      auth.get_org_telegram(org)["frequency"] == 300)
ok, msg = save_frequency(auth, org, {
    "frequency_custom": "1", "followup_amount": "45",
    "followup_unit": "minutes"})
check("the company custom-time input stores 45 minutes",
      ok and "every 45 minutes" in msg and "immediately" in msg
      and auth.get_org_telegram(org)["frequency"] == 45 * 60
      and auth.get_org_telegram(org)["chat_ids"] == ["5"])
ok, msg = save_frequency(auth, org, {"frequency": "nope"})
check("a bad company follow-up does not change what is stored",
      not ok and "at least 1 minute" in msg
      and auth.get_org_telegram(org)["frequency"] == 45 * 60)
ok, msg = save_frequency(auth, org, {"frequency": "15"})
check("15 seconds is not a follow-up interval",
      not ok and auth.get_org_telegram(org)["frequency"] == 45 * 60)
ok, msg = save_frequency(auth, org, {
    "frequency_custom": "1", "followup_amount": "0",
    "followup_unit": "minutes"})
check("custom time of 0 minutes is refused",
      not ok and "at least 1 minute" in msg
      and auth.get_org_telegram(org)["frequency"] == 45 * 60)
ok, msg = save_frequency(auth, org, {
    "frequency_custom": "1", "followup_amount": "1.5",
    "followup_unit": "hours"})
check("a fractional custom time is refused",
      not ok and "whole number" in msg
      and auth.get_org_telegram(org)["frequency"] == 45 * 60)
ok, msg = save_frequency(auth, org, {
    "frequency_custom": "1", "followup_amount": "169",
    "followup_unit": "hours"})
check("a custom time past 7 days is refused",
      not ok and "7 days" in msg
      and auth.get_org_telegram(org)["frequency"] == 45 * 60)
ok, msg = save_frequency(auth, org, {
    "frequency_custom": "1", "followup_amount": "2",
    "followup_unit": "hours"})
check("custom time in hours stores whole hours",
      ok and auth.get_org_telegram(org)["frequency"] == 2 * 3600
      and "every 2 hours" in msg)

box = settings_box(auth, org, "csrf-token")
check("the company Telegram box explains immediate alerts and follow-ups",
      all(label in box for label in LABELS)
      and "The first alert always goes out immediately" in box
      and "while a site stays down" in box
      and "still offline" in box
      and "Custom time" in box
      and 'name="followup_amount"' in box
      and 'name="followup_unit"' in box
      and 'name="frequency_custom"' in box
      and 'name="action" value="frequency"' in box
      and "Every 5 min" not in box and ">Instant<" not in box)
check("2 hours is shown in the custom inputs, not as a preset",
      'name="followup_amount" value="2"' in box
      and 'value="hours" selected' in box
      and "Custom time is active" in box
      and "every 2 hours" in box
      and 'name="frequency" value="0" aria-pressed="false"' in box
      and 'name="frequency" value="3600" aria-pressed="false"' in box
      and 'name="frequency_custom" value="1" aria-pressed="true"' in box)

# The old 5 minute preset is not a button, but an existing row still renders.
auth.db.execute(
    "UPDATE orgs SET telegram = ? WHERE id = ?",
    (json.dumps({"chat_ids": ["5"], "enabled": True, "frequency": 300}), org))
auth.db.commit()
old_five = settings_box(auth, org, "csrf-token")
check("an existing 5 minute row renders as a custom follow-up",
      auth.get_org_telegram(org)["frequency"] == 300
      and 'name="followup_amount" value="5"' in old_five
      and "every 5 minutes" in old_five
      and 'name="frequency" value="900" aria-pressed="false"' in old_five)

plat = frequency_controls(0, "csrf", "/superadmin/telegram")
check("the platform box shows Off until a follow-up is saved",
      all(label in plat for label in LABELS)
      and "The first alert always goes out immediately" in plat
      and 'name="frequency" value="0" aria-pressed="true"' in plat
      and 'name="set_frequency" value="1"' in plat
      and 'name="followup_amount" value=""' in plat)
said = save_from_form(auth, {"set_frequency": "1", "frequency": "3600"})
check("the platform 1 hour button stores the interval without a bot token",
      "every hour" in said and "immediately" in said
      and auth.get_setting("telegram")["frequency"] == 3600)
save_from_form(auth, {"bot_token": "111:SECRET", "chat_ids": "42, 43",
                      "min_severity": "WARNING", "enabled": "1"})
saved = auth.get_setting("telegram")
check("saving the token keeps the follow-up interval",
      saved["frequency"] == 3600 and saved["bot_token"] == "111:SECRET"
      and saved["chat_ids"] == ["42", "43"])
said = save_from_form(auth, {"set_frequency": "1", "frequency": "999"})
check("a platform interval that is not whole minutes is refused",
      "at least 1 minute" in said
      and auth.get_setting("telegram")["frequency"] == 3600
      and auth.get_setting("telegram")["bot_token"] == "111:SECRET")
said = save_from_form(auth, {
    "set_frequency": "1", "frequency_custom": "1",
    "followup_amount": "7", "followup_unit": "minutes"})
check("the platform custom-time input stores 7 minutes",
      "every 7 minutes" in said
      and auth.get_setting("telegram")["frequency"] == 7 * 60
      and auth.get_setting("telegram")["bot_token"] == "111:SECRET")
said = save_from_form(auth, {"set_frequency": "1", "frequency": "0"})
check("Off is stored as 0 and the token stays",
      "Follow-up reminders are off" in said
      and auth.get_setting("telegram")["frequency"] == 0
      and auth.get_setting("telegram")["bot_token"] == "111:SECRET")

clock = [10_000.0]


def now():
    return clock[0]


def texts(api):
    return [m.get("text", "") for m in api.sent]


# Initial alerts are immediate no matter how long the follow-up is.
f = Api()
note = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 86400},
    opener=f, now_fn=now)
note.send([wan("A", "Device UNREACHABLE")])
note.send([wan("A", "Device reachable again", recovery=True)])
note.send([wan("A", "WAN switched to backup", key="wan_failover")])
note.send([wan("A", "WAN back on primary", key="wan_failover", recovery=True)])
got = texts(f)
check("down, up, failover, and failback are sent immediately on Daily",
      len(got) == 4
      and "Device UNREACHABLE" in got[0]
      and "Device reachable again" in got[1]
      and "WAN switched to backup" in got[2]
      and "WAN back on primary" in got[3]
      and all("Still offline" not in t and "reminder" not in t for t in got))

# Preset: 15 minutes. The first sighting arms the clock and does not remind.
f = Api()
note = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 900},
    opener=f, now_fn=now)
st = MemState().down("Cape", clock[0], "Cape Town")
note.send([wan("Cape", "Device UNREACHABLE")])
note.check_outage_reminders(st, None)
check("the down alert is immediate and the same poll does not also remind",
      len(f.sent) == 1 and "Device UNREACHABLE" in texts(f)[0]
      and "Still offline" not in texts(f)[0])
clock[0] += 899
note.check_outage_reminders(st, None)
check("a 15 minute follow-up does not fire early", len(f.sent) == 1)
clock[0] += 1
note.check_outage_reminders(st, None)
check("at 15 minutes the site is reminded it is still offline, and for how long",
      len(f.sent) == 2 and "Still offline: Cape Town" in texts(f)[-1]
      and "Down for 15 minutes" in texts(f)[-1]
      and "reminder" in texts(f)[-1]
      and "every 15 minutes" in texts(f)[-1]
      and "Device UNREACHABLE" not in texts(f)[-1])
note.check_outage_reminders(st, None)
check("the same reminder is not sent again on the next poll", len(f.sent) == 2)
# A different new alert during the outage is still immediate and does not
# reset the follow-up clock.
note.send([wan("Cape", "WAN switched to backup", key="wan_failover")])
check("a failover during the outage is sent immediately",
      len(f.sent) == 3 and "WAN switched to backup" in texts(f)[-1])
clock[0] += 899
note.check_outage_reminders(st, None)
check("that failover did not move the follow-up", len(f.sent) == 3)
clock[0] += 1
note.check_outage_reminders(st, None)
check("the next follow-up arrives one interval after the previous one",
      len(f.sent) == 4 and "Still offline: Cape Town" in texts(f)[-1]
      and "Down for 30 minutes" in texts(f)[-1])
st.up("Cape")
note.send([wan("Cape", "Device reachable again", recovery=True)])
clock[0] += 900
note.check_outage_reminders(st, None)
check("coming back online is immediate, and reminders then stop",
      "Device reachable again" in texts(f)[-1]
      and sum("Still offline" in t for t in texts(f)) == 2)

# Custom interval entered by the user: 7 minutes.
clock[0] = 20_000.0
f = Api()
note = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 7 * 60},
    opener=f, now_fn=now)
st = MemState().down("Depot", clock[0], "Depot")
note.send([wan("Depot", "Device UNREACHABLE")])
note.check_outage_reminders(st, None)
clock[0] += 7 * 60 - 1
note.check_outage_reminders(st, None)
check("a custom 7 minute follow-up waits out the 7 minutes", len(f.sent) == 1)
clock[0] += 1
note.check_outage_reminders(st, None)
check("the custom interval then reminds, naming how long the site has been down",
      len(f.sent) == 2 and "Still offline: Depot" in texts(f)[-1]
      and "Down for 7 minutes" in texts(f)[-1]
      and "every 7 minutes" in texts(f)[-1])
st.up("Depot")
clock[0] += 7 * 60
note.check_outage_reminders(st, None)
check("a custom follow-up also stops once the site is back", len(f.sent) == 2)

# Off: the initial alert only.
f = Api()
note = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 0},
    opener=f, now_fn=now)
st = MemState().down("Quiet", clock[0] - 86400, "Quiet Site")
note.send([wan("Quiet", "Device UNREACHABLE")])
clock[0] += 86400
note.check_outage_reminders(st, None)
check("Off sends the initial alert and no follow-up, however long the outage",
      len(f.sent) == 1 and "Device UNREACHABLE" in texts(f)[0]
      and "Still offline" not in texts(f)[0])

# Two sites on their own clocks, one message when they fall due together.
clock[0] = 30_000.0
f = Api()
note = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 900},
    opener=f, now_fn=now)
st = MemState().down("A", clock[0], "Alpha").down("B", clock[0], "Bravo")
note.check_outage_reminders(st, None)
clock[0] += 900
note.check_outage_reminders(st, None)
check("sites that went down together share one reminder",
      len(f.sent) == 1 and "2 sites still offline" in texts(f)[0]
      and "Alpha" in texts(f)[0] and "Bravo" in texts(f)[0]
      and "still offline" in texts(f)[0])
st.up("B")
clock[0] += 900
note.check_outage_reminders(st, None)
check("a site that recovered is left out of the next reminder",
      len(f.sent) == 2 and "Still offline: Alpha" in texts(f)[-1]
      and "Bravo" not in texts(f)[-1])

# Different start times: each site's first reminder is one interval after
# this process first saw that outage.
clock[0] = 40_000.0
f = Api()
note = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 900},
    opener=f, now_fn=now)
st = MemState().down("A", clock[0], "Alpha")
note.check_outage_reminders(st, None)
clock[0] += 300
st.down("B", clock[0], "Bravo")
note.check_outage_reminders(st, None)
clock[0] += 600  # Alpha armed at 40000, due at 40900. Now is 40900.
note.check_outage_reminders(st, None)
check("only the site whose own interval has elapsed is reminded",
      len(f.sent) == 1 and "Alpha" in texts(f)[0] and "Bravo" not in texts(f)[0])
clock[0] += 300  # Bravo armed at 40300, due at 41200.
note.check_outage_reminders(st, None)
check("the later site is reminded on its own clock",
      len(f.sent) == 2 and "Bravo" in texts(f)[-1] and "Alpha" not in texts(f)[-1])

# A failed send is retried. A restart does not dump a reminder immediately.
class Flaky:
    def __init__(self):
        self.sent = []
        self.fail_next = True

    def __call__(self, req, timeout=10):
        if self.fail_next:
            self.fail_next = False
            raise RuntimeError("down")
        self.sent.append(json.loads(req.data))
        return types.SimpleNamespace(read=lambda: b'{"ok": true}')


clock[0] = 50_000.0
flaky = Flaky()
note = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 900},
    opener=flaky, now_fn=now)
st = MemState().down("A", clock[0], "Alpha")
note.check_outage_reminders(st, None)
clock[0] += 900
note.check_outage_reminders(st, None)
check("a follow-up that could not be sent is not treated as sent",
      flaky.sent == [])
note.check_outage_reminders(st, None)
check("the next poll sends that follow-up once",
      len(flaky.sent) == 1 and "Still offline: Alpha" in flaky.sent[0]["text"])
restarted = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 900},
    opener=flaky, now_fn=now)
restarted.check_outage_reminders(st, None)
check("a restart does not immediately remind about a site that was already down",
      len(flaky.sent) == 1)

# Turning Telegram off drops nothing later, because nothing was queued.
# Turning it on does not remind in that moment either.
clock[0] += 1
note._fixed = {"bot_token": "", "chat_ids": []}
note.send([wan("A", "while off")])
note._fixed = {"bot_token": "111:TOKEN", "chat_ids": ["42"],
               "min_severity": Severity.WARNING, "frequency": 900}
note.check_outage_reminders(st, None)
note.send([wan("A", "after on")])
check("alerts from before Telegram was enabled are not sent when it is",
      "while off" not in " ".join(texts(flaky))
      and "after on" in texts(flaky)[-1]
      and "Still offline" not in texts(flaky)[-1])
clock[0] += 900
note.check_outage_reminders(st, None)
check("the first follow-up after enabling waits a full interval",
      "Still offline" in texts(flaky)[-1] and "while off" not in texts(flaky)[-1])

# An existing auth.db value of 300 seconds is a 5 minute follow-up, and the
# initial alert is still immediate.
clock[0] = 60_000.0
auth.set_setting("telegram", {
    "bot_token": "111:TOKEN", "chat_ids": ["42"], "enabled": True,
    "min_severity": "WARNING", "frequency": 300})
legacy_api = Api()
legacy_db = os.path.join(tmp, "legacy-devices.db")
legacy_ds = DevicesStore(legacy_db)
legacy_ds.upsert({"name": "Old", "host": "10.1.1.1"}, {}, org_id=org)
legacy_note = TelegramNotifier(
    auth_db=auth.path, devices_db=legacy_db, opener=legacy_api, now_fn=now)
st = MemState().down("Old", clock[0], "Old Site")
legacy_note.send([wan("Old", "Device UNREACHABLE")])
legacy_note.check_outage_reminders(st, legacy_ds)
clock[0] += 299
legacy_note.check_outage_reminders(st, None)
check("a stored 5 minute follow-up does not delay the initial alert",
      len(legacy_api.sent) == 1 and "Device UNREACHABLE" in texts(legacy_api)[0])
clock[0] += 1
legacy_note.check_outage_reminders(st, None)
check("that stored 5 minute value still reminds after 5 minutes",
      len(legacy_api.sent) == 2 and "Still offline: Old Site" in texts(legacy_api)[-1]
      and "every 5 minutes" in texts(legacy_api)[-1])

# Per-company interval, independent of the platform choice.
wdb2 = os.path.join(tmp, "org-devices.db")
ds = DevicesStore(wdb2)
org_b = auth.signup("b@freq.test", "secret123", "OtherCo")
ds.upsert({"name": "R1", "host": "10.0.0.1"}, {}, org_id=org)
ds.upsert({"name": "R2", "host": "10.0.0.2"}, {}, org_id=org_b)
auth.set_setting("telegram", {"bot_token": "111:TOKEN", "chat_ids": ["900"],
                              "enabled": True, "min_severity": "WARNING",
                              "frequency": 86400})
auth.set_org_telegram(org, chat_ids=["42"], enabled=True, frequency=0)
auth.set_org_telegram(org_b, chat_ids=["77"], enabled=True, frequency=900)
org_api = Api()
orgs = OrgTelegramNotifier(auth.path, wdb2, opener=org_api, now_fn=now)
clock[0] = 70_000.0
orgs.send([wan("R1", "Alpha down"), wan("R2", "Beta down"),
           wan("R2", "Beta back", recovery=True),
           wan("R1", "Alpha failover", key="wan_failover")])
by_chat = {}
for m in org_api.sent:
    by_chat.setdefault(m["chat_id"], []).append(m["text"])
check("both companies are told immediately, Off and 15 min alike",
      set(by_chat) == {"42", "77"}
      and any("Alpha down" in t for t in by_chat["42"])
      and any("Alpha failover" in t for t in by_chat["42"])
      and any("Beta down" in t for t in by_chat["77"])
      and any("Beta back" in t for t in by_chat["77"])
      and all("Still offline" not in t for t in by_chat["42"] + by_chat["77"]))
ost = MemState().down("R1", clock[0], "Alpha Site").down("R2", clock[0], "Beta Site")
orgs.check_outage_reminders(ost, ds)
clock[0] += 900
orgs.check_outage_reminders(ost, ds)
reminded = [m for m in org_api.sent if "Still offline" in m["text"]]
check("only the company that asked for follow-ups is reminded",
      len(reminded) == 1 and reminded[0]["chat_id"] == "77"
      and "Beta Site" in reminded[0]["text"] and "OtherCo" in reminded[0]["text"]
      and "Alpha Site" not in reminded[0]["text"])
ost.up("R2")
clock[0] += 900
orgs.check_outage_reminders(ost, ds)
check("that company's reminder stops when its site comes back",
      sum(1 for m in org_api.sent if "Still offline" in m["text"]) == 1)
# Custom interval on a company, and enabling does not replay a missed alert.
auth.set_org_telegram(org, chat_ids=["42"], enabled=True, frequency=7 * 60)
clock[0] += 1
auth.set_org_telegram(org_b, enabled=False)
orgs.send([wan("R2", "Beta while off")])
auth.set_org_telegram(org_b, enabled=True, frequency=7 * 60)
ost.down("R2", clock[0], "Beta Site")
before = len(org_api.sent)
orgs.check_outage_reminders(ost, ds)
check("enabling a company does not immediately remind or replay",
      len(org_api.sent) == before
      and not any("Beta while off" in m["text"] for m in org_api.sent))
clock[0] += 7 * 60
orgs.check_outage_reminders(ost, ds)
custom_hits = [m for m in org_api.sent[before:] if "Still offline" in m["text"]]
check("a company's custom interval reminds both of its chats' sites when due",
      {m["chat_id"] for m in custom_hits} == {"42", "77"}
      and any("Alpha Site" in m["text"] and "every 7 minutes" in m["text"]
              for m in custom_hits)
      and any("Beta Site" in m["text"] for m in custom_hits)
      and all("Beta while off" not in m["text"] for m in org_api.sent))
ds.close()

# The engine: grace stays quiet, then a new alert is immediate, and a
# follow-up rides the same poll loop as the email reminder.
print("\nThe poll loop")

grace_api = Api()
gclock = [50_000.0]
gnote = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 900},
    opener=grace_api, now_fn=lambda: gclock[0])
gcfg = AppConfig(state_file=os.path.join(tmp, "flush.json"),
                 defaults=dict(DEFAULT_THRESHOLDS), devices=[],
                 startup_grace_minutes=20)
geng = Engine(gcfg, notifiers=[gnote], devices=[])
geng.now_fn = lambda: gclock[0]
geng._start_ts = gclock[0]
geng.state.condition("OldDown", "reachability").update({
    "status": "problem", "since": 10.0,
    "title": "OldDown was already down",
    "severity": int(Severity.CRITICAL)})
geng.state.facts("OldDown").update({"identity": "Old Down", "host": "10.9.9.9"})
geng._open_at_start[("OldDown", "reachability")] = 10.0
geng.dispatch([wan("R1", "during grace")])
geng.run_once()
check("startup grace does not deliver a new alert or a follow-up",
      grace_api.sent == [])
gclock[0] += 21 * 60
geng.run_once()
check("grace ending does not replay the old outage or remind yet",
      grace_api.sent == [])
gclock[0] += 900
geng.run_once()
check("one follow-up interval after grace, the site that was already down "
      "is reminded once",
      len(grace_api.sent) == 1 and "Still offline: Old Down" in grace_api.sent[0]["text"]
      and "during grace" not in grace_api.sent[0]["text"]
      and "OldDown was already down" not in grace_api.sent[0]["text"])
geng.run_once()
check("the following poll does not send that reminder again",
      len(grace_api.sent) == 1)

gclock[0] = 80_000.0
live_api = Api()
live = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 900},
    opener=live_api, now_fn=lambda: gclock[0])
lcfg = AppConfig(state_file=os.path.join(tmp, "live.json"),
                 defaults=dict(DEFAULT_THRESHOLDS), devices=[],
                 startup_grace_minutes=20)
leng = Engine(lcfg, notifiers=[live], devices=[])
leng.now_fn = lambda: gclock[0]
leng._start_ts = gclock[0] - 3600
leng._grace_resynced = True
leng.dispatch([wan("SiteA", "Device UNREACHABLE")])
leng.state.condition("SiteA", "reachability").update({
    "status": "problem", "since": gclock[0],
    "title": "Device UNREACHABLE",
    "severity": int(Severity.CRITICAL)})
leng.state.facts("SiteA").update({"identity": "Site A", "host": "10.2.2.2"})
check("after grace, a down alert is sent immediately even with a follow-up set",
      len(live_api.sent) == 1 and "Device UNREACHABLE" in live_api.sent[0]["text"]
      and "Still offline" not in live_api.sent[0]["text"])
leng.run_once()
gclock[0] += 899
leng.run_once()
check("the engine does not remind before the interval", len(live_api.sent) == 1)
gclock[0] += 1
leng.run_once()
check("a later poll sends the follow-up with no new alert required",
      len(live_api.sent) == 2 and "Still offline: Site A" in live_api.sent[-1]["text"]
      and "Down for 15 minutes" in live_api.sent[-1]["text"])
leng.dispatch([wan("SiteA", "Device reachable again", recovery=True)])
leng.state.condition("SiteA", "reachability")["status"] = "ok"
gclock[0] += 900
leng.run_once()
check("once the engine sees the site back, follow-ups stop",
      len(live_api.sent) == 3
      and "Device reachable again" in live_api.sent[-1]["text"]
      and sum("Still offline" in m["text"] for m in live_api.sent) == 1)
n = len(live_api.sent)
leng.dispatch([wan("SiteA", "WAN switched to backup", key="wan_failover")])
check("a failover alert is immediate",
      len(live_api.sent) == n + 1
      and "WAN switched to backup" in live_api.sent[-1]["text"])
gclock[0] += 900
leng.run_once()
check("a failover does not start offline reminders while the site is up",
      len(live_api.sent) == n + 1
      and "Still offline" not in live_api.sent[-1]["text"])

dry_api = Api()
dry_note = TelegramNotifier(
    settings={"bot_token": "111:TOKEN", "chat_ids": ["42"],
              "min_severity": Severity.WARNING, "frequency": 60},
    opener=dry_api, now_fn=lambda: gclock[0])
dry = Engine(AppConfig(state_file=os.path.join(tmp, "dry.json"),
                       defaults=dict(DEFAULT_THRESHOLDS), devices=[],
                       startup_grace_minutes=0),
             notifiers=[dry_note], devices=[], dry_run=True)
dry.now_fn = lambda: gclock[0]
dry._start_ts = gclock[0] - 3600
dry.state.condition("SiteA", "reachability").update({
    "status": "problem", "since": 1.0, "severity": int(Severity.CRITICAL)})
dry.state.facts("SiteA")["identity"] = "Site A"
dry.run_once()
gclock[0] += 3600
dry.run_once()
check("a dry run does not send follow-ups", dry_api.sent == [])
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


def explains(page):
    return ("Telegram alerts" in page
            and "Follow-up reminders" in page
            and "The first alert always goes out immediately" in page
            and "while a site stays down" in page
            and "still offline" in page
            and "Custom time" in page
            and 'name="followup_amount"' in page
            and 'name="followup_unit"' in page
            and all(label in page for label in LABELS)
            and ">Instant<" not in page
            and "Every 5 min" not in page)


try:
    req("/login", {"email": "boss@platform.test", "password": "secret123"})
    _, page = req("/superadmin")
    csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    check("Platform → Telegram alerts shows follow-up presets, Off active",
          explains(page) and pressed(page, 0) and not pressed(page, 900)
          and page.count('aria-pressed="true"') == 1)

    _, page = req("/superadmin/telegram", {
        "csrf": csrf, "set_frequency": "1", "frequency": "900"})
    check("one click on 15 min saves it and shows that choice",
          "every 15 minutes" in page and "immediately" in page
          and pressed(page, 900) and not pressed(page, 0)
          and web_auth.get_setting("telegram")["frequency"] == 900)

    _, page = req("/superadmin/telegram", {
        "csrf": csrf, "bot_token": "111:SECRETTOKEN", "chat_ids": "42",
        "min_severity": "WARNING", "enabled": "1"})
    s = web_auth.get_setting("telegram")
    check("saving the bot keeps 15 min and still masks the token",
          s["frequency"] == 900 and s["bot_token"] == "111:SECRETTOKEN"
          and "SECRETTOKEN" not in page and pressed(page, 900))

    _, page = req("/superadmin/telegram", {
        "csrf": csrf, "set_frequency": "1", "frequency_custom": "1",
        "followup_amount": "45", "followup_unit": "minutes"})
    s = web_auth.get_setting("telegram")
    check("Platform custom time saves 45 minutes and shows it",
          s["frequency"] == 45 * 60 and s["bot_token"] == "111:SECRETTOKEN"
          and "every 45 minutes" in page
          and 'name="followup_amount" value="45"' in page
          and "Custom time is active" in page
          and not pressed(page, 900) and not pressed(page, 0))

    _, page = req("/superadmin/telegram", {
        "csrf": csrf, "set_frequency": "1", "frequency_custom": "1",
        "followup_amount": "0", "followup_unit": "minutes"})
    check("Platform custom time rejects 0 minutes",
          "at least 1 minute" in page
          and web_auth.get_setting("telegram")["frequency"] == 45 * 60)

    _, page = req("/superadmin/telegram", {
        "csrf": csrf, "set_frequency": "1", "frequency_custom": "1",
        "followup_amount": "10081", "followup_unit": "minutes"})
    check("Platform custom time rejects more than 7 days",
          "7 days" in page
          and web_auth.get_setting("telegram")["frequency"] == 45 * 60)

    # A row written as the old "Every 5 min" preset still loads.
    web_auth.set_setting("telegram", {
        "bot_token": "111:SECRETTOKEN", "chat_ids": ["42"],
        "min_severity": "WARNING", "enabled": True, "frequency": 300})
    _, page = req("/superadmin")
    check("Platform shows an existing 5 minute row as custom time",
          'name="followup_amount" value="5"' in page
          and "every 5 minutes" in page and "Custom time is active" in page
          and not pressed(page, 0) and not pressed(page, 900))
    _, page = req("/superadmin/telegram", {
        "csrf": csrf, "bot_token": "", "chat_ids": "42",
        "min_severity": "WARNING", "enabled": "1"})
    check("saving the bot keeps that existing 5 minute interval",
          web_auth.get_setting("telegram")["frequency"] == 300
          and web_auth.get_setting("telegram")["bot_token"] == "111:SECRETTOKEN")

    _, page = req("/account")
    check("Company details → Telegram alerts has the same follow-up controls",
          explains(page) and pressed(page, 0))
    csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    req("/account/telegram", {
        "csrf": csrf, "action": "save", "tg_chat_ids": "42, 43",
        "tg_enabled": "1"})
    _, page = req("/account/telegram", {
        "csrf": csrf, "action": "frequency", "frequency": "86400"})
    got = web_auth.get_org_telegram(1)
    check("one click on Daily saves it and leaves the chats connected",
          got["frequency"] == 86400 and got["chat_ids"] == ["42", "43"]
          and got["enabled"] is True and "every day" in page
          and pressed(page, 86400))
    _, page = req("/account/telegram", {
        "csrf": csrf, "action": "frequency", "frequency": "15"})
    check("a follow-up that is not a real interval is refused",
          "at least 1 minute" in page
          and web_auth.get_org_telegram(1)["frequency"] == 86400)
    _, page = req("/account/telegram", {
        "csrf": csrf, "action": "frequency", "frequency_custom": "1",
        "followup_amount": "7", "followup_unit": "minutes"})
    got = web_auth.get_org_telegram(1)
    check("Company custom time saves 7 minutes and keeps the chats",
          got["frequency"] == 7 * 60 and got["chat_ids"] == ["42", "43"]
          and got["enabled"] is True
          and 'name="followup_amount" value="7"' in page
          and "every 7 minutes" in page and "Custom time is active" in page
          and not pressed(page, 86400))
    _, page = req("/account/telegram", {
        "csrf": csrf, "action": "frequency", "frequency_custom": "1",
        "followup_amount": "", "followup_unit": "hours"})
    check("Company custom time rejects an empty value",
          "whole number" in page
          and web_auth.get_org_telegram(1)["frequency"] == 7 * 60)

    web_auth.db.execute(
        "UPDATE orgs SET telegram = ? WHERE id = ?",
        (json.dumps({"chat_ids": ["42", "43"], "enabled": True,
                     "frequency": 300}), 1))
    web_auth.db.commit()
    _, page = req("/account")
    check("Company shows an existing 5 minute row as custom time",
          web_auth.get_org_telegram(1)["frequency"] == 300
          and web_auth.get_org_telegram(1)["chat_ids"] == ["42", "43"]
          and 'name="followup_amount" value="5"' in page
          and "every 5 minutes" in page
          and not pressed(page, 0) and not pressed(page, 86400))
    _, page = req("/account/telegram", {
        "csrf": csrf, "action": "save", "tg_chat_ids": "42, 43",
        "tg_enabled": "1"})
    check("saving company chats keeps that existing 5 minute interval",
          web_auth.get_org_telegram(1)["frequency"] == 300
          and web_auth.get_org_telegram(1)["chat_ids"] == ["42", "43"])
finally:
    srv.shutdown()
    web_auth.close()

sys.exit(1 if failures else 0)
