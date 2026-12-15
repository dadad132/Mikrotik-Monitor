"""Company Telegram chats stay inside the company.

A company's chat was receiving every router on the platform, and a
suspended company kept receiving them. Two ways that happened:

  * Super Admin → Platform → Telegram alerts sends one message per batch
    to every platform chat id. A company that connected the same chat, or
    whose id was also typed into the platform list, therefore saw every
    device. Follow-up reminders read every down device from live state and
    went to those same chats.
  * Check connection and the manual chat box would save one Telegram chat
    onto a second company without taking it off the first, so both
    companies delivered into it.

A suspended company is billing.status = 'suspended' (the same row the
Suspend button writes, and the same set the email notifier uses). While
that is set, the company's chats get no alert and no reminder. Lifting
the suspension does not replay what was dropped, and the first follow-up
waits one full interval.

Run:  python tests/telegram_scope_test.py
"""
from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon.alert import Alert, Severity  # noqa: E402
from mikromon.auth import AuthStore  # noqa: E402
from mikromon.billing import BillingStore  # noqa: E402
from mikromon.devices_store import DevicesStore  # noqa: E402
from mikromon.notify import build_notifiers  # noqa: E402
from mikromon.notify.org_telegram import OrgTelegramNotifier  # noqa: E402
from mikromon.notify.telegram import TelegramNotifier  # noqa: E402
from mikromon.web_org_telegram import (check_connection,  # noqa: E402
                                      new_connect_code, save_from_form)
from mikromon.web_telegram import settings_box as platform_box  # noqa: E402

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


def ns(payload) -> types.SimpleNamespace:
    raw = json.dumps(payload).encode()
    return types.SimpleNamespace(read=lambda: raw)


class Api:
    def __init__(self):
        self.sent = []
        self.updates = []

    def __call__(self, req, timeout=10):
        if TOKEN in (req.full_url or ""):
            pass  # the Bot API URL contains the token; logs must not
        if req.full_url.endswith("/getMe"):
            return ns({"ok": True, "result": {"username": "EasyBot"}})
        if req.full_url.endswith("/getUpdates"):
            body = json.loads(req.data or b"{}")
            if "offset" in body:
                return ns({"ok": True, "result": []})
            return ns({"ok": True, "result": self.updates})
        if req.full_url.endswith("/sendMessage"):
            self.sent.append(json.loads(req.data))
            return ns({"ok": True})
        raise AssertionError("unexpected " + req.full_url)


def alert(device, title, key="reachability", recovery=False,
          sev=Severity.CRITICAL):
    return Alert(device=device, key=key, severity=sev, title=title,
                 cause="why", detail="what", recovery=recovery)


class Mem:
    def __init__(self):
        self.data = {"devices": {}}

    def down(self, name, since, identity):
        self.data["devices"][name] = {
            "conditions": {"reachability": {"status": "problem",
                                            "since": since}},
            "facts": {"identity": identity, "host": "10.1.0.1",
                      "model": "RB750"},
        }
        return self

    def up(self, name):
        dev = self.data["devices"].setdefault(name, {"facts": {}})
        dev.setdefault("conditions", {})["reachability"] = {"status": "ok"}
        return self


tmp = tempfile.mkdtemp()
adb = os.path.join(tmp, "auth.db")
wdb = os.path.join(tmp, "devices.db")
bdb = os.path.join(tmp, "billing.db")
auth = AuthStore(adb)
north = auth.signup("north@scope.test", "secret123", "Northwind")
south = auth.signup("south@scope.test", "secret123", "Southwind")
auth.set_setting("telegram", {
    "bot_token": TOKEN, "chat_ids": ["900", "42"], "enabled": True,
    "min_severity": "WARNING", "frequency": 60})

ds = DevicesStore(wdb)
ds.upsert({"name": "R1", "host": "10.0.0.1"}, {}, org_id=north)
ds.upsert({"name": "R2", "host": "10.0.0.2"}, {}, org_id=south)
check("a device that was never added has no company",
      ds.org_of("Ghost") is None)
check("each router belongs to the company that added it",
      ds.org_of("R1") == north and ds.org_of("R2") == south)

# One chat cannot sit on two companies. Saving it, or finishing Check
# connection, moves it off the other company and leaves that company's
# follow-up interval alone.
auth.set_org_telegram(north, chat_ids=["42", "100"], enabled=True,
                      frequency=3600)
moved = save_from_form(auth, south, {"tg_chat_ids": "100", "tg_enabled": "1"})
north_cfg = auth.get_org_telegram(north)
south_cfg = auth.get_org_telegram(south)
check("pasting a chat into a second company takes it off the first",
      north_cfg["chat_ids"] == ["42"] and south_cfg["chat_ids"] == ["100"]
      and "saved" in moved.lower())
check("the company that lost the chat keeps its follow-up interval",
      north_cfg["frequency"] == 3600 and north_cfg["enabled"] is True)

code = new_connect_code(auth, south, now=5000)
api = Api()
api.updates = [{"update_id": 4, "message": {
    "text": "/start " + code, "chat": {"id": 42}}}]
ok, text = check_connection(auth, south, opener=api, now=5001)
check("Check connection of a chat another company uses moves it",
      ok and auth.get_org_telegram(north)["chat_ids"] == []
      and auth.get_org_telegram(south)["chat_ids"] == ["100", "42"]
      and "42" in text)
check("the bot token is not in the connect reply or the log",
      TOKEN not in text and not any(TOKEN in m for m in grab.msgs))

# The delivery scenario: North's chat is also typed into the platform list.
auth.set_org_telegram(north, chat_ids=["42"], enabled=True, frequency=60)
auth.set_org_telegram(south, chat_ids=["77"], enabled=True, frequency=60)
check("each company now has only its own chat",
      auth.get_org_telegram(north)["chat_ids"] == ["42"]
      and auth.get_org_telegram(south)["chat_ids"] == ["77"]
      and auth.telegram_chat_owners() == {"42": {north}, "77": {south}})

billed = BillingStore(bdb)
billed.set_plan(north, "d5")
billed.set_plan(south, "d5")

built = build_notifiers(types.SimpleNamespace(
    smtp=None, outbox_dir=None, telegram=None, auth_db=adb, devices_db=wdb,
    billing={"db": bdb}, alert_log_db=None))
plat = next(n for n in built if isinstance(n, TelegramNotifier))
orgs = next(n for n in built if isinstance(n, OrgTelegramNotifier))
check("the engine wires billing into the company Telegram channel",
      orgs._billing_db == bdb and plat.auth_db == adb)
api = Api()
clock = [10_000.0]
plat.opener = orgs.opener = api
plat.now_fn = orgs.now_fn = lambda: clock[0]

st = (Mem().down("R1", 9_000, "North Site")
      .down("R2", 9_000, "South Site")
      .down("Ghost", 9_000, "Ghost Site"))


def fanout(items):
    plat.send(items)
    orgs.send(items)


def remind():
    plat.check_outage_reminders(st, ds)
    orgs.check_outage_reminders(st, ds)


def blob(chat):
    return "\n".join(m["text"] for m in api.sent if str(m["chat_id"]) == chat)


def still(chat):
    # One site says "Still offline:"; several say "N sites still offline".
    return [m["text"] for m in api.sent
            if str(m["chat_id"]) == chat and "still offline" in m["text"].lower()]


fanout([
    alert("R1", "North down"),
    alert("R2", "South down"),
    alert("R2", "South failover", key="wan_failover", sev=Severity.WARNING),
    alert("Ghost", "Ghost down"),
])
check("North's chat hears only North's router",
      "North down" in blob("42") and "Northwind" in blob("42")
      and "South" not in blob("42") and "Ghost" not in blob("42"))
check("South's chat hears only South's router",
      "South down" in blob("77") and "South failover" in blob("77")
      and "Southwind" in blob("77")
      and "North" not in blob("77") and "Ghost" not in blob("77"))
check("the operator chat, which is not a company's, hears every router",
      "North down" in blob("900") and "South down" in blob("900")
      and "Ghost down" in blob("900"))
check("North's chat is on the platform list and still did not get the fleet",
      not any(str(m["chat_id"]) == "42" and "South down" in m["text"]
              for m in api.sent)
      and not any(str(m["chat_id"]) == "42" and "Ghost down" in m["text"]
                  for m in api.sent))

remind()  # first sight arms the clocks; nothing is due yet
check("the first look at a down site does not remind immediately",
      still("42") == [] and still("77") == [] and still("900") == [])
clock[0] += 60
remind()
check("North's follow-up names only North's site",
      len(still("42")) == 1 and "North Site" in still("42")[0]
      and "Northwind" in still("42")[0]
      and "South" not in still("42")[0] and "Ghost" not in still("42")[0])
check("South's follow-up names only South's site",
      len(still("77")) == 1 and "South Site" in still("77")[0]
      and "North" not in still("77")[0] and "Ghost" not in still("77")[0])
check("the operator follow-up still names every down site",
      len(still("900")) == 1 and "North Site" in still("900")[0]
      and "South Site" in still("900")[0] and "Ghost Site" in still("900")[0])

# Suspend North. Their chat goes quiet, including the copy of that chat on
# the platform list. The operator chat keeps the outage.
before_north = blob("42")
billed.suspend(north)
check("suspension is the billing status the Suspend button writes",
      north in billed.suspended_orgs() and south not in billed.suspended_orgs())
fanout([
    alert("R1", "North hidden"),
    alert("R1", "North failover hidden", key="wan_failover",
          sev=Severity.WARNING),
    alert("R1", "North back hidden", recovery=True),
    alert("R2", "South still up"),
])
clock[0] += 60
remind()
check("a suspended company gets no alert, recovery, failover, or reminder",
      blob("42") == before_north
      and "hidden" not in blob("42")
      and "North hidden" not in blob("77"))
check("the other company is not silenced by someone else's suspension",
      "South still up" in blob("77") and len(still("77")) == 2
      and "North Site" not in still("77")[-1])
check("the operator chat still hears about the suspended company's router",
      "North hidden" in blob("900") and "North Site" in still("900")[-1])

# Reactivation does not replay what was dropped, and does not fire a
# follow-up in that same moment. A new alert goes out immediately.
billed.unsuspend(north)
check("the company is active again", north not in billed.suspended_orgs())
quiet = blob("42")
remind()
check("lifting the suspension does not dump a reminder or the missed alerts",
      blob("42") == quiet and "hidden" not in blob("42"))
fanout([
    alert("R1", "North after"),
    alert("R1", "North failover after", key="wan_failover",
          sev=Severity.WARNING),
])
check("alerts after reactivation are sent immediately, and only to that company",
      "North after" in blob("42") and "North failover after" in blob("42")
      and "hidden" not in blob("42")
      and "North after" not in blob("77"))
clock[0] += 60
remind()
check("follow-ups resume after one full interval, still only for own sites",
      "North Site" in still("42")[-1] and "South" not in still("42")[-1]
      and "hidden" not in blob("42")
      and len(still("42")) == 2)

# A chat already stored on two companies (a row written before claiming
# was exclusive) must not receive either company's routers.
blob_a = auth.db.execute(
    "SELECT telegram FROM orgs WHERE id=?", (north,)).fetchone()[0]
auth.db.execute("UPDATE orgs SET telegram=? WHERE id=?", (blob_a, south))
auth.db.commit()
check("the copied row really lists the same chat on both companies",
      auth.telegram_chat_owners().get("42") == {north, south})
api.sent.clear()
fanout([alert("R1", "North leaked"), alert("R2", "South leaked")])
remind()
clock[0] += 60
remind()
check("a chat connected to two companies receives nothing from either",
      blob("42") == "" and "leaked" not in blob("42")
      and "North leaked" in blob("900") and "South leaked" in blob("900"))
check("the refusal is logged without the bot token",
      any("more than one company" in m for m in grab.msgs)
      and not any(TOKEN in m for m in grab.msgs))

# Reconnecting that chat to one company resumes only that company's alerts.
auth.set_org_telegram(south, chat_ids=["77"], enabled=True, frequency=60)
api.sent.clear()
fanout([alert("R1", "North restored"), alert("R2", "South restored")])
check("once the chat belongs to one company again, only that company uses it",
      "North restored" in blob("42") and "South" not in blob("42")
      and "South restored" in blob("77") and "North" not in blob("77"))

page = platform_box(auth.get_setting("telegram"), "csrf")
check("the platform page says a company chat is not the fleet feed",
      "not sent other companies" in page and TOKEN not in page)

billed.close()
ds.close()
auth.close()

print()
if failures:
    print(f"{len(failures)} FAILED:")
    for f in failures:
        print(" -", f)
sys.exit(1 if failures else 0)
