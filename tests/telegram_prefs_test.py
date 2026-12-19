"""Per-company Telegram message preferences: defaults, mapping, filtering,
company isolation, follow-up reminders, recoveries, and UI save/load.

Run:  python tests/telegram_prefs_test.py
"""
from __future__ import annotations

import http.cookiejar
import json
import os
import re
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
from mikromon.billing import BillingStore  # noqa: E402
from mikromon.config import DEFAULT_THRESHOLDS  # noqa: E402
from mikromon.devices_store import DevicesStore  # noqa: E402
from mikromon.metrics import MetricsStore  # noqa: E402
from mikromon.notify.org_email import OrgEmailNotifier  # noqa: E402
from mikromon.notify.org_telegram import OrgTelegramNotifier  # noqa: E402
from mikromon.notify.telegram import TelegramNotifier  # noqa: E402
from mikromon.notify.telegram_prefs import (  # noqa: E402
    CATEGORY_IDS, alert_allowed, category_for, default_prefs, filter_alerts,
    followups_allowed, normalize_prefs, prefs_from_form)
from mikromon.web_org_telegram import save_prefs, settings_box  # noqa: E402
from mikromon.web_telegram import (save_from_form as save_platform,  # noqa: E402
                                  settings_box as platform_box)

failures = []
TOKEN = "111:SECRETTOKEN"


def check(name, ok):
    print(("PASS: " if ok else "FAIL: ") + name)
    if not ok:
        failures.append(name)


def ns(payload):
    raw = json.dumps(payload).encode()
    return types.SimpleNamespace(read=lambda: raw)


class Api:
    def __init__(self):
        self.sent = []

    def __call__(self, req, timeout=10):
        if req.full_url.endswith("/sendMessage"):
            self.sent.append(json.loads(req.data))
            return ns({"ok": True})
        if req.full_url.endswith("/getMe"):
            return ns({"ok": True, "result": {"username": "EasyBot"}})
        raise AssertionError("unexpected " + req.full_url)


def alert(device, key, title, recovery=False, sev=Severity.WARNING):
    return Alert(device=device, key=key, severity=sev, title=title,
                 cause="why", recovery=recovery)


def texts(api, chat):
    return [m["text"] for m in api.sent if str(m["chat_id"]) == str(chat)]


# ---------------------------------------------------------------------------
# every real alert key maps to a category
MAP = {
    "reachability": "reachability",
    "fleet_unreachable": "reachability",
    "api_error": "api_error",
    "wan_failover": "wan",
    "internet_down": "wan",
    "wan_link:1": "wan",
    "wan_traffic:ether1:rx": "traffic",
    "wan_traffic:ether1:tx": "traffic",
    "wan_traffic_low:ether1": "traffic",
    "reboot": "resources",
    "version_change": "resources",
    "cpu": "resources",
    "cpu_anomaly": "resources",
    "memory": "resources",
    "memory_anomaly": "resources",
    "storage": "resources",
    "config_unsaveable": "resources",
    "temperature": "resources",
    "iface_down:ether2": "interfaces",
    "iface_flap:ether2": "interfaces",
    "security:abc": "security",
    "security:sess:abc": "security",
    "security:hist:abc": "security",
    "router_user:backdoor": "security",
    "router_user_gone:monitor": "security",
    "login_list_unreadable": "security",
    "dhcp_new:AA:BB:CC:DD:EE:FF": "clients",
    "client_count": "clients",
    "client_count_low": "clients",
    "something_new": "other",
}
check("every known alert key maps to its category",
      all(category_for(k) == v for k, v in MAP.items()))
check("no mapped category is missing from the checkbox list",
      set(MAP.values()) <= set(CATEGORY_IDS) and "recovery" in CATEGORY_IDS)

check("no saved filter means every category is on",
      normalize_prefs(None) == default_prefs()
      and all(default_prefs().values())
      and normalize_prefs({}) == default_prefs())
check("an explicit false turns only that category off",
      normalize_prefs({"wan": False})["wan"] is False
      and normalize_prefs({"wan": False})["reachability"] is True)
form_off = prefs_from_form({"tg_pref_wan": "1", "prefs_saved": "1"})
check("unchecked boxes in a saved form are off",
      form_off["wan"] is True and form_off["cpu" if "cpu" in form_off else "resources"] is False
      and form_off["recovery"] is False)

down = alert("R1", "reachability", "Device UNREACHABLE", sev=Severity.CRITICAL)
back = alert("R1", "reachability", "Device reachable again", recovery=True,
             sev=Severity.CRITICAL)
cpu = alert("R1", "cpu", "CPU WARNING: 95%")
check("default prefs allow the alert and its recovery",
      alert_allowed(down, None) and alert_allowed(back, None)
      and alert_allowed(cpu, None))
check("turning a type off drops the alert and its recovery",
      not alert_allowed(down, {"reachability": False})
      and not alert_allowed(back, {"reachability": False})
      and alert_allowed(cpu, {"reachability": False}))
check("turning recoveries off keeps the fault and drops the all-clear",
      alert_allowed(down, {"recovery": False})
      and not alert_allowed(back, {"recovery": False}))
check("follow-ups follow the offline toggle",
      followups_allowed(None) and not followups_allowed({"reachability": False})
      and followups_allowed({"wan": False}))
check("filter_alerts keeps only allowed items",
      [a.key for a in filter_alerts([down, cpu], {"resources": False})]
      == ["reachability"])

# ---------------------------------------------------------------------------
# storage: default, save, isolation, other fields preserved
tmp = tempfile.mkdtemp()
adb = os.path.join(tmp, "auth.db")
wdb = os.path.join(tmp, "devices.db")
auth = AuthStore(adb)
org_a = auth.signup("a@prefs.test", "secret123", "Alpha")
org_b = auth.signup("b@prefs.test", "secret123", "Beta")
auth.set_setting("telegram", {"bot_token": TOKEN, "chat_ids": ["900"],
                              "enabled": True, "min_severity": "WARNING",
                              "org_id": org_a, "frequency": 60})
auth.set_org_telegram(org_a, chat_ids=["42"], enabled=True, frequency=60)
auth.set_org_telegram(org_b, chat_ids=["77"], enabled=True, frequency=60)

check("a company with no saved filter reads every type on",
      auth.get_org_telegram(org_a)["message_types"] == default_prefs())
raw = auth.db.execute("SELECT telegram FROM orgs WHERE id=?",
                      (org_a,)).fetchone()[0]
opened = auth._open_telegram_blob(raw)
check("an unsaved filter is not written into the sealed blob",
      "message_types" not in opened)

saved = auth.set_org_telegram(org_a, message_types={"wan": False,
                                                    "recovery": False})
check("saving a filter stores the full map and leaves chats and interval",
      saved["message_types"]["wan"] is False
      and saved["message_types"]["recovery"] is False
      and saved["message_types"]["reachability"] is True
      and saved["chat_ids"] == ["42"] and saved["frequency"] == 60
      and saved["enabled"] is True)
check("company B still has every type on",
      auth.get_org_telegram(org_b)["message_types"] == default_prefs())

auth.set_org_telegram(org_a, enabled=False)
kept = auth.get_org_telegram(org_a)
check("saving other Telegram fields keeps the filter",
      kept["enabled"] is False and kept["message_types"]["wan"] is False)
auth.set_org_telegram(org_a, enabled=True)

legacy = AuthStore(os.path.join(tmp, "legacy.db"))
legacy_org = legacy.signup("c@prefs.test", "secret123", "Gamma")
legacy.db.execute(
    "UPDATE orgs SET telegram = ? WHERE id = ?",
    (json.dumps({"chat_ids": ["5"], "enabled": True}), legacy_org))
legacy.db.commit()
check("an older row with no message_types reads as every type on",
      legacy.get_org_telegram(legacy_org)["message_types"] == default_prefs()
      and legacy.get_org_telegram(legacy_org)["chat_ids"] == ["5"])
legacy.close()

# ---------------------------------------------------------------------------
# OrgTelegramNotifier filtering
ds = DevicesStore(wdb)
ds.upsert({"name": "R1", "host": "10.0.0.1"}, {}, org_id=org_a)
ds.upsert({"name": "R2", "host": "10.0.0.2"}, {}, org_id=org_b)
ds.close()

api = Api()
notes = OrgTelegramNotifier(adb, wdb, opener=api)
wan = alert("R1", "wan_failover", "Primary WAN down")
login = alert("R1", "router_user:backdoor", "New login created")
auth.set_org_telegram(org_a, message_types=default_prefs())
notes.send([down, wan, login])
check("with no saved filter the company still gets offline, WAN, and login",
      any("UNREACHABLE" in t for t in texts(api, "42"))
      and any("Primary WAN down" in t for t in texts(api, "42"))
      and any("New login" in t for t in texts(api, "42")))

auth.set_org_telegram(org_a, message_types={
    **default_prefs(), "wan": False, "recovery": True})
api.sent.clear()
notes.send([down, wan, login, back])
got = "\n".join(texts(api, "42"))
check("a disabled WAN type is not sent, enabled types still are",
      "UNREACHABLE" in got and "New login" in got
      and "Primary WAN down" not in got
      and "reachable again" in got)
api.sent.clear()
notes.send([alert("R1", "wan_failover", "WAN restored", recovery=True)])
check("a recovery of a disabled type is not sent",
      texts(api, "42") == [])

auth.set_org_telegram(org_a, message_types={
    **default_prefs(), "recovery": False})
api.sent.clear()
notes.send([down, back, wan])
got = "\n".join(texts(api, "42"))
check("recovery toggle off drops all-clears and keeps fault alerts",
      "UNREACHABLE" in got and "Primary WAN down" in got
      and "reachable again" not in got)

auth.set_org_telegram(org_a, message_types=default_prefs())
api.sent.clear()
notes.send([alert("R2", "wan_failover", "Beta WAN down"), down])
check("company A's restored filter does not change company B",
      any("UNREACHABLE" in t for t in texts(api, "42"))
      and any("Beta WAN down" in t for t in texts(api, "77"))
      and not any("Beta" in t for t in texts(api, "42")))

auth.set_org_telegram(org_b, message_types={**default_prefs(), "wan": False})
api.sent.clear()
notes.send([alert("R2", "wan_failover", "Beta WAN hidden"),
            alert("R2", "reachability", "Beta UNREACHABLE",
                  sev=Severity.CRITICAL),
            wan])
check("company B's WAN filter does not hide company A's WAN alert",
      any("Primary WAN down" in t for t in texts(api, "42"))
      and any("Beta UNREACHABLE" in t for t in texts(api, "77"))
      and not any("Beta WAN hidden" in t for t in texts(api, "77")))

# follow-up reminders
class Mem:
    def __init__(self):
        self.data = {"devices": {}}

    def down(self, name, since, identity=""):
        self.data["devices"][name] = {
            "conditions": {"reachability": {"status": "problem",
                                            "since": since}},
            "facts": {"identity": identity or name, "host": "10.0.0.1"},
        }
        return self


clock = [10_000.0]
st = Mem().down("R1", 9_000, "Alpha Site").down("R2", 9_000, "Beta Site")
auth.set_org_telegram(org_a, message_types={
    **default_prefs(), "reachability": False}, frequency=60)
auth.set_org_telegram(org_b, message_types=default_prefs(), frequency=60)
api.sent.clear()
notes = OrgTelegramNotifier(adb, wdb, opener=api, now_fn=lambda: clock[0])
ds = DevicesStore(wdb)
notes.check_outage_reminders(st, ds)
clock[0] += 60
notes.check_outage_reminders(st, ds)
check("follow-ups stop when offline alerts are off, and the other company still reminds",
      not any("still offline" in t.lower() for t in texts(api, "42"))
      and any("still offline" in t.lower() and "Beta Site" in t
              for t in texts(api, "77")))
ds.close()

auth.set_org_telegram(org_a, message_types=default_prefs(), frequency=60)
api.sent.clear()
notes = OrgTelegramNotifier(adb, wdb, opener=api, now_fn=lambda: clock[0])
ds = DevicesStore(wdb)
notes.check_outage_reminders(st, ds)
clock[0] += 60
notes.check_outage_reminders(st, ds)
check("turning offline alerts back on resumes follow-ups after one interval",
      any("Alpha Site" in t and "still offline" in t.lower()
          for t in texts(api, "42")))
ds.close()

# suspended company still silent even with every type on
bdb = os.path.join(tmp, "billing.db")
billed = BillingStore(bdb)
billed.set_plan(org_a, "d5")
billed.suspend(org_a)
quiet = Api()
OrgTelegramNotifier(adb, wdb, billing_db=bdb, opener=quiet).send([down])
check("a suspended company still receives nothing", quiet.sent == [])
billed.unsuspend(org_a)
billed.db.close()

# email is not filtered by Telegram prefs
auth.set_org_telegram(org_a, message_types={**default_prefs(),
                                            "reachability": False})
auth.set_alert_emails(org_a, ["it@alpha.test"])
from mikromon.config import SmtpConfig  # noqa: E402
import mikromon.notify.org_email as org_email  # noqa: E402
mailed = []
real_send = org_email._smtp_send
org_email._smtp_send = lambda cfg, msg: mailed.append(msg)
try:
    OrgEmailNotifier(
        SmtpConfig(host="smtp.example.test", port=587,
                   from_addr="alerts@example.test"), adb, wdb).send([down])
finally:
    org_email._smtp_send = real_send
check("turning a Telegram type off does not stop the email alert",
      mailed and "UNREACHABLE" in mailed[0].as_string())

# ---------------------------------------------------------------------------
# platform TelegramNotifier uses the platform filter, not a company's
auth.set_org_telegram(org_a, message_types=default_prefs())
auth.set_setting("telegram", {
    "bot_token": TOKEN, "chat_ids": ["900"], "enabled": True,
    "min_severity": "WARNING", "org_id": org_a, "frequency": 60,
    "message_types": {**default_prefs(), "resources": False,
                      "recovery": False}})
plat_api = Api()
plat = TelegramNotifier(auth_db=adb, devices_db=wdb, opener=plat_api)
plat.send([cpu, down, back])
got = "\n".join(texts(plat_api, "900"))
check("platform chat drops a disabled type and recoveries, keeps others",
      "UNREACHABLE" in got and "CPU WARNING" not in got
      and "reachable again" not in got)

# company filter does not apply to the platform chat, and vice versa
auth.set_org_telegram(org_a, message_types={**default_prefs(),
                                            "reachability": False})
org_api = Api()
wan_a = alert("R1", "wan_failover", "Alpha WAN still on")
OrgTelegramNotifier(adb, wdb, opener=org_api).send([down, wan_a])
plat_api.sent.clear()
plat.send([down, wan_a])
check("company offline-off does not silence the platform chat",
      not any("UNREACHABLE" in t for t in texts(org_api, "42"))
      and any("Alpha WAN still on" in t for t in texts(org_api, "42"))
      and any("UNREACHABLE" in t for t in texts(plat_api, "900")))
check("company chat still receives WAN while the platform chat has other filters",
      any("Alpha WAN still on" in t for t in texts(org_api, "42")))

# unscoped notifier (no auth db) still sends when no filter is present
plain = Api()
TelegramNotifier(settings={"bot_token": TOKEN, "chat_ids": ["1"],
                           "min_severity": Severity.WARNING},
                 opener=plain).send([cpu])
check("a notifier with no saved filter still sends",
      plain.sent and "CPU WARNING" in plain.sent[0]["text"])
plain = Api()
TelegramNotifier(settings={"bot_token": TOKEN, "chat_ids": ["1"],
                           "min_severity": Severity.WARNING,
                           "message_types": {"resources": False}},
                 opener=plain).send([cpu, down])
check("a fixed settings filter drops only the disabled type",
      plain.sent and "UNREACHABLE" in plain.sent[0]["text"]
      and "CPU WARNING" not in plain.sent[0]["text"])

# platform follow-ups
auth.set_setting("telegram", {
    "bot_token": TOKEN, "chat_ids": ["900"], "enabled": True,
    "min_severity": "WARNING", "org_id": org_a, "frequency": 60,
    "message_types": {**default_prefs(), "reachability": False}})
clock[0] = 20_000.0
plat = TelegramNotifier(auth_db=adb, devices_db=wdb, opener=plat_api,
                        now_fn=lambda: clock[0])
plat_api.sent.clear()
ds = DevicesStore(wdb)
st = Mem().down("R1", 19_000, "Alpha Site")
plat.check_outage_reminders(st, ds)
clock[0] += 60
plat.check_outage_reminders(st, ds)
check("platform follow-ups stop when offline alerts are off",
      not any("still offline" in t.lower() for t in texts(plat_api, "900")))
ds.close()

# saving platform token/chats keeps the filter
save_platform(auth, {"bot_token": "", "chat_ids": "900",
                     "min_severity": "WARNING", "enabled": "1"},
              org_id=org_a)
check("saving platform chats keeps the message filter",
      auth.get_setting("telegram")["message_types"]["reachability"] is False
      and auth.get_setting("telegram")["bot_token"] == TOKEN)

# ---------------------------------------------------------------------------
# UI: boxes, save, reload
site = tempfile.mkdtemp()
P = {k: os.path.join(site, v) for k, v in (
    ("auth", "auth.db"), ("metrics", "metrics.db"), ("state", "state.json"),
    ("devices", "devices.db"))}
MetricsStore(P["metrics"]).close()
with open(P["state"], "w") as fh:
    fh.write("{}")
web_auth = AuthStore(P["auth"])
web_auth.signup("boss@prefs.test", "secret123", "PrefsCo")
boss = web_auth.get_user("boss@prefs.test")
web_auth.db.execute("UPDATE users SET is_superadmin=1 WHERE id=?",
                    (boss["id"],))
web_auth.db.commit()
web_auth.set_setting("telegram", {
    "bot_token": TOKEN, "chat_ids": ["900"], "enabled": True,
    "min_severity": "WARNING", "org_id": boss["org_id"]})
web_auth.set_org_telegram(boss["org_id"], chat_ids=["42"], enabled=True)

srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
    P["metrics"], P["state"], web_auth, web.SessionManager(),
    secure_cookies=False, devices_db=P["devices"],
    defaults=dict(DEFAULT_THRESHOLDS), admin_2fa=False, telegram_cfg=None))
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()
op = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def req(path, data=None):
    body = urllib.parse.urlencode(data).encode() if data else None
    try:
        r = op.open(urllib.request.Request(BASE + path, data=body), timeout=15)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def checked(page, cid):
    return bool(re.search(
        r'name="tg_pref_%s" value="1" checked' % re.escape(cid), page))


try:
    req("/login", {"email": "boss@prefs.test", "password": "secret123"})
    _, page = req("/account")
    csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    check("Account → Telegram alerts lists every category, all checked",
          "Which messages to send" in page
          and all(checked(page, cid) for cid in CATEGORY_IDS)
          and "Device offline / unreachable" in page
          and "WAN failover" in page
          and "Traffic anomalies" in page
          and "Security &amp; login" in page
          and "CPU / memory" in page
          and "Recovery messages" in page
          and TOKEN not in page)

    off = {"csrf": csrf, "action": "prefs", "prefs_saved": "1",
           "tg_pref_reachability": "1", "tg_pref_api_error": "1",
           "tg_pref_wan": "1", "tg_pref_security": "1",
           "tg_pref_interfaces": "1", "tg_pref_clients": "1",
           "tg_pref_other": "1", "tg_pref_recovery": "1"}
    # traffic and resources left unchecked
    _, page = req("/account/telegram", off)
    got = web_auth.get_org_telegram(boss["org_id"])["message_types"]
    check("saving company preferences turns the unchecked types off",
          got["traffic"] is False and got["resources"] is False
          and got["wan"] is True and got["reachability"] is True
          and "preferences saved" in page.lower())
    _, page = req("/account")
    check("the company page reloads with those boxes unchecked",
          not checked(page, "traffic") and not checked(page, "resources")
          and checked(page, "wan") and checked(page, "recovery"))

    _, page = req("/account/telegram", {
        "csrf": csrf, "action": "save", "tg_chat_ids": "42",
        "tg_enabled": "1"})
    got = web_auth.get_org_telegram(boss["org_id"])["message_types"]
    check("saving chats does not reset the message preferences",
          got["traffic"] is False and got["resources"] is False
          and web_auth.get_org_telegram(boss["org_id"])["chat_ids"] == ["42"])

    _, page = req("/superadmin")
    csrf_sa = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    check("Super Admin → Platform → Telegram alerts has the same categories",
          "Which messages to send" in page
          and all(checked(page, cid) for cid in CATEGORY_IDS)
          and TOKEN not in page)
    _, page = req("/superadmin/telegram", {
        "csrf": csrf_sa, "set_prefs": "1", "prefs_saved": "1",
        "tg_pref_reachability": "1", "tg_pref_wan": "1",
        "tg_pref_recovery": "1"})
    plat_prefs = web_auth.get_setting("telegram").get("message_types") or {}
    check("saving platform preferences stores the unchecked types as off",
          plat_prefs.get("security") is False
          and plat_prefs.get("reachability") is True
          and plat_prefs.get("wan") is True
          and "preferences saved" in page.lower())
    _, page = req("/superadmin")
    check("the platform page reloads with those boxes unchecked",
          not checked(page, "security") and not checked(page, "resources")
          and checked(page, "reachability") and checked(page, "wan"))
    check("the company's own filter is unchanged by the platform save",
          web_auth.get_org_telegram(boss["org_id"])["message_types"]["traffic"]
          is False
          and web_auth.get_org_telegram(boss["org_id"])["message_types"]["security"]
          is True)

    box = settings_box(web_auth, boss["org_id"], "csrf")
    check("the company settings box helper includes the preference form",
          'action="/account/telegram"' in box
          and 'name="tg_pref_wan"' in box)
    pbox = platform_box(web_auth.get_setting("telegram"), "csrf",
                        company="PrefsCo")
    check("the platform settings box helper includes the preference form",
          'name="set_prefs"' in pbox and 'name="tg_pref_recovery"' in pbox)

    ok, text = save_prefs(web_auth, boss["org_id"], {
        "tg_pref_" + cid: "1" for cid in CATEGORY_IDS})
    check("turning every company type back on is stored",
          ok and web_auth.get_org_telegram(boss["org_id"])["message_types"]
          == default_prefs() and "every alert type is on" in text.lower())
finally:
    srv.shutdown()
    web_auth.close()

auth.close()

print()
if failures:
    print(f"{len(failures)} FAILED:")
    for f in failures:
        print(" -", f)
sys.exit(1 if failures else 0)
