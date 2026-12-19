"""Company-scoped REST API: keys, isolation, suspension, devices, commands.

Run:  python3 tests/company_api_test.py
"""
from __future__ import annotations

import http.cookiejar
import itertools
import json
import os
import sqlite3
import sys
import tempfile
import threading
import types
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import mikromon.push as push_pkg  # noqa: E402
from mikromon import web  # noqa: E402
from mikromon.auth import AuthStore  # noqa: E402
from mikromon.billing import BillingStore  # noqa: E402
from mikromon.config import DEFAULT_THRESHOLDS  # noqa: E402
from mikromon.devices_store import DevicesStore  # noqa: E402
from mikromon.metrics import MetricsStore  # noqa: E402
from mikromon.webguard import GuardedHTTPServer  # noqa: E402

FAILS = []
DEF = dict(DEFAULT_THRESHOLDS)


def check(name, ok):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILS.append(name)


def opener():
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def req(op, path, data=None, base=""):
    body = urllib.parse.urlencode(data).encode() if data else None
    try:
        r = op.open(urllib.request.Request(base + path, data=body), timeout=8)
        return getattr(r, "status", r.code), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def api(method, path, token=None, body=None, headers=None, base=""):
    data = None if body is None else json.dumps(body).encode()
    hdrs = dict(headers or {})
    if body is not None:
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs.setdefault("Authorization", "Bearer " + token)
    request = urllib.request.Request(
        base + path, data=data, headers=hdrs, method=method)
    try:
        r = urllib.request.urlopen(request, timeout=8)
        raw = r.read().decode("utf-8", "replace")
        return getattr(r, "status", r.code), raw, _json(raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        return e.code, raw, _json(raw)


def _json(raw):
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def csrf_of(body):
    import re
    m = re.search(r'name="csrf" value="([^"]+)"', body)
    return m.group(1) if m else ""


# ---- fake router -----------------------------------------------------------
class FakePath:
    def __init__(self, router, segs):
        self.r, self.segs = router, segs

    def __iter__(self):
        return iter([dict(x) for x in self.r.tables.setdefault(self.segs, [])])

    def add(self, **params):
        nid = f"*{next(self.r.ids)}"
        row = {".id": nid, **{k: str(v) for k, v in params.items()}}
        self.r.tables.setdefault(self.segs, []).append(row)
        self.r.log.append(("add", self.segs, dict(params)))
        return nid

    def update(self, **params):
        for x in self.r.tables.setdefault(self.segs, []):
            if x.get(".id") == params.get(".id"):
                x.update({k: str(v) for k, v in params.items() if k != ".id"})
        self.r.log.append(("set", self.segs, dict(params)))

    def remove(self, rid):
        rows = self.r.tables.setdefault(self.segs, [])
        self.r.tables[self.segs] = [x for x in rows if x.get(".id") != rid]
        self.r.log.append(("remove", self.segs, rid))

    def __call__(self, cmd, **params):
        self.r.log.append(("run", self.segs, cmd, dict(params)))
        if self.segs == ("system", "script") and cmd == "run":
            return iter([{"ret": "ok"}])
        return iter([])


class FakeRouter:
    def __init__(self):
        self.ids = itertools.count(100)
        self.log = []
        self.tables = {
            ("system", "resource"): [{
                "version": "7.15.3", "uptime": "3d",
                "total-hdd-space": "16777216",
                "free-hdd-space": "8388608",
            }],
            ("system", "identity"): [{"name": "HQ"}],
            ("system", "clock"): [{"date": "2026-10-13", "time": "20:41:10"}],
            ("system", "script"): [],
            ("system", "scheduler"): [],
            ("system", "history"): [],
            ("interface",): [
                {".id": "*1", "name": "ether1", "type": "ether",
                 "running": "true", "disabled": "false"},
            ],
            ("ip", "address"): [
                {".id": "*2", "address": "192.168.88.1/24",
                 "interface": "ether1"},
            ],
            ("ip", "route"): [],
            ("file",): [],
            ("user",): [{".id": "*9", "name": "admin", "password": "hidden"}],
        }


class FakeDevice:
    def __init__(self, router):
        self.router = router
        self.api = None

    def reachable(self, timeout=None, attempts=None):
        return True

    def connect(self):
        self.api = types.SimpleNamespace(
            path=lambda *s: FakePath(self.router, s), close=lambda: None)
        return self.api

    def close(self):
        self.api = None

    def fetch(self, datasets):
        from mikromon.device import DATASETS, Snapshot
        if self.api is None:
            self.connect()
        snap = Snapshot(handle=self)
        for name in datasets:
            path = DATASETS.get(name)
            if not path:
                continue
            try:
                snap.data[name] = list(self.api.path(*path))
            except Exception as exc:  # noqa: BLE001
                snap.data[name] = []
                snap.errors[name] = str(exc)
        return snap


ROUTER = FakeRouter()
_orig_rw = push_pkg.rw_device
push_pkg.rw_device = lambda cfg: FakeDevice(ROUTER)

tmp = tempfile.mkdtemp()
mdb, sfile, adb, ddb, bdb = (os.path.join(tmp, x) for x in
                            ("m.db", "state.json", "a.db", "d.db", "b.db"))
ms = MetricsStore(mdb)
ms.record([(1.0, "HQ-Router", "up", "", 1),
           (1.0, "HQ-Router", "cpu", "", 12),
           (1.0, "Other-Router", "up", "", 1)])
ms.close()
with open(sfile, "w") as fh:
    json.dump({"devices": {
        "HQ-Router": {"conditions": {
            "reachability": {"status": "ok"},
            "cpu": {"status": "problem", "level": "warn",
                    "title": "CPU load high", "since": 1.0},
        }, "facts": {"version": "7.15.3"}},
        "Other-Router": {"conditions": {
            "reachability": {"status": "ok"}}, "facts": {}},
        "Orphan": {"conditions": {}, "facts": {}},
    }}, fh)

print("API key store:")
a = AuthStore(adb)
acme = a.signup("owner@acme.test", "acme-pass-1", "Acme")
a.add_member(acme, "bob@acme.test", "bob-pass-1", devices=["HQ-Router"])
other = a.signup("zoe@other.test", "zoe-pass-1", "Other Co")
owner = a.get_user("owner@acme.test")
rec = a.create_api_key(acme, owner["id"], "Office automation")
raw_key = rec["key"]
check("raw key uses the company prefix", raw_key.startswith("emt_"))
rows = [dict(zip(["id", "key_hash", "prefix", "label"], r))
        for r in a.db.execute(
            "SELECT id, key_hash, prefix, label FROM api_keys")]
blob = json.dumps(rows)
check("only the hash is stored, never the raw key",
      raw_key not in blob and rows[0]["key_hash"] == AuthStore.hash_api_key(raw_key))
listed = a.list_api_keys(acme)
check("list shows label and prefix, not the raw key or hash",
      listed and listed[0]["label"] == "Office automation"
      and listed[0]["prefix"] == raw_key[:10]
      and raw_key not in json.dumps(listed)
      and "key_hash" not in listed[0])
looked = a.lookup_api_key(raw_key)
check("lookup finds the key and records last_used",
      looked and looked["org_id"] == acme and looked["last_used"])
check("a wrong token is not a key", a.lookup_api_key("emt_not-a-real-key-value") is None)
check("another company cannot revoke this key",
      a.revoke_api_key(other, rec["id"]) is False
      and a.lookup_api_key(raw_key) is not None)
a.close()

ds = DevicesStore(ddb)
ds.upsert({"name": "HQ-Router", "host": "1.1.1.1", "username": "admin",
           "password": "router-secret", "push_password": "push-secret"},
          DEF, org_id=acme)
ds.upsert({"name": "Other-Router", "host": "8.8.8.8", "username": "admin",
           "password": "other-secret"}, DEF, org_id=other)
ds.close()

BillingStore(bdb).close()

srv = GuardedHTTPServer(("127.0.0.1", 0), web.make_handler(
    mdb, sfile, AuthStore(adb), web.SessionManager(), secure_cookies=False,
    devices_db=ddb, defaults=DEF, billing_cfg={"db": bdb}, admin_2fa=False,
    rate_limit=False))
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()

try:
    print("UI key management:")
    op = opener()
    req(op, "/login", {"email": "owner@acme.test", "password": "acme-pass-1"},
        BASE)
    st, body = req(op, "/account", base=BASE)
    check("account page has the API keys section and usage docs",
          st == 200 and "API keys" in body and "Create API key" in body
          and "/api/v1/devices" in body and "curl" in body)
    check("listed key shows label and prefix, not the raw token",
          "Office automation" in body and raw_key[:10] in body
          and raw_key not in body)
    tok = csrf_of(body)
    st, created = req(op, "/account", {
        "csrf": tok, "action": "api_key_create", "label": "Zapier"}, BASE)
    check("creating a key shows the raw token once with a copy button",
          st == 200 and "will not be shown again" in created
          and "Copy" in created and "emt_" in created)
    import re
    m = re.search(r'id="emt-api-key"[^>]*value="([^"]+)"', created)
    ui_key = m.group(1) if m else ""
    check("the one-time page contains a usable key", ui_key.startswith("emt_"))
    st, body = req(op, "/account", base=BASE)
    check("the raw key is gone after leaving the creation page",
          ui_key not in body and "Zapier" in body)

    member = opener()
    req(member, "/login",
        {"email": "bob@acme.test", "password": "bob-pass-1"}, BASE)
    st, mbody = req(member, "/account", base=BASE)
    check("a member does not see company API key management",
          "Create API key" not in mbody)
    st, _ = req(member, "/account", {
        "csrf": csrf_of(mbody), "action": "api_key_create",
        "label": "Nope"}, BASE)
    check("a member cannot create a company API key", st == 403)

    print("auth failures:")
    st, raw, data = api("GET", "/api/v1/devices", base=BASE)
    check("missing key is 401", st == 401 and data and data.get("error") == "unauthorized")
    st, raw, data = api("GET", "/api/v1/devices", token="emt_totally-bogus-key-xx",
                        base=BASE)
    check("unknown key is 401", st == 401)
    st, raw, data = api("GET", "/api/v1/devices",
                        headers={"X-API-Key": raw_key}, base=BASE)
    check("X-API-Key is accepted", st == 200 and data and
          any(d["name"] == "HQ-Router" for d in data.get("devices") or []))

    print("device list, details, secrets:")
    st, raw, data = api("GET", "/api/v1/devices", token=raw_key, base=BASE)
    names = [d["name"] for d in (data or {}).get("devices") or []]
    check("list is limited to this company's devices",
          st == 200 and names == ["HQ-Router"])
    check("device passwords never appear in the list",
          "router-secret" not in raw and "push-secret" not in raw
          and "password_set" in raw)
    st, raw, data = api("GET", "/api/v1/devices/HQ-Router", token=raw_key,
                        base=BASE)
    check("device details include status and alerts",
          st == 200 and data and data.get("name") == "HQ-Router"
          and "status" in data and "alerts" in data)
    check("device details omit stored passwords",
          "router-secret" not in raw and "push-secret" not in raw)
    st, raw, data = api("GET", "/api/v1/devices/HQ-Router/status",
                        token=raw_key, base=BASE)
    check("status endpoint returns monitoring view",
          st == 200 and data and data.get("device") == "HQ-Router")
    st, raw, data = api("GET", "/api/v1/devices/HQ-Router/alerts",
                        token=raw_key, base=BASE)
    check("alerts endpoint lists current problems",
          st == 200 and data and any(
              (p.get("title") == "CPU load high")
              for p in data.get("alerts") or []))

    print("cross-company isolation:")
    st, raw, data = api("GET", "/api/v1/devices/Other-Router", token=raw_key,
                        base=BASE)
    check("another company's device is 404, not leaked",
          st == 404 and "other-secret" not in raw)
    st, raw, data = api("POST", "/api/v1/devices/Other-Router/command",
                        token=raw_key, body={"path": "/interface"}, base=BASE)
    check("commands cannot be sent to another company's device", st == 404)
    st, raw, data = api("DELETE", "/api/v1/devices/Other-Router",
                        token=raw_key, base=BASE)
    check("another company's device cannot be deleted", st == 404)
    ds = DevicesStore(ddb)
    check("the other company's device is still there",
          ds.org_of("Other-Router") == other)
    ds.close()
    st, raw, data = api("GET", "/api/v1/devices/Orphan", token=raw_key,
                        base=BASE)
    check("an unowned leftover name is 404", st == 404)

    # Superadmin of Acme still cannot see Other Co over the API.
    a = AuthStore(adb)
    check("the first company owner is the platform superadmin",
          a.get_user("owner@acme.test")["is_superadmin"])
    a.close()
    st, raw, data = api("GET", "/api/v1/devices", token=raw_key, base=BASE)
    names = [d["name"] for d in (data or {}).get("devices") or []]
    check("a superadmin's API key still cannot list another company's devices",
          "Other-Router" not in names and "HQ-Router" in names)

    print("device CRUD:")
    st, raw, data = api("POST", "/api/v1/devices", token=raw_key, body={
        "name": "Branch-1", "host": "9.9.9.9", "username": "api",
        "password": "new-secret"}, base=BASE)
    check("create returns 201 without the password",
          st == 201 and data and data.get("ok")
          and "new-secret" not in raw
          and (data.get("device") or {}).get("password_set") is True)
    st, raw, data = api("PATCH", "/api/v1/devices/Branch-1", token=raw_key,
                        body={"location": "Durban"}, base=BASE)
    check("update keeps the password and changes location",
          st == 200 and (data.get("device") or {}).get("location") == "Durban"
          and "new-secret" not in raw)
    ds = DevicesStore(ddb)
    check("updated device still has its password in the store",
          ds.raw("Branch-1")["password"] == "new-secret")
    ds.close()
    st, raw, data = api("PUT", "/api/v1/devices/Branch-1", token=raw_key,
                        body={"timeout": 45}, base=BASE)
    check("PUT updates the device",
          st == 200 and (data.get("device") or {}).get("timeout") == 45)

    print("live router reads and commands:")
    st, raw, data = api("GET", "/api/v1/devices/HQ-Router/interfaces",
                        token=raw_key, base=BASE)
    check("interfaces are read live from the router",
          st == 200 and data and any(
              r.get("name") == "ether1" for r in data.get("interfaces") or []))
    st, raw, data = api("GET", "/api/v1/devices/HQ-Router/snapshot",
                        token=raw_key, base=BASE)
    check("snapshot returns live datasets",
          st == 200 and data and "interface" in (data.get("snapshot") or {}))
    check("snapshot redacts router passwords",
          "hidden" not in raw)
    st, raw, data = api("POST", "/api/v1/devices/HQ-Router/command",
                        token=raw_key,
                        body={"path": "/interface", "command": "print"},
                        base=BASE)
    check("API path print returns structured rows",
          st == 200 and data and data.get("ok")
          and any(r.get("name") == "ether1" for r in data.get("rows") or []))
    st, raw, data = api("POST", "/api/v1/devices/HQ-Router/command",
                        token=raw_key,
                        body={"cli": "/interface print"}, base=BASE)
    check("CLI-style print works",
          st == 200 and data and data.get("action") == "print")
    st, raw, data = api("POST", "/api/v1/devices/HQ-Router/command",
                        token=raw_key,
                        body={"path": "/ip/address", "action": "add",
                              "params": {"address": "10.0.0.1/24",
                                         "interface": "ether1"}},
                        base=BASE)
    check("API add command returns the new id",
          st == 200 and data and data.get("id"))
    st, raw, data = api("POST", "/api/v1/devices/HQ-Router/script",
                        token=raw_key,
                        body={"source": ":put 1", "name": "ping-test"},
                        base=BASE)
    check("script source is executed on the company device",
          st == 200 and data and data.get("ran") is True)
    check("temporary script was added and run",
          any(e[0] == "add" and e[1] == ("system", "script") for e in ROUTER.log)
          and any(e[0] == "run" and e[1] == ("system", "script")
                  for e in ROUTER.log))

    print("feature read and push:")
    st, raw, data = api("GET", "/api/v1/devices/HQ-Router/features",
                        token=raw_key, base=BASE)
    slugs = [f["slug"] for f in (data or {}).get("features") or []]
    check("feature list includes scripts and interfaces",
          st == 200 and "scripts" in slugs and "interfaces" in slugs)
    st, raw, data = api("POST", "/api/v1/devices/HQ-Router/features/scripts",
                        token=raw_key, body={
                            "apply": False, "new_name": "hello",
                            "new_source": ":log info hi"}, base=BASE)
    check("feature push can dry-run",
          st == 200 and data and data.get("applied") is False)
    st, raw, data = api("POST", "/api/v1/devices/HQ-Router/features/scripts",
                        token=raw_key, body={
                            "apply": True, "new_name": "hello",
                            "new_source": ":log info hi"}, base=BASE)
    check("feature push can apply",
          st == 200 and data and data.get("applied") is True)

    print("delete:")
    st, raw, data = api("DELETE", "/api/v1/devices/Branch-1", token=raw_key,
                        base=BASE)
    check("company device can be deleted",
          st == 200 and data and data.get("deleted") == "Branch-1")
    ds = DevicesStore(ddb)
    check("deleted device is gone from the store", ds.raw("Branch-1") is None)
    ds.close()

    print("revocation:")
    a = AuthStore(adb)
    keys = a.list_api_keys(acme)
    zap = next(k for k in keys if k["label"] == "Zapier")
    a.close()
    st, body = req(op, "/account", base=BASE)
    st, _ = req(op, "/account", {
        "csrf": csrf_of(body), "action": "api_key_revoke",
        "key_id": str(zap["id"])}, BASE)
    st, raw, data = api("GET", "/api/v1/devices", token=ui_key, base=BASE)
    check("a revoked key is refused", st == 401)
    st, body = req(op, "/account", base=BASE)
    check("revoked key disappears from the account list",
          "Zapier" not in body)

    print("suspended company:")
    bs = BillingStore(bdb)
    bs.suspend(acme)
    bs.close()
    st, raw, data = api("GET", "/api/v1/devices", token=raw_key, base=BASE)
    check("a suspended company is blocked with 402",
          st == 402 and data and data.get("error") == "account_suspended")
    st, raw, data = api("POST", "/api/v1/devices/HQ-Router/command",
                        token=raw_key, body={"path": "/interface"}, base=BASE)
    check("commands are blocked while the company is suspended", st == 402)

    print("other company key still works:")
    zoe = opener()
    req(zoe, "/login", {"email": "zoe@other.test", "password": "zoe-pass-1"},
        BASE)
    st, zbody = req(zoe, "/account", base=BASE)
    st, zcreated = req(zoe, "/account", {
        "csrf": csrf_of(zbody), "action": "api_key_create",
        "label": "Other"}, BASE)
    m = re.search(r'id="emt-api-key"[^>]*value="([^"]+)"', zcreated)
    zkey = m.group(1) if m else ""
    st, raw, data = api("GET", "/api/v1/devices", token=zkey, base=BASE)
    names = [d["name"] for d in (data or {}).get("devices") or []]
    check("the other company's key sees only its own devices",
          st == 200 and names == ["Other-Router"])
    st, raw, data = api("GET", "/api/v1/devices/HQ-Router", token=zkey,
                        base=BASE)
    check("the other company's key cannot read Acme's router", st == 404)

finally:
    srv.shutdown()
    srv.server_close()
    push_pkg.rw_device = _orig_rw

print()
if FAILS:
    print(f"FAILED: {len(FAILS)}: {', '.join(FAILS)}")
    sys.exit(1)
print("ALL COMPANY API TESTS PASSED")
