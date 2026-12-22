"""The mikromon WireGuard interface stays active, and WinBox logins work
from anywhere.

Covers:
  * a disabled / port-clashing mikromon interface is brought back up
  * zero-touch provisioning restores the tunnel input rule and opens WinBox
  * the paste script re-enables the interface and clears WinBox locks
  * temporary logins are not source-locked by default, and WinBox is opened
  * the Interfaces tab reads RouterOS yes/true/bool running flags

Run:  python3 tests/mikromon_iface_winbox_test.py
"""
from __future__ import annotations

import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import web
from mikromon.push import features as F
from mikromon.push.runner import Pusher

FAILS = []


def check(name, ok):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILS.append(name)


class FakeApi:
    def __init__(self, state=None):
        self.state = state or {}
        self.executed = []
        self._n = 0

    def fetch(self, path):
        return [dict(r) for r in self.state.get(tuple(path), [])]

    def execute(self, op):
        self.executed.append(op)
        rows = self.state.setdefault(tuple(op.path), [])
        if op.action == "add":
            self._n += 1
            row = dict(op.params)
            row[".id"] = f"*{self._n}"
            rows.append(row)
            return row[".id"]
        if op.action == "set":
            for r in rows:
                if r.get(".id") == op.params.get(".id"):
                    r.update({k: v for k, v in op.params.items() if k != ".id"})
            return None
        if op.action == "remove":
            self.state[tuple(op.path)] = [
                r for r in rows if r.get(".id") != op.params[".id"]]
            return None
        if op.action == "run":
            return [{"ran": dict(op.params)}]
        raise RuntimeError(op.action)


WG = ("interface", "wireguard")
WGP = ("interface", "wireguard", "peers")
IPA = ("ip", "address")
FW = ("ip", "firewall", "filter")
SVC = ("ip", "service")
USER = ("user",)

print("mikromon interface active-state:")

# Port clash: remote-users sat on 13231 first, so mikromon cannot bind.
clash = FakeApi({
    WG: [
        {".id": "*m", "name": "mikromon", "listen-port": "13231",
         "disabled": "false", "running": "false", "mtu": "1280",
         "public-key": "RPUB=", "comment": "mikromon:tunnel:if"},
        {".id": "*u", "name": "mikromon-users", "listen-port": "13231",
         "disabled": "false", "comment": "mikromon:vpnusers:if"},
    ],
    FW: [{".id": "*in", "comment": "mikromon:vpnusers:in",
          "dst-port": "13231"}],
})
heal = F._hub_tunnel_heal_ops(clash)
check("a remote-user interface on UDP 13231 is moved off the management port",
      any(o.path == WG and o.action == "set"
          and o.params.get(".id") == "*u"
          and o.params.get("listen-port") == "13232" for o in heal))
check("...and its handshake firewall rule follows the new port",
      any(o.path == FW and o.params.get("dst-port") == "13232" for o in heal))

disabled = FakeApi({
    WG: [{".id": "*m", "name": "mikromon", "listen-port": "13231",
          "disabled": "true", "mtu": "1280", "comment": "mikromon:tunnel:if"}],
    IPA: [{".id": "*a", "address": "10.10.0.2/16", "interface": "mikromon",
           "disabled": "true", "comment": "mikromon:tunnel:addr"}],
    FW: [{".id": "*fw", "comment": "mikromon:tunnel:fw", "disabled": "true"}],
})
heal_d = F._hub_tunnel_heal_ops(disabled)
check("a disabled mikromon interface is re-enabled",
      any(o.path == WG and o.params.get("disabled") == "no" for o in heal_d))
check("a disabled tunnel address is re-enabled",
      any(o.path == IPA and o.params.get("disabled") == "no" for o in heal_d))
check("a disabled tunnel firewall accept rule is re-enabled",
      any(o.path == FW and o.params.get("disabled") == "no" for o in heal_d))

missing_fw = FakeApi({
    WG: [{".id": "*m", "name": "mikromon", "listen-port": "13231",
          "disabled": "no", "mtu": "1280"}],
    FW: [],
})
heal_fw = F._hub_tunnel_heal_ops(missing_fw)
check("zero-touch / hub-tunnel heal adds the missing tunnel input accept rule",
      any(o.action == "add" and o.path == FW
          and o.params.get("comment") == "mikromon:tunnel:fw"
          and o.params.get("in-interface") == "mikromon" for o in heal_fw))

# Repair must treat RouterOS yes/no the same as true/false.
rep_api = FakeApi({
    ("system", "resource"): [{"version": "7.14.3"}],
    WG: [{".id": "*i", "name": "mikromon", "disabled": "yes",
          "listen-port": "13231", "mtu": "1280", "public-key": "RPUB="}],
    WGP: [{".id": "*p", "interface": "mikromon",
           "comment": "mikromon:tunnel:hub",
           "endpoint-address": "102.36.140.219", "endpoint-port": "51820",
           "persistent-keepalive": "25s", "last-handshake": "10s"}],
    FW: [{".id": "*fw", "comment": "mikromon:tunnel:fw", "disabled": "no"}],
})
rep = F.wireguard_repair(rep_api)
check("repair re-enables an interface whose disabled flag is 'yes'",
      any(o.action == "set" and o.params.get("disabled") == "no"
          for o in rep_api.executed)
      and rep["status"] == "repaired")

print("WinBox credentials from anywhere:")

locked_svc = FakeApi({
    SVC: [{".id": "*w", "name": "winbox", "disabled": "true",
           "address": "41.1.2.3/32"}],
})
ops = F.winbox_anywhere_ops(locked_svc)
check("a disabled, address-locked WinBox service is opened to anywhere",
      len(ops) == 1 and ops[0].params.get("disabled") == "no"
      and ops[0].params.get("address") == "")

ros724 = FakeApi({
    SVC: [{".id": "*w", "name": "winbox", "disabled": "false",
           "address": "", "available-from": "192.168.88.0/24"}],
})
ops724 = F.winbox_anywhere_ops(ros724)
check("RouterOS 7.24 available-from locks are cleared too",
      len(ops724) == 1 and ops724[0].params.get("available-from") == "")

open_svc = FakeApi({
    SVC: [{".id": "*w", "name": "winbox", "disabled": "false", "address": ""}],
})
check("an already-open WinBox service is left alone",
      F.winbox_anywhere_ops(open_svc) == [])

# Zero-touch provisioning opens WinBox and clears a leftover user address lock.
pa = FakeApi({
    USER: [{".id": "*usr", "name": "mikromon", "group": "full",
            "address": "192.168.88.0/24", "comment": "mikromon-managed"}],
    SVC: [
        {".id": "*api", "name": "api", "disabled": "false"},
        {".id": "*wb", "name": "winbox", "disabled": "true",
         "address": "10.0.0.0/8"},
        {".id": "*www", "name": "www", "disabled": "true"},
    ],
    WG: [], WGP: [], IPA: [], FW: [],
})
F.provision_apply(pa, "Branch", "mikromon", "pw1234567890", harden=False,
                  hub_pubkey="HUB=", hub_ip="102.36.140.219",
                  tunnel_ip="10.10.0.9")
check("provision_apply enables WinBox and clears its address lock",
      any(o.path == SVC and o.params.get(".id") == "*wb"
          and o.params.get("disabled") == "no"
          and o.params.get("address") == "" for o in pa.executed))
check("provision_apply clears a source lock on the management login",
      any(o.path == USER and o.action == "set"
          and o.params.get("address") == "" for o in pa.executed))
check("provision_apply creates the tunnel input accept rule",
      any(o.action == "add" and o.path == FW
          and o.params.get("comment") == "mikromon:tunnel:fw"
          for o in pa.executed))
check("provision_apply creates an enabled mikromon interface",
      any(o.action == "add" and o.path == WG
          and o.params.get("name") == "mikromon"
          and o.params.get("disabled") == "no" for o in pa.executed))

# Paste script
script = web._provision_script(
    "R", {"host": "1.1.1.1"}, "mikromon", "pw1234567890",
    hub_ip="102.36.140.219", hub_pubkey="HUBKEY=", wg_priv="PRIV=",
    tunnel_ip="10.10.0.2", subnet="10.10.0.0/24", lock_api=True)
check("paste script enables WinBox even when hardening is on",
      "/ip service set winbox disabled=no" in script)
check("paste script clears the WinBox address lock",
      '/ip service set winbox address=""' in script)
check("paste script re-enables the mikromon interface",
      "disabled=no listen-port=$mmlisten" in script)
check("paste script re-enables a disabled tunnel firewall rule",
      '/ip firewall filter set [find comment="mikromon:tunnel:fw"] disabled=no'
      in script)
check("paste script clears a source lock on the management login",
      'group=full address=""' in script)
check("paste script still locks only the API to the tunnel, not WinBox",
      "available-from=10.10.0.0/16" in script
      and "winbox available-from=10.10" not in script
      and "/ip service set winbox address=10.10" not in script)

# Temporary Remote-access login opens WinBox when the service is locked.
r_cfg = types.SimpleNamespace(name="R1", push_username="", push_password="")
r_api = FakeApi({
    USER: [],
    ("system", "scheduler"): [],
    SVC: [{".id": "*wb", "name": "winbox", "disabled": "true",
           "address": "192.168.88.0/24"}],
})
plan = F.remote_plan(Pusher(r_cfg, r_api, dry_run=True), r_cfg,
                     {"tempuser": "tech", "_tempuser_password": "TechPW1!"}, {})
user_add = next(o for o in plan.ops if o.path == USER and o.action == "add")
check("a default temporary login has no source-address restriction",
      "address" not in user_add.params)
check("creating a temporary login also opens WinBox from anywhere",
      any(o.path == SVC and o.params.get("address") == ""
          and o.params.get("disabled") == "no" for o in plan.ops))

# Hub proxy source must be allowed when the optional restrict toggle is on.
hub = {"subnet": "10.10.0.0/16", "leases": {}, "roadwarriors": {}}
# _org_wg_addresses needs devices_db; without it the helper returns [] early
# via _rw_allowed_subnets. Exercise the hub-host addition through a stub
# devices db path that simply has no devices.
import tempfile
tmpdir = tempfile.mkdtemp()
wdb = os.path.join(tmpdir, "devices.db")
from mikromon.devices_store import DevicesStore
DevicesStore(wdb).close()
addrs = web._org_wg_addresses(hub, wdb, 1)
check("optional WireGuard restriction still allows the hub proxy source "
      "(so WinBox through the hub works from anywhere)",
      "10.10.0.1/32" in addrs)

print("Interfaces tab status flags:")
itab = web._interfaces_table({"ifaces": [
    {"name": "mikromon", "type": "wg", "running": True, "disabled": False},
    {"name": "ether1", "type": "ether", "running": "yes", "disabled": "no"},
    {"name": "wlan1", "type": "wlan", "running": "true", "disabled": "false"},
    {"name": "mikromon-users", "type": "wg", "running": False,
     "disabled": True},
], "addrs": []})
check("boolean True running is shown as up",
      "mikromon" in itab and itab.count(">up<") >= 3)
check("a disabled interface is shown as disabled, not merely down",
      "disabled" in itab)

rt = F.remote_test(FakeApi({
    SVC: [{"name": "winbox", "disabled": "false", "address": "",
           "available-from": "41.1.2.3/32"},
          {"name": "www", "disabled": "false", "address": ""},
          {"name": "ssh", "disabled": "false", "address": ""}],
    FW: [{".id": "*1", "comment": "mikromon:tunnel:fw", "disabled": "false"}],
}))
check("remote_test warns when WinBox is locked with available-from",
      any(s["level"] == "warn" and "41.1.2.3/32" in s["msg"] for s in rt))

if FAILS:
    print(f"\n{len(FAILS)} FAILED:")
    for name in FAILS:
        print("  -", name)
    sys.exit(1)
print("\nall checks passed")
