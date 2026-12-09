"""NAT tab: list the router's NAT rules and reorder them with `move`.

Run:  ./.venv/bin/python tests/nat_tab_test.py
"""
from __future__ import annotations

import itertools
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import web  # noqa: E402
from mikromon.push import features, nat  # noqa: E402
from mikromon.push.api import PlanRefused  # noqa: E402

failures = []


def check(name, ok):
    print(("PASS: " if ok else "FAIL: ") + name)
    if not ok:
        failures.append(name)


RULES = [
    {".id": "*1", "chain": "srcnat", "action": "masquerade", "dynamic": "true"},
    {".id": "*2", "chain": "dstnat", "action": "dst-nat", "protocol": "tcp",
     "dst-port": 80, "to-addresses": "10.0.0.2", "to-ports": 80},
    {".id": "*3", "chain": "srcnat", "action": "masquerade",
     "out-interface": "ether1"},
    {".id": "*4", "chain": "dstnat", "action": "dst-nat", "protocol": "udp",
     "dst-port": 53, "to-addresses": "10.0.0.3", "disabled": "true",
     "comment": "dns"},
]


class FakeApi:
    def fetch(self, path):
        assert tuple(path) == nat.NAT
        return [dict(r) for r in RULES]


pusher = types.SimpleNamespace(api=FakeApi())
cfg = types.SimpleNamespace(name="r1")
cur = nat.read(pusher, cfg)

check("no change -> no moves", nat.reorder_ops(list("abc"), list("abc")) == [])
check("one rule to the front is one move",
      nat.reorder_ops(list("abc"), list("cab")) == [("c", "a")])


def simulate(order, moves):
    o = list(order)
    for m, d in moves:
        o.remove(m)
        o.insert(o.index(d), m)   # RouterOS: "move m destination=d" -> right before d
    return o


ok = all(simulate("abcd", nat.reorder_ops(list("abcd"), list(p))) == list(p)
         for p in itertools.permutations("abcd"))
check("the moves reproduce every ordering of 4 rules", ok)

lines = nat.summary(cur, cfg)
check("summary lists the rules in router order", len(lines) == 4
      and lines[1].startswith("#2") and "10.0.0.2:80" in lines[1])
check("disabled rules and comments show", "[disabled]" in lines[3] and "dns" in lines[3])
check("empty router says so", nat.summary([], cfg) == ["No NAT rules on this router."])

f = nat.form(cur, cfg)[0]
check("form is an order field with the dynamic rule fixed",
      f["type"] == "order" and len(f["rows"]) == 4 and f["rows"][0]["fixed"]
      and f["ids_hash"] == "*1,*2,*3,*4")

H = {"nat_ids_hash": "*1,*2,*3,*4"}
p = nat.plan(pusher, cfg, H, {"nat__id": ["*1", "*4", "*2", "*3"]})
check("moving rule 4 up is exactly one move op",
      len(p.ops) == 1 and p.ops[0].action == "run" and p.ops[0].path == nat.NAT
      and p.ops[0].params == {"_cmd": "move", "numbers": "*4", "destination": "*2"})
check("same order -> empty plan",
      nat.plan(pusher, cfg, H, {"nat__id": ["*1", "*2", "*3", "*4"]}).empty)


def refused(flat, multi):
    try:
        nat.plan(pusher, cfg, flat, multi)
        return False
    except PlanRefused:
        return True


check("rules changed on the router since the page loaded -> refused",
      refused({"nat_ids_hash": "*1,*2,*3"}, {"nat__id": ["*1", "*2", "*3", "*4"]}))
check("a missing rule in the posted list -> refused",
      refused(H, {"nat__id": ["*1", "*2", "*4"]}))
check("a duplicated rule -> refused",
      refused(H, {"nat__id": ["*1", "*2", "*2", "*3", "*4"]}))
p = nat.plan(pusher, cfg, H, {"nat__id": ["*2", "*1", "*3", "*4"]})
check("the dynamic rule is never moved", p.empty)
p = nat.plan(pusher, cfg, H, {"nat__id": ["*1", "*3", "*2", "*4"]})
check("no op ever names the dynamic rule",
      all("*1" not in (o.params["numbers"], o.params["destination"]) for o in p.ops))

evil = {".id": "*9", "chain": "srcnat", "action": "accept", "comment": "<b>x</b>"}
html = nat.render_order_field(nat.form(cur + [evil], cfg)[0])
check("page has the hash, one id per rule, Up/Down and the dynamic marker",
      'name="nat_ids_hash"' in html and html.count('name="nat__id"') == 5
      and ">Up<" in html and ">Down<" in html and "dynamic" in html)
check("rule text is escaped", "&lt;b&gt;" in html and "<b>x</b>" not in html)

check("NAT is a write feature wired into the tabs",
      features.FEATURES["nat"]["write"] and features.FEATURES["nat"]["plan"] is nat.plan
      and features.TAB_SLUGS["NAT"] == "nat")
check("NAT tab is admin-only and on the device bar",
      "nat" in web._ADMIN_TABS and "NAT" in web._DEVICE_TABS
      and web._LIVE_TABS["NAT"] == "nat")

sys.exit(1 if failures else 0)
