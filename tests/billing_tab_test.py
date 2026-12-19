"""The client Billing tab, in the states a company actually lands on.

A client complained the page was too complicated to follow. This file holds
the redesigned tab to the four things they came to see -- plan, status, next
date, amount due -- and to the billing rules those figures rest on.

Run:  python tests/billing_tab_test.py
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import billing as B
from mikromon import web_auth
from mikromon import fxrate as _FX

_FX._cache["USDZAR"] = {"rate": 16.5, "date": "2026-12-01",
                        "source": "test", "pair": "USDZAR",
                        "fetched": time.time()}

FAILS = []
USER = {"org_id": 42, "email": "o@x.test", "role": "owner", "org_name": "Alpha"}
DAY = 86400.0


def check(name, ok):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILS.append(name)


def page(bill, **kw):
    kw.setdefault("device_count", 1)
    kw.setdefault("yoco_on", True)
    return web_auth._render_billing(USER, bill, False, "tok", **kw)


print("Trial account")
trial = {"status": "trial", "plan": None, "device_limit": 1,
         "trial_end": time.time() + 9 * DAY}
html = page(trial)
check("the summary names the trial, the end date, and that nothing is due",
      "Free trial" in html and "Trial" in html and "Trial ends" in html
      and "Nothing due" in html)
check("...and the one obvious next step is to choose a plan",
      'href="#plans">Choose a plan</a>' in html)
check("a trial is not shown the paid-account change-plan controls",
      "Change your plan" not in html and "Change now" not in html)
check("the first payment is the days left until the 28th, said in plain words",
      "How billing works" in html
      and "first payment covers only the days until" in html)
_d5 = B.plan_by_name("d5")
_q = B.first_payment_quote(_d5["price_usd"])
check("...and the matching Pay button is on the plan card",
      (f'Pay ${_q["amount"]:,.2f} to ' in html) if _q["amount"] < _q["full"]
      else f'Pay ${_d5["price_usd"]:,.2f} for the month' in html)

print("\nActive paid account")
active = {"status": "active", "plan": "d15", "device_limit": 15,
          "current_period_end": time.time() + 12 * DAY}
html = page(active, device_count=8, orders=[{
    "id": 9, "plan": "d15", "months": 1, "amount_cents": 7200,
    "currency": "USD", "status": "paid", "paid": time.time(),
    "created": time.time()}])
check("the summary shows Active, the plan size, paid-until, and nothing due",
      "Active" in html and "15 devices" in html and "Paid until" in html
      and "Nothing due" in html)
check("...and does not dump the internal plan code on the client",
      ">d15<" not in html and "· d15" not in html)
check("a paid month changes plan through Change your plan, not a second checkout",
      "Change your plan" in html
      and 'action="/billing/checkout"' not in html)
check("the invoices list uses plain status badges and a view action",
      "Invoices" in html and ">Paid<" in html
      and "/billing/invoice?id=9" in html
      and "/billing/payslip.pdf?id=9" in html)
check("every standard plan is still offered",
      all(f'data-devices="{n}"' in html
          for n in range(5, B.MAX_TIER_DEVICES + 1, 5)))

print("\nCustom quote account")
quoted = {"status": "active", "plan": "quoted", "device_limit": 250,
          "custom_cents": 62000, "custom_label": "250 devices",
          "current_period_end": time.time() + 12 * DAY}
html = page(quoted, device_count=200)
check("a quoted company sees the agreed price, not the standard ladder",
      "Custom quote" in html and "$620.00" in html
      and "Standard plans do not apply" in html
      and 'data-devices="5"' not in html)
check("...and is not told they are on the free plan",
      "You are on the free" not in html and "free packet" not in html)
check("...and is not offered Change your plan, which cannot price a quote",
      "Change your plan" not in html)

print("\nOpen / due invoice")
owed = {"id": 7, "plan": "d15", "amount_cents": 7200, "currency": "USD",
        "due": time.time() - DAY, "status": "pending", "kind": "renewal",
        "months": 1, "created": time.time() - 8 * DAY,
        "pay_link": "https://pay.example/x"}
grace = {"status": "grace", "plan": "d15", "device_limit": 15,
         "current_period_end": time.time() - DAY,
         "grace_period_end": time.time() + 6 * DAY}
html = page(grace, device_count=8, owed=owed, orders=[owed])
check("the summary says Payment due and shows the amount owed",
      "Payment due" in html and "$72.00" in html)
check("...with Pay now as the primary action, above the plan list",
      'href="https://pay.example/x">Pay now</a>' in html
      and html.index("Pay now") < html.index('id="plans"'))
check("plan checkout waits until the overdue invoice is paid",
      'type="submit" name="plan"' not in html
      and "Pay the overdue invoice above first" in html)
check("the invoice row is marked Due and can be opened",
      ">Due<" in html and "/billing/invoice?id=7" in html)

print("\nSuspended account")
html = page({"status": "suspended", "plan": "d15", "device_limit": 15,
             "current_period_end": time.time() - 40 * DAY},
            device_count=8)
check("a suspended billing view says Suspended in the summary",
      "Suspended" in html)
check("...and offers the full monthly price, not a first-signup stub",
      "full monthly price" in html
      and "to the 28th, then" not in html)
locked = web_auth._render_locked(
    USER, None, csrf="tok", yoco_on=True,
    bill={"status": "suspended", "plan": "d15", "device_limit": 15,
          "current_period_end": time.time() - 40 * DAY},
    org_name="Alpha")
check("the suspended page still lets the owner pay to switch back on",
      "Account Suspended" in locked and "/billing/checkout" in locked
      and "full monthly price" in locked)

print()
if FAILS:
    print(f"FAILED: {len(FAILS)}: {', '.join(FAILS)}")
    sys.exit(1)
print("ALL BILLING TAB TESTS PASSED")
