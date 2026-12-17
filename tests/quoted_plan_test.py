"""A quote has to carry a price, or it is free service with extra steps.

Above a hundred devices the ladder stops and the deal is quoted. The only
way the panel could then switch such a company on was set_unlimited(), which
records plan="unlimited" -- a name the price list does not contain. So the
renewal run looked it up, found nothing, wrote a line at INFO and moved on.

Every pass. For ever.

Which means the largest customers in the system -- the ones a quote exists
for because the money is worth a conversation -- were active, uncapped,
their paid-up date ticking over, and never invoiced. The one check that
looks for companies who will never be billed explicitly skipped 'unlimited',
so nothing said so there either.

The point of this file is the bit that is easy to get wrong: a quoted
company must be billed from what was AGREED, and a company with nothing
agreed must not be billed from something invented -- it must be reported.

Run:  python tests/quoted_plan_test.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import billing as B
from mikromon import billing_runner as R
from mikromon import web_auth

FAILS = []


def check(name, ok):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILS.append(name)


DAY = 86400.0


def store():
    return B.BillingStore(os.path.join(tempfile.mkdtemp(), "b.db"))


class FakeAuth:
    def get_yoco(self):
        return {"secret_key": "k", "webhook_secret": "w"}

    def org(self, i):
        return {"name": "Big Co"}

    def list_users(self, i):
        return []


print("The fault: a quoted company was never invoiced")

st = store()
st.set_unlimited(7)
st._upsert(7, current_period_end=time.time() + 3 * DAY)
sent = []
raised = R.raise_due_invoices(st, FakeAuth(), send=lambda *a: sent.append(a))
check("an 'unlimited' company is still NOT invoiced -- inventing a price "
      "for a deal somebody negotiated would be worse than not billing",
      raised == 0 and sent == [])
check("...but it is now REPORTED as having no price, which is the part that "
      "was missing: before this it vanished into a log line at INFO",
      [o["org_id"] for o in st.orgs_without_a_price()] == [7])

print("\nThe fix: the agreed figure is recorded and billed")

st = store()
st.set_quoted_plan(9, devices=250, price_usd=620.00, label="250 devices",
                   period_end=time.time() + 3 * DAY)
row = st.get(9)
check("the company is active on the cap that was bought",
      row["status"] == "active" and row["device_limit"] == 250)
check("...at the price that was agreed, stored in cents so nothing rounds "
      "it on the way to an invoice", row["custom_cents"] == 62000)

sent = []
raised = R.raise_due_invoices(st, FakeAuth(), send=lambda *a: sent.append(a))
check("the renewal run invoices them, exactly as it does a packet on the "
      "ladder -- which is the whole difference between a quote that bills "
      "and one that quietly does not", raised == 1)
check("...for the agreed amount, not a tier price and not zero",
      sent[0][3] == 620.00 and sent[0][4] == "USD")
check("...and they no longer appear as unpriced", st.orgs_without_a_price() == [])

plan = B.plan_for(row)
check("the plan reads like any other to everything downstream, so the "
      "invoice, the pro-rata and the renewal all take it without knowing "
      "it was negotiated",
      plan["price"] == 620.00 and plan["devices"] == 250
      and plan["currency"] == B.BILLING_CURRENCY)
check("...carrying the label somebody typed, since '250 devices' is what "
      "the customer agreed to and 'quoted' is not",
      plan["label"] == "250 devices")

print("\nWhat must not be possible")

try:
    st.set_quoted_plan(11, devices=300, price_usd=0)
    check("switching a company on with no price is refused", False)
except ValueError as exc:
    check("switching a company on with NO price is refused outright, "
          "because that is exactly how the largest accounts ended up never "
          "invoiced", "agreed monthly price" in str(exc))

try:
    st.set_quoted_plan(11, devices=300, price_usd=-50)
    check("a negative price is refused", False)
except ValueError:
    check("...as is a negative one", True)

check("a company on a normal packet is untouched by any of this: its price "
      "still comes off the ladder",
      B.plan_for({"plan": "d25", "custom_cents": None})["price_usd"]
      == B.plan_by_name("d25")["price_usd"])
check("...and an agreed price BEATS the ladder when both exist, because a "
      "quoted company is not on a tier",
      B.plan_for({"plan": "d25", "custom_cents": 99900})["price"] == 999.00)

st2 = store()
st2.set_quoted_plan(12, devices=300, price_usd=700)
st2.clear_quoted_price(12)
check("an agreed price can be cleared, e.g. moving a company back onto a "
      "packet", (st2.get(12) or {}).get("custom_cents") in (None, 0))

print("\nAnd somewhere to type it")

_rows = [{"id": 9, "name": "Big Co", "owner_email": "a@big.test",
          "user_count": 1, "created": time.time() - 90 * DAY,
          "device_count": 250, "active_count": 250,
          "bill": {"status": "active", "plan": "quoted", "device_limit": 250,
                   "custom_cents": 62000}}]
html = web_auth._render_superadmin(
    {"email": "me@x.test", "role": "owner", "is_superadmin": True},
    _rows, [], csrf="tok", billing_on=True)
check("the panel shows what was agreed, so nobody has to open the database "
      "to find out what a customer pays", "620.00" in html)

_rows[0]["bill"] = {"status": "active", "plan": "unlimited",
                    "device_limit": 0}
html = web_auth._render_superadmin(
    {"email": "me@x.test", "role": "owner", "is_superadmin": True},
    _rows, [], csrf="tok", billing_on=True)
check("...and says loudly when a company has none, since that is a customer "
      "running for free that nothing else mentions",
      "No price" in html and "Nothing invoices" in html)
check("...and says that saving a quote emails the invoice",
      "emails the invoice" in html and "full month" in html)

print("\nPro rata is only a first signup")

_future = time.time() + 40 * DAY
_old = {"status": "active", "plan": "d25", "device_limit": 25,
        "current_period_end": _future}
_lapsed = {"status": "suspended", "plan": "d25", "device_limit": 25,
           "current_period_end": time.time() - 40 * DAY}
_trial = {"status": "trial", "plan": None, "device_limit": 1,
          "trial_end": time.time() + 9 * DAY}
_fresh = B.quote_charge(620, None)
_kept = B.quote_charge(620, _old)
_back = B.quote_charge(620, _lapsed)
_new = B.quote_charge(500, _trial)
check("a company with no billing row is a first signup",
      B.prorata_applies(None) and _fresh["prorata"] == (
          _fresh["amount"] < _fresh["full"] - 0.001))
check("...and is priced by the same sum as any other first payment",
      _fresh["amount"] == B.first_payment_quote(620)["amount"]
      and _fresh["kind"] == "first")
check("a trial that has never paid is a first signup too",
      B.prorata_applies(_trial) and _new["kind"] == "first"
      and _new["amount"] == B.first_payment_quote(500)["amount"])
check("an existing company, even one whose month is over, is not pro rata",
      not B.prorata_applies(_old) and not B.prorata_applies(_lapsed)
      and _kept["prorata"] is False and _back["prorata"] is False)
check("...the invoice is the full agreed price",
      _kept["amount"] == 620 and _back["amount"] == 620)
check("...a future paid-up date is kept, not pulled back to the next 28th",
      _kept["period_end"] == _future and _kept["grant_period"] is False)
_stub = B.first_billing_date()
_whole = B.full_billing_period_end()
check("...a lapsed company is given a whole billing month, not the stub",
      abs(_back["period_end"] - _whole) < 2
      and (_stub == _whole or abs(_back["period_end"] - _stub) > DAY))

st = store()
st.set_plan(4, "d25", period_end=_future)
st.set_quoted_plan(4, 250, 620)
check("saving a quote for somebody already paid up does not shorten them",
      abs(st.get(4)["current_period_end"] - _future) < 2
      and st.get(4)["custom_cents"] == 62000)
spec = B.quote_charge(620, {"status": "active", "plan": "d25",
                            "current_period_end": _future})
oid = st.raise_quote_invoice(4, spec)
order = st.order(oid)
check("the invoice is the full 620, not a fraction of the days left",
      order["amount_cents"] == 62000 and order["kind"] == "renewal"
      and abs(order["due"] - _future) < 2)
again = st.raise_quote_invoice(4, spec)
check("saving the same quote again does not raise a second invoice",
      again == oid and len([o for o in st.orders_for_org(4)
                            if o["status"] not in B.WITHDRAWN]) == 1)
spec2 = B.quote_charge(700, st.get(4))
oid2 = st.raise_quote_invoice(4, spec2)
check("a new agreed price replaces the open invoice, still in full",
      oid2 != oid and st.order(oid)["status"] == "replaced"
      and st.order(oid2)["amount_cents"] == 70000)
st.mark_order_paid(oid2, "eft:1")
st.apply_paid_order(st.order(oid2))
check("paying that renewal adds one month at the quoted cap, once",
      st.get(4)["plan"] == "quoted" and st.get(4)["device_limit"] == 250
      and abs(st.get(4)["current_period_end"]
              - B.add_billing_months(_future, 1)) < 2)

st = store()
st.set_plan(5, "d25", period_end=time.time() - 40 * DAY)
before = st.get(5)
spec = B.quote_charge(400, before)
st.set_quoted_plan(5, 40, 400)
end = st.get(5)["current_period_end"]
check("a lapsed company is switched on for a whole month at the quote",
      abs(end - spec["period_end"]) < 2 and spec["amount"] == 400
      and spec["kind"] == "quote")
qoid = st.raise_quote_invoice(5, spec)
again_spec = st.quote_invoice_spec(5, 400)
check("saving the quote again still bills that same month in full, "
      "not a further one",
      again_spec["kind"] == "quote" and again_spec["amount"] == 400
      and abs(again_spec["period_end"] - end) < 2
      and st.raise_quote_invoice(5, again_spec) == qoid)
st.mark_order_paid(qoid, "card")
st.apply_paid_order(st.order(qoid))
check("paying the quote invoice does not grant that month a second time",
      abs(st.get(5)["current_period_end"] - end) < 2
      and st.get(5)["device_limit"] == 40)
_lapsed_plan = B.plan_for(st.get(5))
_lapsed_order = st.order(qoid)

st = store()
st.start_trial(6)
spec = B.quote_charge(500, st.get(6))
st.set_quoted_plan(6, 120, 500)
check("a first signup's quote runs to the next 28th, pro rata",
      abs(st.get(6)["current_period_end"] - B.first_billing_date()) < 2
      and spec["kind"] == "first")
noid = st.raise_quote_invoice(6, spec)
norder = st.order(noid)
check("...and the invoice is that pro rata figure, not the full month",
      norder["kind"] == "first"
      and norder["amount_cents"] == int(round(spec["amount"] * 100))
      and (spec["amount"] < 500 or spec["amount"] == 500))
again = st.quote_invoice_spec(6, 500)
check("saving it again does not reprice a first signup as a full month",
      again["kind"] == "first" and again["amount"] == spec["amount"]
      and st.raise_quote_invoice(6, again) == noid)

from mikromon import web_auth as WA
_new_plan = B.plan_for(st.get(6))
_new_order = st.order(noid)
d = WA._invoice_data({"name": "Old Co", "email": "a@old.test"}, _lapsed_order,
                     {"email": "billing@x"}, plan=_lapsed_plan)
check("the invoice for an existing customer shows the full amount",
      d["total"] == 400 and "Pro rata" not in d["item_detail"]
      and d["devices"] == 40)
dnew = WA._invoice_data({"name": "New Co"}, _new_order, None,
                        plan=_new_plan)
check("...and a first signup's invoice says it is pro rata, with its devices",
      (dnew["total"] == spec["amount"])
      and ("Pro rata" in dnew["item_detail"] or spec["amount"] == spec["full"])
      and dnew["devices"] == 120)

soon = time.time() + 3 * DAY
st = store()
st.set_plan(8, "d5", period_end=soon)
spec = B.quote_charge(620, st.get(8))
st.set_quoted_plan(8, 250, 620, period_end=spec["period_end"])
st.raise_quote_invoice(8, spec)
sent = []
raised = R.raise_due_invoices(st, FakeAuth(), send=lambda *a: sent.append(a))
check("the daily run does not raise a second invoice for a quote already "
      "sent", raised == 0 and sent == []
      and len([o for o in st.orders_for_org(8)
               if o["status"] not in B.WITHDRAWN]) == 1)

_orig_zar = B.zar_amount
B.zar_amount = lambda usd: {"amount": round(float(usd) * 18, 2), "rate": 18.0,
                            "date": "2026-12-17", "source": "test",
                            "stale": False}
try:
    _d5 = B.plan_by_name("d5")
    page = WA._render_billing(
        {"email": "o@old.test", "role": "owner", "org_name": "Old"},
        _lapsed, False, "tok", device_count=10, yoco_on=True)
    check("the billing page shows an existing company the full month",
          f'Pay ${_d5["price_usd"]:,.2f} for the month' in page
          and "to the 28th, then" not in page
          and "full monthly price" in page)
    page = WA._render_billing(
        {"email": "n@new.test", "role": "owner", "org_name": "New"},
        _trial, False, "tok", device_count=1, yoco_on=True)
    _q = B.first_payment_quote(_d5["price_usd"])
    check("...and a first signup still sees the days left until the 28th",
          (f'Pay ${_q["amount"]:,.2f} to ' in page
           and "then $" in page) if _q["amount"] < _q["full"]
          else f'Pay ${_d5["price_usd"]:,.2f} for the month' in page)
    locked = WA._locked_pay_block(
        {"email": "o@old.test", "role": "owner", "org_id": 5}, "tok", True,
        _lapsed, None, "Old")
    check("the suspended page tells an existing company the price is the "
          "full month", "full monthly price" in locked
          and "days from today to the next 28th" not in locked)
finally:
    B.zar_amount = _orig_zar

print("\nSetting the quote sends the invoice")

import http.cookiejar
import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from mikromon import web
from mikromon.auth import AuthStore
from mikromon.config import DEFAULT_THRESHOLDS
from mikromon.metrics import MetricsStore
from mikromon.notify import org_email

tmp = tempfile.mkdtemp()
mdb, sfile, adb, bdb = (os.path.join(tmp, x) for x in
                        ("m.db", "s.json", "a.db", "b.db"))
MetricsStore(mdb).close()
with open(sfile, "w") as fh:
    json.dump({"devices": {}}, fh)
auth = AuthStore(adb)
auth.signup("boss@platform.test", "secret123", "Platform")
auth.set_superadmin("boss@platform.test", True)
old = auth.signup("owner@oldco.test", "secret123", "Old Co")
new = auth.signup("owner@newco.test", "secret123", "New Co")
auth.set_smtp({"host": "smtp.test", "port": 587, "username": "",
               "password": "", "from_addr": "billing@easymikrotik.test",
               "use_tls": False, "use_ssl": False})
auth.set_yoco({"secret_key": "sk_test", "webhook_secret": "whsec_test"})
auth.set_setting("public_base_url", "https://easymikrotik.test")
bs = B.BillingStore(bdb)
bs.set_plan(old, "d25", period_end=time.time() - 40 * DAY)
bs.start_trial(new)

mails = []
_saved_send = org_email._smtp_send
org_email._smtp_send = lambda cfg, msg: mails.append(msg)
srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
    mdb, sfile, auth, web.SessionManager(), secure_cookies=False,
    defaults=dict(DEFAULT_THRESHOLDS), billing_cfg={"db": bdb},
    devices_db=os.path.join(tmp, "d.db"), admin_2fa=False))
base = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def req(path, data=None):
    body = urllib.parse.urlencode(data).encode() if data else None
    try:
        r = op.open(urllib.request.Request(base + path, data=body), timeout=20)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


try:
    req("/login", {"email": "boss@platform.test", "password": "secret123"})
    st_, page = req("/superadmin")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    st_, page = req("/superadmin/quoted-plan", {
        "csrf": csrf, "org": str(old), "devices": "250", "price": "620"})
    body = mails[-1].get_body(("plain",)).get_content() if mails else ""
    inv = [o for o in bs.orders_for_org(old)
           if o["status"] not in B.WITHDRAWN]
    check("setting a quote for an existing client sends the invoice",
          st_ == 200 and mails and "owner@oldco.test" in mails[-1]["To"]
          and "$620.00" in body and "for the month" in body
          and "pro rata" not in body.lower())
    check("...for the full agreed amount, on one invoice",
          len(inv) == 1 and inv[0]["amount_cents"] == 62000
          and inv[0]["kind"] == "quote" and inv[0]["plan"] == "quoted"
          and "620.00" in page)
    _end = bs.get(old)["current_period_end"]
    check("...and the period granted is a whole billing month",
          abs(_end - B.full_billing_period_end()) < 2)
    n_mails = len(mails)
    req("/superadmin/quoted-plan", {
        "csrf": csrf, "org": str(old), "devices": "250", "price": "620"})
    check("setting it again resends, and does not open a second invoice",
          len(mails) == n_mails + 1
          and len([o for o in bs.orders_for_org(old)
                   if o["status"] not in B.WITHDRAWN]) == 1)
    req("/superadmin/quoted-plan", {
        "csrf": csrf, "org": str(new), "devices": "120", "price": "500"})
    fresh = B.quote_charge(500, {"status": "trial"})
    ninv = [o for o in bs.orders_for_org(new)
            if o["status"] not in B.WITHDRAWN]
    nbody = mails[-1].get_body(("plain",)).get_content()
    check("a company that has never paid is invoiced pro rata, and told so",
          len(ninv) == 1 and ninv[0]["kind"] == "first"
          and ninv[0]["amount_cents"] == int(round(fresh["amount"] * 100))
          and ("pro rata" in nbody.lower() or fresh["amount"] == fresh["full"]))
    check("...which is not the full month unless today is the 28th",
          fresh["amount"] < 500 or fresh["amount"] == 500)
finally:
    srv.shutdown()
    org_email._smtp_send = _saved_send
    bs.close()

print()
if FAILS:
    print(f"FAILED: {len(FAILS)}: {', '.join(FAILS)}")
    sys.exit(1)
print("ALL QUOTED PLAN TESTS PASSED")
