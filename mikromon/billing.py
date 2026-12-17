"""PayFast billing — per-company subscriptions with device limits.

Design:
  * Orgs without a billing record are on the FREE plan (FREE_DEVICES cap).
  * New orgs get a 30-day free trial (TRIAL_DEVICES limit).
  * Owners subscribe via PayFast's hosted payment page; the subscription token
    arrives via ITN and is stored for recurring billing tracking.
  * Missed payment → 7-day grace period banner → full org lockout.
  * PayFast POSTs ITN to /billing/itn; we verify the MD5 signature.

Config (config.yaml):
  billing:
    db: ./billing.db
    payfast_merchant_id: "10000100"
    payfast_merchant_key: "46f0cd694581a"
    payfast_passphrase: "jt7NOE43FZPn"   # strongly recommended
    sandbox: false
"""
from __future__ import annotations

import hashlib
import logging
import math
import re
import sqlite3
import threading
import time
import urllib.parse
import urllib.request

log = logging.getLogger(__name__)

GRACE_DAYS = 7

# How long an account sits suspended before its owner is told it is at risk
# of removal. Three months: long enough that a seasonal business or a slow
# finance department is not chased, short enough that a customer who has
# left is noticed while anyone still remembers them.
DORMANT_DAYS = 90

# Having warned once, ask again this often. A single email can be missed --
# which is the whole reason the offline reminder exists too.
DORMANT_REMIND_DAYS = 30

# How long "we are waiting on funds" holds the clock before it has to be
# said again. Long enough to be worth saying, short enough that it is not a
# way to keep an account for ever by replying once.
FUNDS_HOLD_DAYS = 60
_GRACE_SECS = GRACE_DAYS * 86400
_TRIAL_DAYS = 30
# Cap once a company has no active billing (lapsed, or never paid). Matches
# the trial cap on purpose: the free tier is there so an evaluation does not
# go dark, not as a product. A company that lapses keeps one device watched
# and has to choose a packet to get the rest back.
FREE_DEVICES = 1
TRIAL_DEVICES = 1   # cap for a brand-new company's 30-day trial

_PF_LIVE_URL = "https://www.payfast.co.za/eng/process"
_PF_SANDBOX_URL = "https://sandbox.payfast.co.za/eng/process"
_PF_VALIDATE_LIVE = "https://www.payfast.co.za/eng/query/validate"
_PF_VALIDATE_SANDBOX = "https://sandbox.payfast.co.za/eng/query/validate"

# price_usd is what's shown to users everywhere (a universal, ISP-agnostic
# figure) — price_zar is ONLY used internally to build the actual PayFast
# charge (build_payment_data below), since PayFast is a South African
# gateway that settles in ZAR regardless of what currency is displayed.
# Packets step in fives all the way to 100 devices. Anything larger is a
# quote, not a tier: at that size the shape of the deal (support terms,
# on-boarding, payment cycle) stops being something a price table can answer,
# and a customer who needs 340 devices is better served by a conversation than
# by being pushed into a 500 bracket they will not fill.
TIER_STEP = 5
MAX_TIER_DEVICES = 100
QUOTE_ABOVE_DEVICES = MAX_TIER_DEVICES

# The ladder, as the two numbers it was actually decided as: what the first
# packet costs per device, and how much comes off at each step up.
TIER_START_USD = 5.00
TIER_STEP_DISCOUNT_USD = 0.10

# What customers are invoiced in. It is USD because that is the currency the
# prices were decided in and the currency every page quotes -- and because
# the alternative was a rand figure derived from a constant that was right on
# the day it was written and silently wrong every day after.
BILLING_CURRENCY = "USD"
CURRENCY_SYMBOL = {"USD": "$", "ZAR": "R", "EUR": "\u20ac", "GBP": "\u00a3"}

# A LAST-RESORT figure for display only, never charged. Anything a customer
# actually pays in rands goes through mikromon.fxrate, which fetches a
# published rate and records which one it used.
#
# This used to be what the card gateway charged. On the day that was noticed
# the constant said 18.4 and the ECB reference rate was 16.26 -- so every
# rand charge sat 13% above the dollar price advertised next to it. Nobody
# chose that; it simply was never revisited, which is why a rate you set
# yourself is the wrong shape of answer however carefully you set it.
_ZAR_PER_USD_FALLBACK = 18.4


def zar_amount(usd: float) -> dict:
    """Convert a USD price to rands at the published rate.

    Returns {amount, rate, date, source, stale}. Raises if no published rate
    can be had and none is cached -- charging a figure with no source behind
    it is worse than not charging it.
    """
    from .fxrate import convert
    return convert(float(usd), "ZAR")


def order_amounts(order: dict) -> dict:
    """An order's money, both ways round: what it cost in dollars, and what
    the card was charged in the currency it was charged in.

    Returns {"usd", "charged", "charged_currency", "rate", "basis"}; any of
    them None/"" when not known. Dollar invoices paid by card carry the rand
    charge in charged_cents. Orders opened from the Billing tab were written
    in rands from the start, with the rate they were converted at."""
    o = order or {}
    cur = str(o.get("currency") or BILLING_CURRENCY).upper()
    amount = (o.get("amount_cents") or 0) / 100
    rate = float(o.get("fx_rate") or 0.0) or None
    out = {"usd": None, "charged": None, "charged_currency": None,
           "rate": rate, "basis": str(o.get("fx_basis") or "")}
    if cur == "USD":
        out["usd"] = amount
        if o.get("charged_cents"):
            out["charged"] = int(o["charged_cents"]) / 100
            out["charged_currency"] = str(o.get("charged_currency")
                                          or "ZAR").upper()
    else:
        out["charged"] = (int(o["charged_cents"]) / 100
                          if o.get("charged_cents") else amount)
        out["charged_currency"] = str(o.get("charged_currency") or cur).upper()
        if rate:
            out["usd"] = round(amount / rate, 2)
    return out


def money(amount, currency: str = BILLING_CURRENCY) -> str:
    """Format an amount for a person to read, in the currency it is in.

    Takes the currency explicitly rather than assuming, because the whole
    fault this replaces was a figure displayed in one currency and charged
    in another.
    """
    sym = CURRENCY_SYMBOL.get((currency or "").upper(), "")
    return f"{sym}{float(amount):,.2f}" if sym else \
        f"{float(amount):,.2f} {currency}"


# Every account renews on this day of the month. The 28th because it is the
# only late-month day that exists in February, so there is no clamping rule
# and therefore no clamping bug. Periods used to advance by 30-day steps,
# which drifted a packet's renewal date backwards about five days a year.
BILLING_DAY = 28


def next_billing_date(after: float | None = None) -> float:
    """The next BILLING_DAY strictly after `after`, at the start of that day.

    Start of day rather than the same clock time, so two accounts created
    minutes apart do not renew minutes apart, and so a renewal never lands
    at 23:58 and looks like it happened the day before.
    """
    now = after if after is not None else time.time()
    lt = time.localtime(now)
    year, month = lt.tm_year, lt.tm_mon
    if lt.tm_mday >= BILLING_DAY:
        month += 1
        if month > 12:
            month, year = 1, year + 1
    return time.mktime((year, month, BILLING_DAY, 0, 0, 0, 0, 0, -1))


def first_billing_date(after: float | None = None) -> float:
    """The first renewal date for a NEW paid account: simply the next 28th.

    A first period is the rest of the billing month it starts in, however
    short, and it is charged pro rata (first_payment_quote): paying on the
    15th buys the 13 days to the 28th, and nothing more. This used to skip
    to the following 28th whenever the next one was under a fortnight away,
    which gave somebody paying on the 15th six weeks for one month's price.
    """
    return next_billing_date(after)


def first_payment_quote(price: float, now: float | None = None) -> dict:
    """What a FIRST signup costs: the days from now to the first 28th.

    Only for a company that has never been a paying customer
    (prorata_applies). An existing customer pays the full monthly price;
    calling this for one is the bug that billed old accounts for a stub
    of the month.

    Counted in whole days, rounded up -- paying at ten in the morning on the
    15th buys the 15th as well -- and priced against the length of the
    billing month those days fall in. Paying ON the 28th starts a whole
    month and costs one.

    Returns {"amount", "period_end", "days", "days_in_period", "full"}.
    """
    now = now if now is not None else time.time()
    end = first_billing_date(now)
    total = max(1, int(round(days_in_period(end))))
    days = min(total, max(1, math.ceil((end - now) / 86400 - 1e-6)))
    full = round(float(price), 2)
    amount = full if days >= total else round(full * days / total, 2)
    return {"amount": amount, "period_end": end, "days": int(days),
            "days_in_period": total, "full": full}


def prorata_applies(row: dict | None) -> bool:
    """Whether this payment is priced for the days left until the 28th.

    Only a company signing up for the first time: no paid-up date, and no
    packet already assigned. A past paid-up date still counts — it means
    they have been a customer. Coming back after a lapse, changing packet,
    and a custom quote for an existing company are all the full monthly
    price.
    """
    if not row:
        return True
    if row.get("current_period_end"):
        return False
    status = str(row.get("status") or "")
    plan = str(row.get("plan") or "")
    if plan and status in ("active", "trialing", "grace", "suspended",
                           "canceled"):
        return False
    if row.get("custom_cents"):
        return False
    return True


def full_billing_period_end(now: float | None = None) -> float:
    """The next 28th that is a whole billing month away.

    The coming 28th is a whole month away only when today is the 28th
    (first_billing_date then returns the following one). On any other day
    it is a stub, and a full-price charge — what an existing customer pays —
    buys the 28th after that, not the stub and not a fraction of the price.
    """
    now = now if now is not None else time.time()
    nxt = first_billing_date(now)
    period_len = days_in_period(nxt) * 86400
    if (nxt - now) >= period_len - 7200:
        return nxt
    return add_billing_months(nxt, 1)


def quote_charge(price: float, row: dict | None,
                 now: float | None = None) -> dict:
    """What setting a custom quote invoices, and the period it belongs to.

    A company that has never had a paid period is billed pro rata to the
    first 28th, like any other first signup. Every existing customer is
    billed the agreed monthly price in full. Nothing here reduces that
    price for the days left in the month.

    ``grant_period`` is whether that period is not already on the account
    and should be written when the quote is saved. An account already paid
    up keeps its date; the invoice is the next renewal, at the new price.
    """
    now = now if now is not None else time.time()
    full = round(float(price), 2)
    if prorata_applies(row):
        q = first_payment_quote(full, now)
        return {"amount": q["amount"], "period_end": q["period_end"],
                "kind": "first", "days": int(q["days"]), "full": full,
                "prorata": q["amount"] < full - 0.001,
                "grant_period": True}
    current = float((row or {}).get("current_period_end") or 0.0)
    if current > now:
        return {"amount": full, "period_end": current, "kind": "renewal",
                "days": 0, "full": full, "prorata": False,
                "grant_period": False}
    return {"amount": full, "period_end": full_billing_period_end(now),
            "kind": "quote", "days": 0, "full": full, "prorata": False,
            "grant_period": True}


def renewal_month_over(order: dict, now: float | None = None) -> bool:
    """Whether the month a renewal invoice was raised for has ended: it was
    due on a 28th, and the next 28th has passed too."""
    now = now if now is not None else time.time()
    due = float((order or {}).get("due") or 0.0)
    if not due:
        return False
    months = max(1, int((order or {}).get("months") or 1))
    return add_billing_months(due, months) <= now


def add_billing_months(period_end: float, months: int = 1) -> float:
    """Advance a paid-up date by whole calendar months, staying on the 28th.

    Adding 30 days repeatedly is what made the date drift. Adding months
    keeps it exactly where the customer expects it, in every month, without
    a special case for February.
    """
    lt = time.localtime(period_end)
    month = lt.tm_mon + max(1, int(months))
    year = lt.tm_year + (month - 1) // 12
    month = (month - 1) % 12 + 1
    return time.mktime((year, month, BILLING_DAY, 0, 0, 0, 0, 0, -1))


def suspends_at(row: dict | None, status: str = "") -> float | None:
    """When this account gets cut off, or None if nothing is counting down.

    A paid account that stops paying does not fall off a cliff: the packet
    runs to `current_period_end`, then GRACE_DAYS of grace, and only then is
    it suspended. That is two dates and an addition, which is why nobody
    reads it off the panel correctly. This returns the one date that matters.

    Takes the row rather than an org id so a panel rendering a hundred
    companies does not put a hundred queries behind the countdown. `status`
    is the resolved billing_status() when the caller has it, because the row's
    own `status` column has not necessarily caught up -- lapse_due() runs
    daily, so an account can be past its dates and still say "active".
    """
    if not row:
        return None
    status = status or row.get("status") or ""
    if status == "suspended":
        return None            # already off; there is nothing to count down
    gpe = row.get("grace_period_end")
    if gpe:
        return float(gpe)      # in grace, or past it and awaiting the pass
    if status in ("active", "trialing", "grace"):
        cpe = row.get("current_period_end")
        if cpe:
            # Cancelled: access ends on the paid-up date itself, no grace.
            if row.get("cancel_requested"):
                return float(cpe)
            # Not yet lapsed, so no grace deadline exists on the row. It is
            # still knowable: lapse_due() will set exactly this.
            return float(cpe) + _GRACE_SECS
    return None


def days_until_suspension(row: dict | None, status: str = "",
                          now: float | None = None) -> float | None:
    """`suspends_at` as days from now. Never negative: an account that is
    past its deadline is suspended on the next pass, not minus-three days
    suspended, and showing a negative number would only invite the question."""
    at = suspends_at(row, status)
    if at is None:
        return None
    now = now if now is not None else time.time()
    return max(0.0, (at - now) / 86400)


def days_in_period(period_end: float) -> float:
    """The length of the period ENDING at `period_end`, in days."""
    lt = time.localtime(period_end)
    month = lt.tm_mon - 1
    year = lt.tm_year
    if month < 1:
        month, year = 12, year - 1
    start = time.mktime((year, month, BILLING_DAY, 0, 0, 0, 0, 0, -1))
    return max(1.0, (period_end - start) / 86400)


def prorata(amount: float, period_end: float,
            now: float | None = None) -> dict:
    """What to charge for the part of a period that is actually left.

    Returns {"amount", "days_left", "days_in_period", "fraction"}.

    Used for two things that are the same sum: the first part-month after
    signing up, and the difference owed when somebody upgrades mid-month.
    Charging a full month for four days of service, or nothing at all for
    twenty-six, are both ways of being wrong about the same number.

    Rounded to the cent, and never negative -- a downgrade produces no
    credit here, because refunding money automatically is a decision nobody
    made.
    """
    now = now if now is not None else time.time()
    total_days = days_in_period(period_end)
    days_left = max(0.0, (period_end - now) / 86400)
    days_left = min(days_left, total_days)
    fraction = days_left / total_days if total_days else 0.0
    return {"amount": max(0.0, round(float(amount) * fraction, 2)),
            "days_left": days_left, "days_in_period": total_days,
            "fraction": fraction}


# An upgrade asked for and not paid within this many days lapses: its
# invoice is withdrawn and the company stays on the packet it last paid for,
# free to ask again. Without it an unpaid upgrade invoice sat there for ever
# and nothing the customer could do would clear it.
UPGRADE_HOLD_DAYS = 3

# Invoices nobody owes any more: withdrawn by the customer, lapsed unpaid,
# or replaced by one at a new price. Paid ones are closed too, differently.
WITHDRAWN = ("cancelled", "lapsed", "replaced")
_CLOSED = "('paid', 'cancelled', 'lapsed', 'replaced')"
# A renewal, a first signup and a custom quote each buy a billing period.
# An upgrade does not: it is only the difference for the days left, and
# counting one near the 28th would stop the real renewal from being raised.
_PERIOD_KIND_SQL = (
    "COALESCE(NULLIF(kind, ''), 'renewal') "
    "IN ('renewal', 'first', 'quote')"
)


def upgrade_lapses_at(order: dict) -> float:
    """When an unpaid upgrade invoice lapses."""
    return float(order.get("created") or 0.0) + UPGRADE_HOLD_DAYS * 86400


def upgrade_quote(old_plan: dict | None, new_plan: dict,
                  period_end: float, now: float | None = None) -> dict:
    """What changing packet costs, and when it takes effect.

    An UPGRADE is charged the difference between the two packets for the
    days remaining in the period they have already paid for -- so nobody
    pays twice for the same days, and nobody gets a bigger packet free until
    the 28th. Their renewal date does not move: they keep the billing day
    they already have, and the next full invoice is the new price.

    A DOWNGRADE takes effect at the next renewal and costs nothing now. No
    automatic refund: money going back out without a person deciding is not
    something this should do on its own.
    """
    now = now if now is not None else time.time()
    old_price = float((old_plan or {}).get("price") or 0.0)
    new_price = float(new_plan.get("price") or 0.0)
    pr = prorata(new_price - old_price, period_end, now)
    if new_price > old_price:
        return {"kind": "upgrade", "due_now": pr["amount"],
                "effective": now, "period_end": period_end,
                "days_left": pr["days_left"],
                "currency": new_plan.get("currency", BILLING_CURRENCY),
                "old_price": old_price, "new_price": new_price}
    if new_price < old_price:
        return {"kind": "downgrade", "due_now": 0.0,
                "effective": period_end, "period_end": period_end,
                "days_left": pr["days_left"],
                "currency": new_plan.get("currency", BILLING_CURRENCY),
                "old_price": old_price, "new_price": new_price}
    return {"kind": "same", "due_now": 0.0, "effective": now,
            "period_end": period_end, "days_left": pr["days_left"],
            "currency": new_plan.get("currency", BILLING_CURRENCY),
            "old_price": old_price, "new_price": new_price}


def tier_rate_usd(devices: int) -> float:
    """Per-device monthly price at a given packet size.

    Volume discount, flat all the way up: $5.00 a device at the smallest
    packet, then ten cents off for every five-device step. Five devices is
    $5.00, ten is $4.90, fifteen is $4.80, and a hundred -- the largest
    packet before a quote -- is $3.10.

    Ten cents against five-device steps happens to land every price on a
    whole dollar, which five cents did not. That is worth having rather than
    coincidence to rely on, so a test asserts it: these prices get read off
    a page and typed into a banking app.

    Expressed as a rate rather than a price list because the rate is the
    thing that was decided; the prices are what fall out of it, and deriving
    them means a tier cannot silently disagree with its neighbours.
    """
    steps = max(0, (max(devices, TIER_STEP) // TIER_STEP) - 1)
    return round(TIER_START_USD - TIER_STEP_DISCOUNT_USD * steps, 2)


def _make_tier(devices: int) -> dict:
    # Cents kept rather than rounded away. At the current ten-cent step
    # every price lands on a whole dollar anyway, but rounding would be a
    # trap the moment the step changes: $49.50 rounded to $50 makes a
    # ten-device packet cost $5.00 a device -- the rate of the packet below
    # it, which is the opposite of a volume discount. The rate is what was
    # decided; the price follows it exactly.
    usd = round(devices * tier_rate_usd(devices), 2)
    return {
        "name": f"d{devices}",
        "label": f"{devices} devices",
        "devices": devices,
        # `price` is what is charged, in BILLING_CURRENCY. The two named
        # fields exist so nothing has to guess which one a caller meant --
        # picking the wrong one is precisely what charged rands for a price
        # quoted in dollars.
        "price": float(usd),
        "currency": BILLING_CURRENCY,
        "price_usd": usd,
        # Indicative only, at a fixed fallback rate, so a page can show a
        # rough rand figure without a network call. NEVER charged: what a
        # card is actually charged comes from zar_amount(), at a published
        # rate recorded against the order.
        "price_zar_approx": round(usd * _ZAR_PER_USD_FALLBACK, 2),
    }


PLANS = [_make_tier(n)
         for n in range(TIER_STEP, MAX_TIER_DEVICES + 1, TIER_STEP)]

_PLAN_MAP = {p["name"]: p for p in PLANS}

# Plan names sold before the ladder existed. A company still on one of these
# keeps the cap it paid for: dropping an unknown name back to the free cap
# would lock devices a customer is currently paying to monitor, and they would
# find out by being unable to work rather than by being told.
_LEGACY_PLAN_DEVICES = {
    "starter": 5, "small": 15, "medium": 30, "business": 50, "pro": 100,
    "ent250": 250, "ent500": 500, "ent1000": 1000,
}


def plan_by_name(plan_name: str):
    """A tier by name, or None. Resolves retired plan names to the tier that
    matches the cap they were sold, and synthesises an entry for the old
    enterprise plans, which are larger than any tier now on sale."""
    plan = _PLAN_MAP.get(plan_name)
    if plan is not None:
        return plan
    devices = _LEGACY_PLAN_DEVICES.get(plan_name)
    if devices is None:
        return None
    tier = _PLAN_MAP.get(f"d{devices}")
    if tier is not None:
        return tier
    return {"name": plan_name, "label": f"Custom ({devices} devices)",
            "devices": devices, "price": 0.0,
            "currency": BILLING_CURRENCY, "price_usd": 0,
            "price_zar_approx": 0.0}


QUOTED_PLAN = "quoted"


def custom_plan(cents: int, devices: int = 0, label: str = "") -> dict:
    """A plan-shaped dict for a price that was agreed rather than listed.

    Shaped exactly like a tier so nothing downstream has to know the
    difference: the renewal run, the invoice and the pro-rata arithmetic all
    take a plan and ask it what it costs.
    """
    usd = round(int(cents) / 100, 2)
    return {
        "name": QUOTED_PLAN,
        "label": label or (f"{devices} devices" if devices else "Agreed plan"),
        "devices": int(devices or 0),
        "price": float(usd),
        "currency": BILLING_CURRENCY,
        "price_usd": usd,
        "price_zar_approx": round(usd * _ZAR_PER_USD_FALLBACK, 2),
        "quoted": True,
    }


def plan_for(row: dict):
    """The plan a billing row is actually on, or None if it has no price.

    An agreed price beats the ladder: a quoted company is not on a tier, and
    looking their plan name up in the price list is what returned nothing
    and skipped them at every renewal.
    """
    if not row:
        return None
    cents = row.get("custom_cents")
    if cents:
        return custom_plan(int(cents), row.get("device_limit") or 0,
                           row.get("custom_label") or "")
    return plan_by_name(row.get("plan") or "")


def needs_quote(devices: int) -> bool:
    """Whether a device count is past the last tier and has to be quoted."""
    return int(devices or 0) > QUOTE_ABOVE_DEVICES

_SCHEMA = """
CREATE TABLE IF NOT EXISTS billing (
    org_id             INTEGER PRIMARY KEY,
    pf_token           TEXT,              -- PayFast subscription token
    payment_id         TEXT,              -- our m_payment_id sent to PayFast
    status             TEXT NOT NULL DEFAULT 'inactive',
    plan               TEXT,
    device_limit       INTEGER NOT NULL DEFAULT 0,
    current_period_end REAL,
    grace_period_end   REAL,
    trial_end          REAL,
    updated            REAL NOT NULL
);

-- A company past the last tier asking to be contacted. Kept in the billing
-- db rather than emailed and forgotten, because an email that bounces or
-- lands in a spam folder loses a customer silently -- here the request sits
-- in the admin panel until somebody marks it handled.
CREATE TABLE IF NOT EXISTS quote_requests (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id       INTEGER NOT NULL,
    devices      INTEGER NOT NULL,
    contact      TEXT,
    note         TEXT,
    created      REAL NOT NULL,
    handled      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_quote_open ON quote_requests(handled, created);

-- One row per "this company asked to buy this packet". Created BEFORE the
-- customer is sent to the payment page, so the amount and the packet are
-- fixed on our side and cannot be edited in the browser on the way through.
-- It is also what makes payment idempotent: the webhook finds this row, and
-- a row already marked paid is not applied a second time. Yoco retries
-- webhooks, so that is not a theoretical concern.
CREATE TABLE IF NOT EXISTS orders (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id       INTEGER NOT NULL,
    plan         TEXT NOT NULL,        -- the packet being bought
    months       INTEGER NOT NULL DEFAULT 1,
    amount_cents INTEGER NOT NULL,     -- minor units; money is never a float
    currency     TEXT NOT NULL DEFAULT 'ZAR',
    status       TEXT NOT NULL DEFAULT 'pending',   -- pending|paid|cancelled|lapsed|replaced
    checkout_id  TEXT,                 -- Yoco's id for the hosted page
    payment_id   TEXT,                 -- Yoco's id for the settled payment
    created      REAL NOT NULL,
    paid         REAL
);
CREATE INDEX IF NOT EXISTS ix_orders_org ON orders(org_id, created);
"""


# ===== pure helpers ===========================================================

# Prefix for the EFT reference each company quotes when paying by bank
# transfer. Short on purpose: banking apps truncate the reference field
# (Capitec's is 20 characters), and every character a customer has to retype
# is a character they can get wrong.
_PAYREF_PREFIX = "EMK"
_PAYREF_SLUG_MAX = 12
# Letters, then the org id. Bounded to 5 digits so an 8-digit date in a
# statement description ("EFT 20260825 ...") cannot be mistaken for an id.
_PAYREF_RE = re.compile(r"[A-Za-z]{2,14}[\s-]?0*(\d{1,5})(?!\d)")


def _payref_slug(name: str) -> str:
    """A company name reduced to something a bank reference can carry: LETTERS
    only, upper case, truncated. Spaces and punctuation go because reference
    fields mangle them inconsistently between banks.

    Digits go for a sharper reason. A statement arrives as one mangled string,
    and the id is found by looking for the digits at the end -- so a name that
    itself ends in digits ("Net24") would run into the id and read as a
    different account entirely. Dropping them from the slug costs a little
    fidelity in the name half and makes the half that decides identity
    unambiguous."""
    out = re.sub(r"[^A-Za-z]+", "", str(name or "")).upper()
    return out[:_PAYREF_SLUG_MAX]


def payment_reference(org_id: int, name: str = "") -> str:
    """The reference a company puts on a manual EFT, e.g. "MYITAFRICA-0042".

    The company name is in it so a bank statement line says WHO paid without
    a lookup. The org id is what actually identifies the account: names get
    edited and two companies can reduce to the same letters, so the number is
    the part that has to be unique and stable, and it is kept even when the
    name changes underneath it. Falls back to a plain "EMK-0042" when there
    is no usable name, which is also the format issued before names were
    included -- both still resolve to the same account.

    Deliberately NOT in here: the device count or plan. Those change as an
    account grows, and a reference that changes is a reference a customer's
    saved beneficiary no longer matches -- they would go on paying the old
    one for months. The org list shows devices and plan beside this instead,
    where being current costs nothing.

    Note the direction this runs in. A reference cannot be generated from an
    incoming payment -- by the time money lands it already carries whatever
    the payer typed. It only identifies an account if the customer was given
    it BEFORE paying, which is why it appears on their billing page.
    """
    slug = _payref_slug(name) or _PAYREF_PREFIX
    return f"{slug}-{int(org_id):04d}"


def org_id_from_reference(ref: str):
    """The org a payment reference belongs to, or None if it is not one of
    ours. Tolerates what statements actually do to a reference -- lower case,
    a dropped hyphen, and the payer's own description wrapped around it -- and
    reads both the current "MYITAFRICA-0042" form and the earlier "EMK-0042"
    one, so a customer still paying with the reference they saved months ago
    is matched to the same account."""
    found = _PAYREF_RE.findall(str(ref or ""))
    return int(found[-1]) if found else None


def can_add_device(device_limit: int, current_count: int) -> bool:
    """device_limit 0 = unlimited."""
    return not device_limit or current_count < device_limit


def payment_url(sandbox: bool = False) -> str:
    return _PF_SANDBOX_URL if sandbox else _PF_LIVE_URL


def _pf_signature(params: dict, passphrase: str = "") -> str:
    """MD5 signature over sorted, URL-encoded params (PayFast spec)."""
    parts = [f"{k}={urllib.parse.quote_plus(str(v)).replace('%20', '+')}"
             for k, v in sorted(params.items()) if str(v) != ""]
    data = "&".join(parts)
    if passphrase:
        data += f"&passphrase={urllib.parse.quote_plus(passphrase).replace('%20', '+')}"
    return hashlib.md5(data.encode("utf-8")).hexdigest()


def build_payment_data(*, merchant_id: str, merchant_key: str,
                       passphrase: str = "", sandbox: bool = False,
                       org_id: int, plan_name: str,
                       buyer_email: str = "", buyer_name: str = "",
                       notify_url: str, return_url: str,
                       cancel_url: str) -> dict:
    """Build the signed form-data dict to POST to the PayFast payment page.

    Returns a dict of field_name → value ready to be serialised as a hidden
    HTML form or a URL-encoded POST body.
    """
    plan = plan_by_name(plan_name)
    if plan is None:
        raise ValueError(f"Unknown plan: {plan_name!r}")

    payment_id = f"{org_id}:{int(time.time())}"
    # PayFast settles in rands too. Same rule: a published rate, or nothing.
    amount = f"{zar_amount(plan['price_usd'])['amount']:.2f}"
    item_name = f"EasyMikrotik {plan['label']} Plan"

    params: dict = {
        "merchant_id": merchant_id,
        "merchant_key": merchant_key,
        "return_url": return_url,
        "cancel_url": cancel_url,
        "notify_url": notify_url,
        "m_payment_id": payment_id,
        "amount": amount,
        "item_name": item_name,
        "item_description": f"{plan['devices']} devices · monthly subscription",
        "subscription_type": "1",
        "billing_date": time.strftime("%Y-%m-%d"),
        "recurring_amount": amount,
        "frequency": "3",    # 3 = monthly
        "cycles": "0",       # 0 = recurring until cancelled
    }
    if buyer_email:
        parts = buyer_name.strip().split(" ", 1)
        params["name_first"] = parts[0]
        params["name_last"] = parts[1] if len(parts) > 1 else ""
        params["email_address"] = buyer_email

    # merchant_key is NOT included in the signature data
    sig_params = {k: v for k, v in params.items() if k != "merchant_key"}
    params["signature"] = _pf_signature(sig_params, passphrase)
    # Store plan and org in custom fields so ITN can route back to the right org
    params["custom_int1"] = str(org_id)
    params["custom_str1"] = plan_name
    return params


def verify_itn(post_data: dict, passphrase: str = "",
               sandbox: bool = False) -> bool:
    """Verify a PayFast ITN POST.

    Checks the MD5 signature and (optionally) the PayFast validate endpoint.
    Returns True if the notification is authentic.
    """
    received_sig = post_data.get("signature", "")
    params = {k: v for k, v in post_data.items() if k != "signature"}
    expected = _pf_signature(params, passphrase)
    if not received_sig or received_sig != expected:
        return False
    # Secondary: ask PayFast's validate endpoint
    try:
        validate_url = _PF_VALIDATE_SANDBOX if sandbox else _PF_VALIDATE_LIVE
        body = urllib.parse.urlencode(post_data).encode()
        req = urllib.request.Request(validate_url, data=body, headers={
            "Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.read().decode().strip().upper() == "VALID"
    except Exception as exc:
        # Validate endpoint unreachable. With a passphrase set the signature
        # is a shared-secret check and can stand alone; without one the MD5
        # is computable by anyone, so fail closed.
        log.warning("PayFast validate endpoint unreachable (%s); %s", exc,
                    "trusting signed ITN" if passphrase
                    else "rejecting ITN (no passphrase configured)")
        return bool(passphrase)


def cancel_subscription(token: str, *, merchant_id: str, merchant_key: str,
                        passphrase: str = "", sandbox: bool = False) -> bool:
    """Cancel a PayFast subscription via the API. Returns True on success."""
    endpoint = ("https://sandbox.payfast.co.za" if sandbox
                else "https://www.payfast.co.za")
    url = f"{endpoint}/eng/recurring/cancel/{token}"
    ts = time.strftime("%Y-%m-%dT%H:%M:%S+02:00")
    headers_dict = {
        "merchant-id": merchant_id,
        "timestamp": ts,
        "version": "v1",
    }
    sig = _pf_signature({**headers_dict}, passphrase)
    headers_dict["signature"] = sig
    try:
        req = urllib.request.Request(url, method="PUT", headers=headers_dict)
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status == 200
    except Exception:
        return False


# ===== persistence ============================================================

class BillingStore:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(_SCHEMA)
        self.db.commit()
        self._add_col_if_missing("billing", "grace_period_end", "REAL")
        # Orders predate Invoice Ninja, so these are added rather than being
        # in the CREATE TABLE -- an existing server must not need its
        # database rebuilt to take an update.
        self._add_col_if_missing("orders", "provider", "TEXT")
        self._add_col_if_missing("orders", "external_id", "TEXT")
        self._add_col_if_missing("orders", "due", "REAL")
        # An amount with no currency is a number waiting to be read in
        # the wrong one. Orders raised before this default to the
        # currency they were actually raised in at the time.
        self._add_col_if_missing("orders", "currency", "TEXT")
        # A packet change that has been asked for but has not taken effect.
        # What a quoted company agreed to pay each month, in cents of
        # BILLING_CURRENCY, and what to call it on the invoice. Set only for
        # a deal that was actually negotiated; NULL means no price has been
        # agreed, which is a thing to report rather than to guess at.
        # When a suspension started, so "how long has this been off" can be
        # answered without reading the alert log; when the customer last said
        # they are waiting on funds, which stops the dormancy clock; and when
        # they were last warned, so the warning repeats rather than being a
        # single email that can be missed.
        self._add_col_if_missing("billing", "suspended_since", "REAL")
        self._add_col_if_missing("billing", "funds_hold_until", "REAL")
        self._add_col_if_missing("billing", "dormant_warned", "REAL")
        self._add_col_if_missing("billing", "custom_cents", "INTEGER")
        self._add_col_if_missing("billing", "custom_label", "TEXT")
        self._add_col_if_missing("billing", "pending_plan", "TEXT")
        self._add_col_if_missing("billing", "pending_from", "REAL")
        # When the owner asked to cancel. Access then ends on the paid-up
        # date with no grace, and comes back when the next invoice is paid.
        self._add_col_if_missing("billing", "cancel_requested", "REAL")
        # The grace deadline the last payment reminder was sent for, so it
        # goes out once per lapse rather than on every daily pass.
        self._add_col_if_missing("billing", "final_reminded", "REAL")
        # Renewal or upgrade. A renewal extends the period; an upgrade
        # changes the packet and leaves the renewal date exactly where it
        # is, so nobody pays twice for the same days.
        self._add_col_if_missing("orders", "kind", "TEXT")
        # The Terms & Conditions the payer accepted with this payment, and
        # who they were -- the record that says a payment was made on terms.
        self._add_col_if_missing("orders", "terms_version", "TEXT")
        self._add_col_if_missing("orders", "terms_by", "TEXT")
        # What a rand charge was converted at. The question that matters
        # later is not what was charged but on what basis, and that has to
        # outlive the day it was charged on.
        self._add_col_if_missing("orders", "fx_rate", "REAL")
        self._add_col_if_missing("orders", "fx_basis", "TEXT")
        # What the card was actually charged, in the currency it was charged
        # in. A dollar invoice paid by card is charged in rands (Yoco settles
        # in nothing else), and the rand figure is the one on the customer's
        # bank statement -- the receipt has to be able to say it.
        self._add_col_if_missing("orders", "charged_cents", "INTEGER")
        self._add_col_if_missing("orders", "charged_currency", "TEXT")
        self._add_col_if_missing("billing", "trial_end", "REAL")
        self._add_col_if_missing("billing", "pf_token", "TEXT")
        self._add_col_if_missing("billing", "payment_id", "TEXT")

    def _add_col_if_missing(self, table: str, col: str, col_def: str) -> None:
        try:
            cols = [r[1] for r in
                    self.db.execute(f"PRAGMA table_info({table})").fetchall()]
            if col not in cols:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")
                self.db.commit()
        except Exception:
            pass

    def get(self, org_id: int) -> dict | None:
        row = self.db.execute(
            "SELECT org_id, pf_token, payment_id, status, plan, "
            "device_limit, current_period_end, grace_period_end, trial_end, "
            "pending_plan, pending_from, custom_cents, custom_label, "
            "suspended_since, funds_hold_until, dormant_warned, "
            "cancel_requested "
            "FROM billing WHERE org_id = ?",
            (int(org_id),)).fetchone()
        if not row:
            return None
        keys = ("org_id", "pf_token", "payment_id", "status", "plan",
                "device_limit", "current_period_end", "grace_period_end",
                "trial_end", "pending_plan", "pending_from",
                "custom_cents", "custom_label",
                "suspended_since", "funds_hold_until", "dormant_warned",
                "cancel_requested")
        return dict(zip(keys, row))

    def device_limit(self, org_id: int) -> int:
        """Returns the device cap for this org. 0 = unlimited."""
        row = self.get(org_id)
        if not row:
            return FREE_DEVICES  # no billing record → free plan cap
        status = row.get("status", "inactive")
        if status in ("active", "trialing"):
            return int(row.get("device_limit") or 0)
        if status == "trial":
            te = row.get("trial_end")
            if te and time.time() <= te:
                return int(row.get("device_limit") or TRIAL_DEVICES)
        # lapsed / grace / locked — still enforce the cap from last sub, or free
        return int(row.get("device_limit") or FREE_DEVICES)

    def can_add(self, org_id: int, current_count: int) -> bool:
        return can_add_device(self.device_limit(org_id), current_count)

    def is_locked(self, org_id: int) -> bool:
        row = self.get(org_id)
        if not row:
            return False
        status = row.get("status", "inactive")
        # A manual suspension is a decision, not a deadline. It outranks every
        # date on the row -- including an unexpired trial or a paid period
        # still running -- because the whole point is to act on an account the
        # dates say is fine but the bank says is not.
        if status == "suspended":
            return True
        if status in ("active", "trialing"):
            return False
        if status == "trial":
            te = row.get("trial_end")
            if te and time.time() <= te:
                return False
        gpe = row.get("grace_period_end")
        if gpe is None:
            return False
        return time.time() > gpe

    def in_grace_period(self, org_id: int) -> bool:
        row = self.get(org_id)
        if not row:
            return False
        status = row.get("status", "inactive")
        if status in ("active", "trialing"):
            return False
        if status == "trial":
            te = row.get("trial_end")
            if te and time.time() <= te:
                return False
        gpe = row.get("grace_period_end")
        if gpe is None:
            return False
        return time.time() <= gpe

    def days_left_in_grace(self, org_id: int) -> float:
        row = self.get(org_id)
        if not row:
            return 0.0
        gpe = row.get("grace_period_end") or 0.0
        return max(0.0, (gpe - time.time()) / 86400)

    def billing_status(self, org_id: int) -> str:
        """Returns: 'none' | 'trial' | 'active' | 'grace' | 'locked' |
        'suspended'."""
        row = self.get(org_id)
        if not row:
            return "none"
        status = row.get("status", "inactive")
        if status == "suspended":
            return "suspended"
        if status in ("active", "trialing"):
            return "active"
        if status == "trial":
            te = row.get("trial_end")
            if te and time.time() <= te:
                return "trial"
        if self.in_grace_period(org_id):
            return "grace"
        if self.is_locked(org_id):
            return "locked"
        # No grace deadline set (e.g. a lapsed row that never had one):
        # is_locked() is False for this state, so stay consistent with it.
        return "none"

    def set_plan(self, org_id: int, plan_name: str, months: int = 1,
                 period_end: float | None = None) -> None:
        """Superadmin MANUALLY activates a paid plan for a company (payment
        handled off-platform, e.g. EFT/manual). Sets the device cap from the
        plan and marks the org active with no grace deadline.

        It also sets a paid-up date, which it did not used to. Renewal
        invoicing only considers companies with one, so an account activated
        by hand looked perfectly correct on the Billing page -- active, right
        packet, right device cap -- and was never invoiced again, for as long
        as it existed. Nothing could report that, because nothing was wrong
        with it except an absence.

        An existing date in the future is kept: re-saving a packet to correct
        a device cap must not silently move somebody's paid-up date, in
        either direction.
        """
        plan = plan_by_name(plan_name)
        if plan is None:
            raise ValueError(f"Unknown plan: {plan_name!r}")
        end = period_end
        if end is None:
            now = time.time()
            current = float((self.get(org_id) or {}).get(
                "current_period_end") or 0.0)
            # An existing future date is kept; a new one gets a whole
            # month rather than whatever is left of this one.
            end = current if current > now else first_billing_date(now)
            if months > 1 and end == first_billing_date(now):
                end = add_billing_months(end, months - 1)
        self._upsert(org_id, status="active", plan=plan_name,
                     device_limit=plan["devices"], grace_period_end=None,
                     current_period_end=float(end), pf_token=None,
                     cancel_requested=None)

    def set_paid_until(self, org_id: int, period_end: float) -> float:
        """Correct a company's paid-up date by hand. Returns the date set.

        For when the recorded date is simply wrong. Nothing else moves a date
        that is already in the future -- set_plan keeps it on purpose, and
        suspending or restoring never touches it -- so a payment applied
        with the old first-payment rule (a month too far) could not be
        corrected from the panel at all.

        Only a billing day is accepted, so a corrected account stays on the
        same renewal day as every other.
        """
        lt = time.localtime(float(period_end))
        if lt.tm_mday != BILLING_DAY:
            raise ValueError(f"A paid-up date has to be the {BILLING_DAY}th "
                             f"of a month, the day every account renews.")
        end = time.mktime((lt.tm_year, lt.tm_mon, BILLING_DAY,
                           0, 0, 0, 0, 0, -1))
        cols = {"current_period_end": end}
        row = self.get(org_id) or {}
        # Paid up to a date still ahead means no grace deadline is running
        # for an active account. A suspended one stays suspended: letting it
        # back in is Restore's job, not a side effect of fixing a date.
        if end > time.time() and row.get("status") in ("active", "trialing"):
            cols["grace_period_end"] = None
        self._upsert(org_id, **cols)
        return end

    def request_cancel(self, org_id: int, now: float | None = None) -> float:
        """The owner asked to cancel. Returns the date access ends.

        Nothing stops today: the month they paid for runs to its end. On the
        paid-up date the daily pass suspends the account with no grace --
        access to every unit ends -- and paying the next invoice switches it
        back on, the same way any payment does. Asking again does not move
        the date.
        """
        row = self.get(org_id) or {}
        end = float(row.get("current_period_end") or 0.0)
        now = now if now is not None else time.time()
        if row.get("status") not in ("active", "trialing") or end <= now:
            raise ValueError("There is no paid month running to cancel.")
        if not row.get("cancel_requested"):
            self._upsert(org_id, cancel_requested=now)
        return end

    def withdraw_cancel(self, org_id: int) -> None:
        """Changed their mind before the paid-up date: carry on as normal."""
        self._upsert(org_id, cancel_requested=None)

    def orgs_never_invoiced(self) -> list:
        """Companies on a priced packet with no paid-up date.

        They are invisible to renewal invoicing: it selects on
        current_period_end, so a NULL there means this company is never
        billed and nothing anywhere says so.
        """
        rows = self.db.execute(
            "SELECT org_id, plan FROM billing "
            "WHERE current_period_end IS NULL "
            "AND plan IS NOT NULL AND plan != '' "
            "AND status IN ('active','grace')").fetchall()
        return [{"org_id": r[0], "plan": r[1]} for r in rows
                if plan_by_name(r[1]) is not None]

    def schedule_plan_change(self, org_id: int, plan_name: str,
                             effective: float) -> None:
        """Record a packet change that has not happened yet.

        Kept as an intention rather than applied early, because "you will be
        on 25 devices from the 28th" and "you are on 25 devices" are
        different statements and only one of them is true today.
        """
        if plan_by_name(plan_name) is None:
            raise ValueError(f"Unknown plan: {plan_name!r}")
        self._upsert(org_id, pending_plan=str(plan_name),
                     pending_from=float(effective))

    def cancel_plan_change(self, org_id: int) -> None:
        self._upsert(org_id, pending_plan=None, pending_from=None)

    def pending_change(self, org_id: int) -> dict | None:
        """The packet change waiting to happen, or None."""
        row = self.get(org_id) or {}
        name = row.get("pending_plan")
        if not name:
            return None
        plan = plan_by_name(name)
        return {"plan": name, "label": (plan or {}).get("label", name),
                "devices": (plan or {}).get("devices"),
                "price": (plan or {}).get("price"),
                "from": float(row.get("pending_from") or 0.0)}

    def apply_pending_change(self, org_id: int,
                             now: float | None = None) -> str:
        """Put a due packet change into effect. Returns the plan name or "".

        Called when a period rolls over. A change scheduled for the 28th has
        to be applied by something on the 28th, or it is not a scheduled
        change, it is a note in a database.
        """
        now = now if now is not None else time.time()
        pend = self.pending_change(org_id)
        if not pend or pend["from"] > now:
            return ""
        plan = plan_by_name(pend["plan"])
        if plan is None:
            self.cancel_plan_change(org_id)
            return ""
        self._upsert(org_id, plan=plan["name"],
                     device_limit=plan["devices"],
                     pending_plan=None, pending_from=None)
        return plan["name"]

    def apply_upgrade(self, org_id: int, plan_name: str) -> list:
        """A paid mid-period upgrade: bigger packet, same renewal date.

        The date deliberately does not move. They already paid for these
        days on the old packet and have just paid the difference; extending
        the period as well would be giving away a month for the price of a
        fortnight.

        Returns the renewal invoices it re-priced (see reprice_renewals),
        for the caller to send out.
        """
        plan = plan_by_name(plan_name)
        if plan is None:
            raise ValueError(f"Unknown plan: {plan_name!r}")
        self._upsert(org_id, status="active", plan=plan["name"],
                     device_limit=plan["devices"], grace_period_end=None,
                     pending_plan=None, pending_from=None,
                     cancel_requested=None)
        return self.reprice_renewals(org_id)

    def _open_renewals(self, org_id: int, period_end: float) -> list:
        rows = self.db.execute(
            f"SELECT {', '.join(self._ORDER_COLS)} FROM orders "
            f"WHERE org_id = ? AND status NOT IN {_CLOSED} "
            f"AND {_PERIOD_KIND_SQL} "
            f"AND due IS NOT NULL AND ABS(due - ?) < 86400",
            (int(org_id), float(period_end))).fetchall()
        return [dict(zip(self._ORDER_COLS, r)) for r in rows]

    def reprice_renewals(self, org_id: int) -> list:
        """Replace the month's unpaid renewal invoice with one at the price
        of the packet the company is on now. Returns [(old order, new id)].

        Renewal invoices go out a week before the 28th, for the packet the
        company is on at that moment. One that upgraded in that week was left
        holding an invoice for the OLD packet -- and paying it put them
        straight back on that packet, undoing the upgrade they had just paid
        for.
        """
        row = self.get(org_id) or {}
        plan = plan_for(row)
        period_end = float(row.get("current_period_end") or 0.0)
        if plan is None or not period_end:
            return []
        cents = int(round(float(plan["price"]) * 100))
        currency = str(plan.get("currency") or BILLING_CURRENCY)
        out = []
        for old in self._open_renewals(org_id, period_end):
            if old["plan"] == plan["name"] and int(old["amount_cents"]) == cents:
                continue
            if not self.withdraw_order(int(old["id"]), "replaced"):
                continue
            new_id = self.create_order(
                org_id, plan["name"], cents,
                months=int(old.get("months") or 1), currency=currency,
                provider=old.get("provider") or "yoco", due=old["due"])
            out.append((old, new_id))
        return out

    # --- orders (a packet somebody is paying for) --------------------------

    _ORDER_COLS = ("id", "org_id", "plan", "months", "amount_cents",
                   "provider", "external_id", "due",
                   "currency", "status", "checkout_id", "payment_id",
                   "created", "paid", "kind", "fx_rate", "fx_basis",
                   "charged_cents", "charged_currency")

    def create_order(self, org_id: int, plan: str, amount_cents: int,
                     months: int = 1, currency: str = BILLING_CURRENCY,
                     provider: str = "yoco", due: float | None = None,
                     kind: str = "renewal", fx_rate: float | None = None,
                     fx_basis: str = "", terms_version: str = "",
                     terms_by: str = "") -> int:
        """Record what is being bought, before sending anyone to pay.

        The amount is stored here rather than recomputed when the webhook
        lands, so a price change between clicking Pay and the card settling
        cannot charge one figure and grant another.

        `currency` defaults to what we bill in rather than to rands. It used
        to default to ZAR and no caller passed it, so every order recorded a
        currency it was not raised in -- the same fault as the price itself,
        one layer down.
        """
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO orders (org_id, plan, months, amount_cents, "
                "currency, created, provider, due, kind, fx_rate, fx_basis, "
                "terms_version, terms_by) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (int(org_id), str(plan), max(1, int(months)),
                 int(amount_cents), str(currency), time.time(),
                 str(provider), due, str(kind), fx_rate, str(fx_basis or ""),
                 str(terms_version or "") or None,
                 str(terms_by or "") or None))
            self.db.commit()
            return int(cur.lastrowid)

    def record_order_terms(self, order_id: int, version: str,
                           by: str = "") -> None:
        """The payer of this order accepted these Terms & Conditions."""
        with self._lock:
            self.db.execute(
                "UPDATE orders SET terms_version = ?, terms_by = ? WHERE id = ?",
                (str(version), str(by or "") or None, int(order_id)))
            self.db.commit()

    def order_terms(self, order_id: int) -> tuple:
        """(terms_version, terms_by) recorded on an order."""
        row = self.db.execute(
            "SELECT terms_version, terms_by FROM orders WHERE id = ?",
            (int(order_id),)).fetchone()
        return (row[0] or "", row[1] or "") if row else ("", "")

    def set_order_charge(self, order_id: int, cents: int, currency: str,
                         fx_rate: float | None = None,
                         fx_basis: str = "") -> None:
        """What the card is about to be charged for this order, and the rate
        that turned its dollar price into that -- set when the checkout is
        opened, so the receipt can say both. The webhook then records what
        was actually taken (record_charged)."""
        with self._lock:
            self.db.execute(
                "UPDATE orders SET charged_cents = ?, charged_currency = ?, "
                "fx_rate = COALESCE(?, fx_rate), "
                "fx_basis = COALESCE(NULLIF(?, ''), fx_basis) WHERE id = ?",
                (int(cents), str(currency).upper(), fx_rate, str(fx_basis or ""),
                 int(order_id)))
            self.db.commit()

    def record_charged(self, order_id: int, cents: int,
                       currency: str = "ZAR") -> None:
        """What the card was actually charged, as the payment provider
        reported it. The figure on the customer's bank statement."""
        if not cents:
            return
        with self._lock:
            self.db.execute(
                "UPDATE orders SET charged_cents = ?, charged_currency = ? "
                "WHERE id = ?", (int(cents), str(currency).upper(),
                                 int(order_id)))
            self.db.commit()

    def set_order_checkout(self, order_id: int, checkout_id: str) -> None:
        with self._lock:
            self.db.execute("UPDATE orders SET checkout_id = ? WHERE id = ?",
                            (str(checkout_id), int(order_id)))
            self.db.commit()

    def order(self, order_id: int) -> dict | None:
        row = self.db.execute(
            f"SELECT {', '.join(self._ORDER_COLS)} FROM orders WHERE id = ?",
            (int(order_id),)).fetchone()
        return dict(zip(self._ORDER_COLS, row)) if row else None

    def orders_for_org(self, org_id: int, limit: int = 24) -> list:
        rows = self.db.execute(
            f"SELECT {', '.join(self._ORDER_COLS)} FROM orders "
            f"WHERE org_id = ? ORDER BY created DESC LIMIT ?",
            (int(org_id), int(limit))).fetchall()
        return [dict(zip(self._ORDER_COLS, r)) for r in rows]

    def set_order_external(self, order_id: int, external_id: str) -> None:
        """Record the id this order has at the invoicing provider, so a
        payment recorded over there can be found back here."""
        with self._lock:
            self.db.execute("UPDATE orders SET external_id = ? WHERE id = ?",
                            (str(external_id), int(order_id)))
            self.db.commit()

    def order_by_external(self, external_id: str, provider: str = ""):
        """The order holding this provider-side id, or None."""
        if not external_id:
            return None
        sql = (f"SELECT {', '.join(self._ORDER_COLS)} FROM orders "
               f"WHERE external_id = ?")
        args = [str(external_id)]
        if provider:
            sql += " AND provider = ?"
            args.append(provider)
        row = self.db.execute(sql + " ORDER BY created DESC LIMIT 1",
                              args).fetchone()
        return dict(zip(self._ORDER_COLS, row)) if row else None

    def open_orders(self, provider: str = "", limit: int = 500,
                    require_external: bool = True) -> list:
        """Orders raised but not yet paid.

        The reconcile pass walks these and asks the provider whether each one
        has been settled. That is what makes a webhook optional: a callback
        that never arrives costs a few minutes, not a suspended customer who
        has already paid.
        """
        # `require_external` is for reconciling against an outside system,
        # where an order with no id there is nothing to ask about. An
        # invoice raised here is outstanding from the moment it exists,
        # whether or not a customer has opened the checkout yet.
        sql = (f"SELECT {', '.join(self._ORDER_COLS)} FROM orders "
               f"WHERE status NOT IN {_CLOSED}")
        if require_external:
            sql += " AND external_id IS NOT NULL AND external_id != ''"
        args: list = []
        if provider:
            sql += " AND provider = ?"
            args.append(provider)
        rows = self.db.execute(sql + " ORDER BY created LIMIT ?",
                               args + [int(limit)]).fetchall()
        return [dict(zip(self._ORDER_COLS, r)) for r in rows]

    def has_open_order_for_period(self, org_id: int, period_end: float,
                                  provider: str = "") -> bool:
        """Whether a renewal invoice already covers this billing period.

        Stops a daily job raising the same invoice every morning for a week.
        Matched on the period the invoice was raised against rather than on a
        date window, so it stays correct if the job misses a day or the
        server's clock moves.
        """
        # Renewal invoices only. An unpaid upgrade (or any other kind of
        # order) due near the 28th is not the month's invoice, and counting
        # it would stop the real one from ever being raised.
        sql = (f"SELECT 1 FROM orders WHERE org_id = ? "
               f"AND status NOT IN {_CLOSED} "
               f"AND {_PERIOD_KIND_SQL} "
               "AND due IS NOT NULL AND ABS(due - ?) < 86400")
        args: list = [int(org_id), float(period_end or 0.0)]
        if provider:
            sql += " AND provider = ?"
            args.append(provider)
        return self.db.execute(sql + " LIMIT 1", args).fetchone() is not None

    def orgs_due_for_renewal(self, within_days: float,
                             now: float | None = None) -> list:
        """Companies whose paid-up date falls inside the next `within_days`.

        Only companies actually on a paid packet: a trial has nothing to
        renew, and invoicing one would be the single worst first impression
        the product could make.
        """
        now = now if now is not None else time.time()
        horizon = now + float(within_days) * 86400
        rows = self.db.execute(
            "SELECT org_id, plan, device_limit, current_period_end, status, "
            "custom_cents, custom_label "
            "FROM billing WHERE current_period_end IS NOT NULL "
            "AND current_period_end <= ? AND status IN "
            "('active','grace','suspended','canceled') "
            "ORDER BY current_period_end", (horizon,)).fetchall()
        return [{"org_id": r[0], "plan": r[1], "device_limit": r[2],
                 "current_period_end": r[3], "status": r[4],
                 "custom_cents": r[5], "custom_label": r[6]} for r in rows]

    def withdraw_order(self, order_id: int, status: str = "cancelled") -> bool:
        """Take back an invoice nobody paid: "cancelled" when the customer
        withdrew it, "lapsed" when its time ran out, "replaced" when a new
        one at another price took its place. True if it changed.

        A payment that still arrives afterwards is honoured -- mark_order_paid
        accepts anything not already paid -- because money received is
        money received, whatever this row said a minute earlier.
        """
        if status not in WITHDRAWN:
            raise ValueError(status)
        with self._lock:
            cur = self.db.execute(
                f"UPDATE orders SET status = ? WHERE id = ? "
                f"AND status NOT IN {_CLOSED}",
                (status, int(order_id)))
            self.db.commit()
            return cur.rowcount > 0

    def lapse_upgrades(self, now: float | None = None) -> list:
        """Withdraw every upgrade invoice not paid within UPGRADE_HOLD_DAYS.
        Returns the orders that lapsed just now."""
        now = now if now is not None else time.time()
        cutoff = now - UPGRADE_HOLD_DAYS * 86400
        rows = self.db.execute(
            f"SELECT {', '.join(self._ORDER_COLS)} FROM orders "
            f"WHERE kind = 'upgrade' "
            f"AND status NOT IN {_CLOSED} "
            f"AND created <= ?", (cutoff,)).fetchall()
        gone = []
        for r in rows:
            order = dict(zip(self._ORDER_COLS, r))
            if self.withdraw_order(int(order["id"]), "lapsed"):
                order["status"] = "lapsed"
                gone.append(order)
        return gone

    def mark_order_paid(self, order_id: int, payment_id: str = "") -> bool:
        """Mark an order paid. True only the FIRST time.

        Yoco retries a webhook until it gets a 2xx, and a retry after our own
        timeout is normal rather than exceptional. Returning False on the
        second call is what stops one payment granting two months.
        """
        with self._lock:
            cur = self.db.execute(
                "UPDATE orders SET status = 'paid', paid = ?, payment_id = ? "
                "WHERE id = ? AND status != 'paid'",
                (time.time(), str(payment_id), int(order_id)))
            self.db.commit()
            return cur.rowcount > 0

    def apply_paid_order(self, order: dict, now: float | None = None) -> None:
        """Give the company what it paid for.

        Sets the packet's device cap, pushes the paid-until date out by the
        months bought, and lifts any suspension -- somebody who has just paid
        should not have to wait for a human to switch them back on, which was
        the whole point of taking the card.

        A renewal paid while the current period is still running adds whole
        months to the end of it, so renewing early throws nothing away.

        A first signup pays pro rata and is covered to the next 28th. An
        existing customer pays the full monthly price. Paid while a period
        is still running, that buys the following month. Paid after the
        billed month is over, it buys a whole billing month, not the stub
        of days left until the 28th. A renewal paid late for a month that
        is still the current one runs to that month's 28th, in full.

        A "first" order was priced pro rata from the moment it was placed, so
        it covers exactly those days even if the card settles after midnight.
        A quote invoice whose period was granted when the quote was saved
        does not grant that period a second time when it is paid.
        """
        org_id = int(order["org_id"])
        row = self.get(org_id) or {}
        plan = plan_by_name(order.get("plan", ""))
        if plan is None and str(order.get("plan") or "") == QUOTED_PLAN:
            plan = plan_for(row)
        if plan is None:
            log.error("paid order %s names an unknown plan %r",
                      order.get("id"), order.get("plan"))
            return

        # An upgrade is not a renewal: the customer paid the difference for
        # days they had already bought, so the packet changes and the
        # renewal date stays exactly where it was. Extending it as well
        # would hand over a month for the price of a fortnight.
        if str(order.get("kind") or "") == "upgrade":
            return self.apply_upgrade(int(order["org_id"]), order["plan"])
        now = now if now is not None else time.time()
        current = float(row.get("current_period_end") or 0.0)
        months = max(1, int(order.get("months") or 1))
        if str(order.get("status") or "") == "replaced" and current > now:
            # The old-price invoice an upgrade replaced, paid anyway (a
            # checkout opened before the upgrade went through). The money is
            # honoured -- the month is theirs -- but it must not shrink the
            # packet they have just paid more for, and the invoice that
            # replaced it is withdrawn: this month is now paid. What the
            # two prices differ by is left to a person, and logged for one.
            for other in self._open_renewals(org_id, current):
                self.withdraw_order(int(other["id"]), "cancelled")
            self._upsert(org_id, status="active",
                         current_period_end=add_billing_months(current, months),
                         grace_period_end=None, cancel_requested=None)
            log.warning("org %s paid renewal %s at the price from before its "
                        "upgrade (it had been replaced); the month is "
                        "extended on the packet it is on (%s), and the "
                        "difference is owed", org_id, order.get("id"),
                        row.get("plan"))
            return []
        kind = str(order.get("kind") or "")
        if current > now and kind not in ("first", "quote"):
            end = add_billing_months(current, months)
        elif current > now and kind in ("first", "quote"):
            # Granted when the quote was saved. Paying the invoice for
            # that period must not add another month on top of it.
            end = current
        elif kind == "quote":
            due = float(order.get("due") or 0.0)
            if due > now:
                end = due
            elif due and add_billing_months(due, months) > now:
                end = add_billing_months(due, months)
            else:
                end = full_billing_period_end(now)
                if months > 1:
                    end = add_billing_months(end, months - 1)
        elif kind == "first" or prorata_applies(row):
            start = now
            if kind == "first" and order.get("created"):
                start = float(order["created"])
            end = first_billing_date(start)
            if months > 1:
                end = add_billing_months(end, months - 1)
        elif current > 0 and add_billing_months(current, 1) > now:
            # Late, but the month the invoice was for has not ended.
            end = add_billing_months(current, months)
        else:
            # Existing customer, nothing left of a billed month. The full
            # price buys a full billing month.
            end = full_billing_period_end(now)
            if months > 1:
                end = add_billing_months(end, months - 1)
        self._upsert(org_id, status="active", plan=plan["name"],
                     device_limit=plan["devices"],
                     current_period_end=end,
                     grace_period_end=None, cancel_requested=None)
        return []

    # --- quote requests (companies past the last tier) --------------------

    def add_quote_request(self, org_id: int, devices: int,
                          contact: str = "", note: str = "") -> None:
        """Record a company asking to be contacted about a custom packet.

        Deliberately allows more than one open request per company: a second
        one usually means the first went unanswered, and collapsing them would
        hide exactly the signal worth seeing.
        """
        with self._lock:
            self.db.execute(
                "INSERT INTO quote_requests (org_id, devices, contact, note, "
                "created) VALUES (?,?,?,?,?)",
                (int(org_id), int(devices), str(contact or "")[:200],
                 str(note or "")[:2000], time.time()))
            self.db.commit()

    def quote_requests(self, include_handled: bool = False) -> list:
        """Quote requests, newest first. Open ones only unless asked."""
        keys = ("id", "org_id", "devices", "contact", "note", "created",
                "handled")
        sql = f"SELECT {', '.join(keys)} FROM quote_requests"
        if not include_handled:
            sql += " WHERE handled = 0"
        sql += " ORDER BY created DESC"
        with self._lock:
            rows = self.db.execute(sql).fetchall()
        return [dict(zip(keys, r)) for r in rows]

    def open_quote_count(self) -> int:
        with self._lock:
            row = self.db.execute(
                "SELECT COUNT(*) FROM quote_requests "
                "WHERE handled = 0").fetchone()
        return int(row[0]) if row else 0

    def mark_quote_handled(self, quote_id: int, handled: bool = True) -> None:
        with self._lock:
            self.db.execute("UPDATE quote_requests SET handled = ? WHERE id = ?",
                            (1 if handled else 0, int(quote_id)))
            self.db.commit()

    def orgs_to_lapse(self, now: float | None = None) -> list:
        """Paid accounts whose period has ended and who have not paid.

        Deliberately a query rather than a flag checked on read: an account
        that has lapsed has to CHANGE, so that the dashboard, the device cap
        and the suspended notice all agree about it. Deciding it freshly on
        every read is how three parts of a system end up disagreeing.
        """
        now = now if now is not None else time.time()
        rows = self.db.execute(
            "SELECT org_id, plan, status, current_period_end, "
            "grace_period_end, cancel_requested FROM billing "
            "WHERE current_period_end IS NOT NULL "
            "AND current_period_end < ? "
            "AND status IN ('active','trialing','grace')",
            (now,)).fetchall()
        return [{"org_id": r[0], "plan": r[1], "status": r[2],
                 "current_period_end": r[3], "grace_period_end": r[4],
                 "cancel_requested": r[5]}
                for r in rows]

    def lapse_due(self, now: float | None = None) -> dict:
        """Move unpaid accounts through grace and into suspension.

        Returns {"grace": [org ids], "suspended": [org ids]}.

        Run daily. Nothing here is irreversible: a payment arriving at any
        point sets the account active again and clears the grace deadline,
        which is what apply_paid_order already does.
        """
        now = now if now is not None else time.time()
        moved = {"grace": [], "suspended": []}
        for row in self.orgs_to_lapse(now):
            org_id = int(row["org_id"])
            gpe = row.get("grace_period_end")
            if row.get("cancel_requested"):
                # They asked to stop. The period they paid for has run out,
                # so access ends now -- grace is for a payment that may be in
                # transit, and nothing is in transit here.
                self.suspend(org_id)
                moved["suspended"].append(org_id)
            elif row["status"] in ("active", "trialing") or not gpe:
                # Just lapsed. A payment in transit and a customer who has
                # stopped paying look the same for a few days, and only one
                # of them deserves to be cut off -- so the service keeps
                # working through the grace period.
                self._upsert(org_id, status="grace",
                             grace_period_end=float(row["current_period_end"])
                             + _GRACE_SECS)
                moved["grace"].append(org_id)
            elif float(gpe) < now:
                self.suspend(org_id)
                moved["suspended"].append(org_id)
        return moved

    def orgs_suspending_soon(self, within: float,
                             now: float | None = None) -> list:
        """Companies in grace whose deadline is less than `within` seconds
        away and who have not had the last reminder for it yet.

        Keyed on the deadline rather than a yes/no flag: paying clears the
        deadline and the next lapse sets a new one, which earns its own
        reminder without anything having to remember to reset.
        """
        now = now if now is not None else time.time()
        rows = self.db.execute(
            "SELECT org_id, grace_period_end FROM billing "
            "WHERE status = 'grace' AND grace_period_end IS NOT NULL "
            "AND grace_period_end > ? AND grace_period_end <= ? "
            "AND cancel_requested IS NULL "
            "AND (final_reminded IS NULL "
            "     OR final_reminded != grace_period_end)",
            (now, now + float(within))).fetchall()
        return [{"org_id": r[0], "grace_period_end": r[1]} for r in rows]

    def mark_final_reminded(self, org_id: int, grace_end: float) -> None:
        """The last reminder before `grace_end` has gone out."""
        self._upsert(org_id, final_reminded=float(grace_end))

    def open_renewal(self, org_id: int) -> dict | None:
        """The unpaid invoice for the period a company is behind on, or None.

        The one a reminder links to. Matched on the paid-up date that ran
        out, so an invoice for some other month is never the one chased.
        """
        end = (self.get(org_id) or {}).get("current_period_end")
        if not end:
            return None
        found = self._open_renewals(int(org_id), float(end))
        found.sort(key=lambda o: o.get("created") or 0, reverse=True)
        return found[0] if found else None

    def outstanding_renewal(self, org_id: int,
                            now: float | None = None) -> dict | None:
        """What a company that has fallen behind owes: the renewal invoice
        that went out for the month it did not pay, or None.

        Paid late -- in its grace days or after being suspended -- that
        invoice is what is owed, in full, whichever button pays it: the link
        in the email, the Billing tab, the page a suspended company sees, or
        a bank transfer. Days spent suspended are not taken off it; the
        terms say so. Once the month it was for is over the invoice lapses
        (lapse_stale_renewals). Coming back after that is the full monthly
        price: pro rata is only for a company paying for the first time.
        """
        now = now if now is not None else time.time()
        row = self.get(org_id) or {}
        end = float(row.get("current_period_end") or 0.0)
        if not end or end > now:
            return None                  # paid up: nothing is overdue
        order = self.open_renewal(org_id)
        if order is None or renewal_month_over(order, now):
            return None
        return order

    def lapse_stale_renewals(self, now: float | None = None) -> list:
        """Withdraw every unpaid renewal invoice whose month is over.

        A company still suspended when the next 28th comes round does not
        owe a month it was never given. It starts again at the full monthly
        price — pro rata is only for a first signup. Leaving the old invoice
        open would keep it payable -- for a month already gone -- and keep
        it in the list of money owed.
        Returns the orders withdrawn just now."""
        now = now if now is not None else time.time()
        rows = self.db.execute(
            f"SELECT {', '.join(self._ORDER_COLS)} FROM orders "
            f"WHERE status NOT IN {_CLOSED} "
            f"AND {_PERIOD_KIND_SQL} "
            "AND due IS NOT NULL AND due <= ?", (now,)).fetchall()
        gone = []
        for r in rows:
            order = dict(zip(self._ORDER_COLS, r))
            if (renewal_month_over(order, now)
                    and self.withdraw_order(int(order["id"]), "lapsed")):
                order["status"] = "lapsed"
                gone.append(order)
        return gone

    def suspend(self, org_id: int) -> None:
        """Cut a company off until they pay, by hand.

        Keeps `plan` and `device_limit` untouched. Restoring is then a single
        flip back rather than an admin trying to remember what the customer
        was on -- and a customer who pays should be working again in seconds,
        not waiting for someone to reconstruct their account.
        """
        # Recorded on the way in, so "three months suspended" is a fact on
        # the row rather than something to reconstruct from the alert log.
        # Only set when it is not already: re-suspending an account that was
        # never reactivated must not restart the clock.
        now = time.time()
        already = (self.get(org_id) or {})
        since = already.get("suspended_since")
        if already.get("status") != "suspended" or not since:
            since = now
        self._upsert(org_id, status="suspended", grace_period_end=None,
                     suspended_since=since)

    def unsuspend(self, org_id: int) -> None:
        """Undo a suspension, putting the company back on the plan it kept
        throughout. A company with no plan returns to the free cap rather
        than to a paid state it never had."""
        row = self.get(org_id) or {}
        if row.get("status") != "suspended":
            return
        plan = row.get("plan")
        if plan:
            self._upsert(org_id, status="active", grace_period_end=None,
                         suspended_since=None, funds_hold_until=None,
                         dormant_warned=None, cancel_requested=None)
        else:
            self._upsert(org_id, status="inactive", grace_period_end=None,
                         device_limit=FREE_DEVICES, suspended_since=None,
                         funds_hold_until=None, dormant_warned=None)

    def delete_org(self, org_id: int) -> int:
        """Forget a deleted company's billing: its status, its quote
        requests and any invoice it never paid. Paid orders stay -- they
        are the record of money received. Returns how many paid stayed."""
        org_id = int(org_id)
        with self._lock:
            self.db.execute("DELETE FROM billing WHERE org_id = ?", (org_id,))
            self.db.execute("DELETE FROM quote_requests WHERE org_id = ?",
                            (org_id,))
            self.db.execute("DELETE FROM orders WHERE org_id = ? "
                            "AND status != 'paid'", (org_id,))
            kept = self.db.execute(
                "SELECT COUNT(*) FROM orders WHERE org_id = ?",
                (org_id,)).fetchone()[0]
            self.db.commit()
        return int(kept)

    def is_suspended(self, org_id: int) -> bool:
        return (self.get(org_id) or {}).get("status") == "suspended"

    def suspended_orgs(self) -> set:
        """Every org currently suspended, in one query.

        Batched because the alert path asks this for a whole run of alerts at
        once, and per-org lookups there would put a query on the hot path of
        something that fires during an outage.
        """
        with self._lock:
            rows = self.db.execute(
                "SELECT org_id FROM billing WHERE status = 'suspended'"
            ).fetchall()
        return {int(r[0]) for r in rows}

    def set_quoted_plan(self, org_id: int, devices: int, price_usd: float,
                        label: str = "", months: int = 1,
                        period_end: float | None = None) -> dict:
        """Record the agreed price and the period it covers. Returns the
        charge (quote_charge) the caller invoices.

        `devices` is the cap they bought; 0 means uncapped. The price is
        what every invoice for this company uses. This does not itself send
        that invoice — the panel does, the moment the quote is saved.
        Leaving it to the daily renewal run is what made setting a quote
        send nothing: that run only invoices in the week before the 28th.

        With no period passed, an existing customer keeps a future paid-up
        date, or is given a whole billing month if they are not currently
        paid up. Only a company that has never paid is given the stub to
        the next 28th. Passing `period_end` still wins, so a date set on
        purpose is not rewritten.
        """
        cents = int(round(float(price_usd) * 100))
        if cents <= 0:
            raise ValueError(
                "A quoted plan needs the agreed monthly price. Switching a "
                "company on without one is how the largest accounts end up "
                "never invoiced.")
        before = self.get(org_id) or {}
        spec = quote_charge(float(price_usd), before)
        end = period_end
        if end is None:
            end = spec["period_end"]
            if months > 1 and spec["grant_period"]:
                end = add_billing_months(end, months - 1)
                spec = dict(spec, period_end=end)
        else:
            spec = dict(spec, period_end=float(end))
        self._upsert(org_id, status="active", plan=QUOTED_PLAN,
                     device_limit=int(devices or 0), custom_cents=cents,
                     custom_label=(label or "").strip() or None,
                     grace_period_end=None, current_period_end=float(end))
        log.info("org %s switched on at an agreed %s/month for %s devices",
                 org_id, money(cents / 100), devices or "unlimited")
        return spec

    def quote_invoice_spec(self, org_id: int, price: float,
                           now: float | None = None) -> dict:
        """What this save should invoice.

        The first save is quote_charge: pro rata only for a first signup,
        the full month for everyone else. Saving again while that invoice
        is still open updates the same charge. It must not re-read the
        period the first save just granted and decide the company is now
        an existing customer due a second, full-price month.
        """
        row = self.get(org_id) or {}
        rows = self.db.execute(
            f"SELECT {', '.join(self._ORDER_COLS)} FROM orders "
            f"WHERE org_id = ? AND status NOT IN {_CLOSED} "
            f"AND {_PERIOD_KIND_SQL}",
            (int(org_id),)).fetchall()
        grants = []
        for r in rows:
            old = dict(zip(self._ORDER_COLS, r))
            if (str(old.get("kind") or "") in ("first", "quote")
                    and old.get("due")):
                grants.append(old)
        if grants:
            old = max(grants, key=lambda o: float(o.get("created") or 0))
            full = round(float(price), 2)
            if str(old.get("kind") or "") == "first":
                q = first_payment_quote(
                    full, float(old.get("created") or time.time()))
                return {"amount": q["amount"], "period_end": float(old["due"]),
                        "kind": "first", "days": int(q["days"]), "full": full,
                        "prorata": q["amount"] < full - 0.001,
                        "grant_period": True}
            return {"amount": full, "period_end": float(old["due"]),
                    "kind": "quote", "days": 0, "full": full,
                    "prorata": False, "grant_period": True}
        return quote_charge(float(price), row, now)

    def raise_quote_invoice(self, org_id: int, spec: dict) -> int:
        """Open the invoice for a quote that was just saved. Returns its id.

        An identical open invoice is reused, so saving the same quote twice
        does not bill the company twice. Any other unpaid renewal, first
        payment or quote invoice is withdrawn: the agreed price replaces it.
        Upgrades are left alone — they are a different charge.
        """
        cents = int(round(float(spec["amount"]) * 100))
        if cents <= 0:
            raise ValueError("A quote invoice needs an amount.")
        due = float(spec["period_end"])
        kind = str(spec.get("kind") or "quote")
        rows = self.db.execute(
            f"SELECT {', '.join(self._ORDER_COLS)} FROM orders "
            f"WHERE org_id = ? AND status NOT IN {_CLOSED} "
            f"AND {_PERIOD_KIND_SQL}",
            (int(org_id),)).fetchall()
        opens = [dict(zip(self._ORDER_COLS, r)) for r in rows]
        match = None
        for old in opens:
            if (str(old.get("plan") or "") == QUOTED_PLAN
                    and int(old.get("amount_cents") or 0) == cents
                    and str(old.get("kind") or "") == kind
                    and abs(float(old.get("due") or 0.0) - due) < 86400):
                match = old
                break
        for old in opens:
            if match and int(old["id"]) == int(match["id"]):
                continue
            self.withdraw_order(int(old["id"]), "replaced")
        if match:
            return int(match["id"])
        return self.create_order(
            int(org_id), QUOTED_PLAN, cents, months=1,
            currency=BILLING_CURRENCY, provider="yoco", due=due, kind=kind)

    def clear_quoted_price(self, org_id: int) -> None:
        """Forget an agreed price, e.g. when moving a company onto a tier."""
        self._upsert(org_id, custom_cents=None, custom_label=None)

    def set_funds_hold(self, org_id: int, days: float = FUNDS_HOLD_DAYS,
                       now: float | None = None) -> float:
        """Record that this company says it is waiting on funds.

        Stops the dormancy clock for a while. It is the one answer that
        makes removing an account the wrong move, so it has to be an answer
        somebody can actually give -- and it expires, so replying once is
        not a way to keep an account for ever.
        """
        until = (now or time.time()) + float(days) * 86400
        self._upsert(org_id, funds_hold_until=until, dormant_warned=None)
        log.info("org %s says it is waiting on funds; dormancy paused until "
                 "%s", org_id, time.strftime("%d %b %Y", time.localtime(until)))
        return until

    def clear_funds_hold(self, org_id: int) -> None:
        self._upsert(org_id, funds_hold_until=None)

    def orgs_dormant(self, now: float | None = None,
                     after_days: float = DORMANT_DAYS,
                     remind_days: float = DORMANT_REMIND_DAYS) -> list:
        """Suspended long enough to be at risk, and due to be told.

        Excludes anyone with a live "waiting on funds" hold, because that is
        precisely the case where the account should be left alone.
        """
        now = now if now is not None else time.time()
        cutoff = now - float(after_days) * 86400
        rows = self.db.execute(
            "SELECT org_id, plan, device_limit, suspended_since, "
            "funds_hold_until, dormant_warned FROM billing "
            "WHERE status = 'suspended' AND suspended_since IS NOT NULL "
            "AND suspended_since <= ? "
            "AND (funds_hold_until IS NULL OR funds_hold_until <= ?) "
            "AND (dormant_warned IS NULL OR dormant_warned <= ?)",
            (cutoff, now, now - float(remind_days) * 86400)).fetchall()
        return [{"org_id": r[0], "plan": r[1], "device_limit": r[2],
                 "suspended_since": r[3], "funds_hold_until": r[4],
                 "dormant_warned": r[5],
                 "days": (now - float(r[3])) / 86400} for r in rows]

    def all_dormant(self, now: float | None = None,
                    after_days: float = DORMANT_DAYS) -> list:
        """Every account past the dormancy line, warned or not, held or not.

        For the panel: somebody deciding what to remove needs to see the
        ones on hold too, or the list looks shorter than the truth.
        """
        now = now if now is not None else time.time()
        cutoff = now - float(after_days) * 86400
        rows = self.db.execute(
            "SELECT org_id, plan, device_limit, suspended_since, "
            "funds_hold_until, dormant_warned FROM billing "
            "WHERE status = 'suspended' AND suspended_since IS NOT NULL "
            "AND suspended_since <= ? ORDER BY suspended_since",
            (cutoff,)).fetchall()
        return [{"org_id": r[0], "plan": r[1], "device_limit": r[2],
                 "suspended_since": r[3], "funds_hold_until": r[4],
                 "dormant_warned": r[5],
                 "on_hold": bool(r[4] and float(r[4]) > now),
                 "days": (now - float(r[3])) / 86400} for r in rows]

    def mark_dormant_warned(self, org_id: int, now: float | None = None) -> None:
        self._upsert(org_id, dormant_warned=now or time.time())

    def orgs_without_a_price(self) -> list:
        """Companies that are active but that nothing knows how to invoice.

        An 'unlimited' or hand-granted packet has no price in the ladder, so
        the renewal run skips it -- correctly, since inventing a figure would
        be worse. What was missing is anybody being told, which is how a
        quoted customer runs for free indefinitely.
        """
        rows = self.db.execute(
            "SELECT org_id, plan, device_limit FROM billing "
            "WHERE status IN ('active','grace') "
            "AND (custom_cents IS NULL OR custom_cents <= 0) "
            "AND plan IS NOT NULL AND plan != ''").fetchall()
        out = []
        for org_id, plan, cap in rows:
            if plan_by_name(plan) is not None:
                continue                      # on a tier, priced by the list
            out.append({"org_id": org_id, "plan": plan,
                        "device_limit": cap})
        return out

    def set_unlimited(self, org_id: int) -> None:
        """Grant a company an UNLIMITED device cap (device_limit 0), active."""
        self._upsert(org_id, status="active", plan="unlimited",
                     device_limit=0, grace_period_end=None)

    def set_free(self, org_id: int) -> None:
        """Put a company back on the FREE plan (no paid subscription)."""
        self._upsert(org_id, status="inactive", plan=None,
                     device_limit=FREE_DEVICES, grace_period_end=None,
                     pf_token=None)

    def start_trial(self, org_id: int) -> None:
        trial_end = time.time() + _TRIAL_DAYS * 86400
        grace_end = trial_end + _GRACE_SECS
        self._upsert(org_id, status="trial", device_limit=TRIAL_DEVICES,
                     trial_end=trial_end, grace_period_end=grace_end)

    def apply_itn(self, itn: dict) -> None:
        """Update billing state from a verified PayFast ITN notification."""
        payment_status = itn.get("payment_status", "").upper()
        token = itn.get("token", "")
        plan_name = itn.get("custom_str1", "")
        try:
            org_id = int(itn.get("custom_int1", 0))
        except (ValueError, TypeError):
            return
        if not org_id:
            return

        plan = plan_by_name(plan_name)
        device_limit = plan["devices"] if plan else FREE_DEVICES

        if payment_status == "COMPLETE":
            self._upsert(org_id, pf_token=token or None,
                         payment_id=itn.get("m_payment_id"),
                         status="active", plan=plan_name,
                         device_limit=device_limit,
                         grace_period_end=None)
        elif payment_status in ("FAILED", "CANCELLED"):
            existing = self.get(org_id)
            existing_gpe = (existing or {}).get("grace_period_end")
            grace_end = (existing_gpe if existing_gpe and time.time() <= existing_gpe
                         else time.time() + _GRACE_SECS)
            self._upsert(org_id, status="canceled",
                         grace_period_end=grace_end)

    def org_for_token(self, token: str) -> int | None:
        row = self.db.execute(
            "SELECT org_id FROM billing WHERE pf_token = ?",
            (token,)).fetchone()
        return row[0] if row else None

    def _upsert(self, org_id: int, **cols) -> None:
        cols["updated"] = time.time()
        keys = ", ".join(cols)
        ph = ", ".join("?" for _ in cols)
        sets = ", ".join(f"{k}=excluded.{k}" for k in cols)
        with self._lock:
            self.db.execute(
                f"INSERT INTO billing (org_id, {keys}) VALUES (?, {ph}) "
                f"ON CONFLICT(org_id) DO UPDATE SET {sets}",
                (int(org_id), *cols.values()))
            self.db.commit()

    def close(self) -> None:
        with self._lock:
            self.db.close()
