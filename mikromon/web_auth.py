"""Auth, account, team-admin, and billing page renders for the web dashboard.

Extracted from web.py to keep that file manageable. Imports shared constants
and helpers from web_shared; web.py imports the render functions from here.
"""
from __future__ import annotations

import json
import math
import time

from . import guide_art, guide_tabs
from .auth import AuthStore
from .web_terms import terms_checkbox
from .billing import (payment_reference, PLANS, GRACE_DAYS,
                      FUNDS_HOLD_DAYS,
                      days_until_suspension,
                      FREE_DEVICES, BILLING_CURRENCY,
                      CURRENCY_SYMBOL,
                      TRIAL_DEVICES, _TRIAL_DAYS, TIER_STEP,
                      MAX_TIER_DEVICES, QUOTE_ABOVE_DEVICES, needs_quote,
                      money, plan_by_name, plan_for, prorata_applies)
from .util import human_bytes
from .web_shared import (
    _BRAND, _PAGE_CSS, esc, confirm_attr, _flash, _header, _page, _who,
    _THEME_VARS, _THEME_INIT_JS, _THEME_TOGGLE_JS, _theme_toggle_btn,
)


def _auth_brand() -> str:
    from .brand import logo_img
    return ('<div class="brand" style="display:flex;justify-content:center;'
            'align-items:center;gap:9px;color:var(--text);font-weight:700;'
            'font-size:22px;margin-bottom:6px">'
            + logo_img(30) + _BRAND + '</div>')


def _auth_favicon() -> str:
    from .brand import favicon_tags
    return favicon_tags()


_AUTH_DESCRIPTION = (f"Sign in to {_BRAND} to monitor and manage your MikroTik "
                     f"routers from one dashboard.")
# /signup is in the sitemap, so it gets its own description: inheriting the
# one above put "Sign in to ..." on the page that creates an account.
_SIGNUP_DESCRIPTION = (f"Sign up for {_BRAND}: {_TRIAL_DAYS} days free with "
                       f"{TRIAL_DEVICES} device, no card needed. Monitor and "
                       f"manage MikroTik routers from one dashboard.")


def _auth_page(title, body, description=_AUTH_DESCRIPTION) -> str:
    # This page has no logged-in user (no sidebar to carry _THEME_VARS along
    # with it via _header/_page) — _PAGE_CSS now leans on those custom
    # properties for nearly every color, so without defining them here too,
    # var(--border)/var(--surface)/etc resolve to nothing: borders vanish
    # (reset to the "none" initial value) and backgrounds go transparent.
    # Confirmed live: exactly this — invisible input boxes, invisible button.
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<meta name="description" content="{esc(description)}">'
            f'{_THEME_INIT_JS}{_auth_favicon()}'
            f'<title>{esc(title)} &middot; {esc(_BRAND)}</title>'
            f'<style>{_THEME_VARS}{_PAGE_CSS}</style></head><body>'
            f'<div style="position:fixed;top:14px;right:16px">'
            f'{_theme_toggle_btn()}</div>'
            f'<main id="main" class="wrap" style="max-width:400px;margin-top:9vh">'
            f'{_auth_brand()}<div class="box">{body}</div></main>'
            f'{_THEME_TOGGLE_JS}</body></html>')


def _region_banner(has_regions: bool, go: str) -> str:
    return (f'<p class="muted" style="margin:0 0 14px;text-align:center;'
            f'font-size:12px">Not in the right place? '
            f'<a href="/regions?go={go}">Choose your region</a></p>'
            if has_regions else "")


def _render_login(error: str = "", has_regions: bool = False,
                  notice: str = "") -> str:
    msg = (f'<p role="alert" style="color:var(--danger-text);margin-top:0">{esc(error)}</p>'
           if error else
           f'<p style="color:var(--success-text);margin-top:0">{esc(notice)}</p>'
           if notice else "")
    return _auth_page("Sign in",
            f'{_region_banner(has_regions, "login")}'
            f'<h1 style="margin-top:0">Sign in</h1>{msg}'
            f'<form method="POST" action="/login">'
            f'<p><input name="email" aria-label="Email" placeholder="Email" '
            f'autocomplete="username" autofocus '
            f'style="width:100%"></p>'
            f'<p class="muted" style="margin:-6px 0 8px;font-size:12px">'
            f'Existing account? You can sign in with your username too.</p>'
            f'<p><input name="password" type="password" aria-label="Password" '
            f'placeholder="Password" autocomplete="current-password" '
            f'style="width:100%"></p>'
            f'<p class="muted" style="margin:-6px 0 12px;font-size:12px;'
            f'text-align:right">'
            f'<a href="/forgot">Forgot password?</a></p>'
            f'<button class="btn" type="submit" style="width:100%">Sign in</button>'
            f'</form>'
            f'<p class="muted" style="margin:14px 0 0;text-align:center">'
            f'New here? <a href="/signup">Create a company account</a></p>')


def _render_forgot(error: str = "", email: str = "") -> str:
    msg = (f'<p role="alert" style="color:var(--danger-text);margin-top:0">'
           f'{esc(error)}</p>' if error else "")
    return _auth_page("Forgot password",
            f'<h1 style="margin-top:0">Forgot password?</h1>'
            f'<p class="muted" style="margin-top:0">Enter the email address '
            f'on your account. If we have an account for it, we will send a '
            f'link to set a new password.</p>{msg}'
            f'<form method="POST" action="/forgot">'
            f'<p><input name="email" type="email" aria-label="Email" '
            f'placeholder="Email" autocomplete="username" value="{esc(email)}" '
            f'autofocus style="width:100%"></p>'
            f'<button class="btn" type="submit" style="width:100%">'
            f'Send reset link</button></form>'
            f'<p class="muted" style="margin:14px 0 0;text-align:center">'
            f'<a href="/login">Back to sign in</a></p>')


def _render_forgot_sent() -> str:
    return _auth_page("Forgot password",
            '<h1 style="margin-top:0">Check your email</h1>'
            '<p class="muted" style="margin-top:0">If an account exists for '
            'that address, we have sent a link to reset the password. It '
            'works for one hour. Not there after a minute? Check your spam '
            'or junk folder.</p>'
            '<p class="muted" style="margin:14px 0 0;text-align:center">'
            '<a href="/login">Back to sign in</a></p>')


def _render_forgot_reset(token: str, error: str = "") -> str:
    msg = (f'<p role="alert" style="color:var(--danger-text);margin-top:0">'
           f'{esc(error)}</p>' if error else "")
    return _auth_page("Set a new password",
            f'<h1 style="margin-top:0">Set a new password</h1>{msg}'
            f'<form method="POST" action="/forgot/reset">'
            f'<input type="hidden" name="t" value="{esc(token)}">'
            f'<p><input name="password" type="password" aria-label="New password" '
            f'placeholder="New password (min 6 characters)" '
            f'autocomplete="new-password" autofocus style="width:100%"></p>'
            f'<p><input name="confirm" type="password" '
            f'aria-label="Confirm password" placeholder="Confirm password" '
            f'autocomplete="new-password" style="width:100%"></p>'
            f'<button class="btn" type="submit" style="width:100%">'
            f'Set password</button></form>'
            f'<p class="muted" style="margin:14px 0 0;text-align:center">'
            f'<a href="/forgot">Ask for a new link</a></p>')


def _render_forgot_invalid() -> str:
    return _auth_page("Set a new password",
            '<h1 style="margin-top:0">That link has expired</h1>'
            '<p class="muted" style="margin-top:0">The reset link is not '
            'valid any more. It may have been used already, or it may have '
            'run out. Ask for a new one and try again.</p>'
            '<p class="muted" style="margin:14px 0 0;text-align:center">'
            '<a href="/forgot">Forgot password?</a></p>')


def _render_login_2fa(pending: str, error: str = "") -> str:
    """Second step of signing in: the code from the phone."""
    msg = (f'<p role="alert" style="color:var(--danger-text);margin-top:0">{esc(error)}</p>'
           if error else "")
    return _auth_page("Sign in",
            f'<h1 style="margin-top:0">Enter your code</h1>{msg}'
            f'<p class="muted" style="margin-top:0">Open the authenticator '
            f'app on your phone and type the 6-digit code it shows for '
            f'{esc(_BRAND)}.</p>'
            f'<form method="POST" action="/login/2fa">'
            f'<input type="hidden" name="pending" value="{esc(pending)}">'
            f'<p><input name="code" aria-label="6-digit code" autocomplete="one-time-code" '
            f'maxlength="20" placeholder="123456" autofocus '
            f'style="width:100%;font-size:20px;letter-spacing:3px;'
            f'text-align:center"></p>'
            f'<button class="btn" type="submit" style="width:100%">'
            f'Sign in</button></form>'
            f'<p class="muted" style="margin:14px 0 0;font-size:12px">'
            f'Lost your phone? Type one of your recovery codes instead '
            f'(they look like <code>abcd-efgh</code>). No recovery codes '
            f'either? Ask your company owner, or the platform admin, to reset '
            f'two-factor sign-in for you.</p>'
            f'<p class="muted" style="margin:10px 0 0;text-align:center">'
            f'<a href="/login">Start again</a></p>')


def _two_factor_why(user, org_required: bool, admin_rule: bool = True) -> str:
    """Why this person has to use two-factor sign-in ("" if they need not)."""
    if user.get("is_superadmin") and admin_rule:
        return "Platform admins must use two-factor sign-in."
    if org_required:
        return "Your company asks everyone to use two-factor sign-in."
    return ""


_QR_CSS = ('<style>.mm-qr{background:#fff;display:inline-block;padding:6px;'
           'border-radius:8px;width:220px;max-width:100%}'
           '.mm-qr svg{width:100%;height:auto;display:block}</style>')


def _render_2fa_setup(csrf: str, secret: str, qr: str, why: str = "",
                      error: str = "") -> str:
    """Turning two-factor sign-in on: scan, then type the code to prove it
    worked. Nothing changes until that code is right."""
    grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    must = (f'<p style="color:var(--warning-text);margin:0 0 12px"><b>{esc(why)}</b> '
            f'Set it up below to carry on &mdash; it takes about a minute.</p>'
            if why else "")
    qr_html = (f'<div class="mm-qr">{qr}</div>' if qr else
               '<p class="muted">(The square code cannot be drawn on this '
               'server; use the setup key below.)</p>')
    leave = ('<a href="/logout">Log out</a>' if why
             else '<a href="/account">Back to My account</a>')
    return (
        f'{_QR_CSS}<div class="wrap" style="max-width:640px">'
        f'<h1>Two-factor sign-in</h1>{must}{_flash("", error)}'
        f'<div class="box">'
        f'<p style="margin-top:0">After your password, signing in will also '
        f'ask for a 6-digit code from your phone. Someone who learns your '
        f'password still cannot get in without the phone.</p>'
        f'<h3>1. Get an authenticator app</h3>'
        f'<p class="muted" style="margin-top:0">Any of these, free on the App '
        f'Store and Google Play: Google Authenticator, Microsoft '
        f'Authenticator, Authy, 1Password, Bitwarden.</p>'
        f'<h3>2. Scan this square with the app</h3>{qr_html}'
        f'<p class="muted">Cannot scan? In the app choose <i>Enter a setup '
        f'key</i>, pick <i>Time based</i>, and type:<br>'
        f'<code style="font-size:15px;letter-spacing:1px;user-select:all">'
        f'{esc(grouped)}</code></p>'
        f'<h3>3. Type the code the app now shows</h3>'
        f'<form method="POST" action="/account/2fa">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<div class="actions" style="flex-wrap:wrap">'
        f'<input name="code" aria-label="6-digit code" inputmode="numeric" autocomplete="one-time-code" '
        f'maxlength="8" placeholder="123456" autofocus '
        f'style="font-size:18px;letter-spacing:3px;width:140px">'
        f'<button class="btn" type="submit">Turn on two-factor sign-in'
        f'</button></div></form>'
        f'<p class="muted" style="margin-bottom:0;font-size:13px">Code not '
        f'accepted? The phone\'s clock must be right: set its date and time '
        f'to automatic.</p></div>'
        f'<p class="muted">{leave}</p></div>')


def _render_recovery_codes(codes, first: bool = False) -> str:
    """The recovery codes, shown once. Only their hashes are kept."""
    import urllib.parse
    text = (f"{_BRAND} recovery codes\n"
            "Each one signs you in once, in place of the code from your "
            "phone.\n\n" + "\n".join(codes) + "\n")
    href = "data:text/plain;charset=utf-8," + urllib.parse.quote(text)
    head = ('<p style="color:#15803d;margin-top:0"><b>Two-factor sign-in is '
            'on.</b> From now on, signing in asks for the code from your '
            'phone after your password.</p>' if first else
            '<p style="margin-top:0"><b>New recovery codes made.</b> The old '
            'ones no longer work.</p>')
    return (
        f'<div class="wrap" style="max-width:640px"><h1>Recovery codes</h1>'
        f'<div class="box">{head}'
        f'<p>If your phone is lost or broken, each of these signs you in '
        f'<b>once</b> in place of the 6-digit code. <b>Save them now: they '
        f'are not shown again.</b> Print them, or keep them in a password '
        f'manager &mdash; not only on the phone.</p>'
        f'<pre style="font-size:17px;line-height:1.7;columns:2;'
        f'max-width:360px;user-select:all">{esc(chr(10).join(codes))}</pre>'
        f'<p><a href="{esc(href)}" download="{esc(_BRAND)}-recovery-codes.txt">'
        f'Download them as a file</a></p>'
        f'<p style="margin-bottom:0"><a class="btn" href="/dashboard">I have '
        f'saved them &mdash; carry on</a></p></div></div>')


def _two_factor_box(user, csrf: str, tf) -> str:
    """My account -> Two-factor sign-in."""
    if tf is None:
        return ""
    hidden = (f'<input type="hidden" name="csrf" value="{esc(csrf)}">')
    code_in = ('<input name="code" aria-label="Code from the authenticator app" autocomplete="one-time-code" '
               'maxlength="20" placeholder="code from the app" '
               'style="width:170px">')
    if tf.get("on"):
        left = int(tf.get("left") or 0)
        low = left <= 3
        state = (f'<p style="color:#15803d;margin:0 0 6px"><b>On.</b> Signing '
                 f'in takes your password and the 6-digit code from your '
                 f'phone.</p>'
                 f'<p class="muted" style="margin:0 0 12px;'
                 f'{"color:var(--warning-text)" if low else ""}">{left} recovery '
                 f'code{"" if left == 1 else "s"} left'
                 + (' &mdash; make new ones soon.' if low else '.') + '</p>')
        codes = (f'<form method="POST" action="/account" '
                 f'style="margin:0 0 12px">{hidden}'
                 f'<input type="hidden" name="action" value="2fa_codes">'
                 f'<div class="actions" style="flex-wrap:wrap">{code_in}'
                 f'<button class="btn" type="submit">Make new recovery codes'
                 f'</button></div></form>')
        if tf.get("why"):
            off = (f'<p class="muted" style="margin:0;font-size:13px">'
                   f'It cannot be turned off: {esc(tf["why"][0].lower() + tf["why"][1:])}</p>')
        else:
            off = (f'<form method="POST" action="/account" style="margin:0">'
                   f'{hidden}<input type="hidden" name="action" value="2fa_off">'
                   f'<div class="actions" style="flex-wrap:wrap">'
                   f'<input name="password" type="password" '
                   f'placeholder="your password" style="width:170px">'
                   f'{code_in}<button class="btn red" type="submit">Turn off'
                   f'</button></div></form>')
        body = state + codes + off
    else:
        body = (f'<p style="margin:0 0 12px"><b>Off.</b> Anyone who learns '
                f'your password can sign in as you. Two-factor sign-in also '
                f'asks for a 6-digit code from an app on your phone.</p>'
                f'<a class="btn" href="/account/2fa">Set up two-factor '
                f'sign-in</a>')
    company = ""
    if AuthStore.is_owner(user):
        req = bool(tf.get("org_required"))
        company = (
            f'<form method="POST" action="/account" style="margin:16px 0 0;'
            f'padding-top:12px;border-top:1px solid var(--border)">{hidden}'
            f'<input type="hidden" name="action" value="2fa_require">'
            f'<label class="chk" style="display:block;margin:0 0 8px">'
            f'<input type="checkbox" name="require_2fa" value="1"'
            f'{" checked" if req else ""}> Require two-factor sign-in for '
            f'everyone in {esc(user.get("org_name") or "this company")}</label>'
            f'<p class="muted" style="margin:0 0 10px;font-size:13px">Anyone '
            f'without it is taken to the set-up page the next time they open '
            f'a page. If someone loses their phone and their recovery codes, '
            f'reset it for them on the <a href="/admin">Team</a> page.</p>'
            f'<button class="btn" type="submit">Save</button></form>')
    return (f'<div class="box" id="twofa"><h2 style="margin-top:0">Two-factor '
            f'sign-in</h2>{body}{company}</div>')


def _twofa_reset_box(csrf: str) -> str:
    """Platform admin -> reset someone's two-factor sign-in."""
    return (
        f'<div class="box" id="twofa-reset"><h2 style="margin-top:0">Reset '
        f'two-factor sign-in</h2>'
        f'<p class="muted" style="margin-top:0">For somebody who lost both '
        f'their phone and their recovery codes. Make sure it really is them '
        f'first &mdash; call them on a number you already had &mdash; '
        f'because after this their password alone signs them in until they '
        f'set it up again. They are emailed that it was reset. A company '
        f'owner can do this for their own team on the Team page; your own '
        f'is reset from the server with '
        f'<code>python -m mikromon reset-2fa --user EMAIL</code>.</p>'
        f'<form method="POST" action="/superadmin/reset-2fa" '
        f'onsubmit="return confirm('
        f'{esc(json.dumps("Reset two-factor sign-in for "))} + '
        f'this.email.value + {esc(json.dumps("?"))})">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<div class="actions" style="flex-wrap:wrap">'
        f'<input name="email" aria-label="Email or username" placeholder="email or username" '
        f'style="width:260px">'
        f'<button class="btn red" type="submit">Reset</button></div></form>'
        f'</div>')


def _render_signup(error: str = "", values=None, has_regions: bool = False,
                   confirm_email: bool = True, form_stamp: str = "") -> str:
    v = values or {}
    msg = (f'<p role="alert" style="color:var(--danger-text)">{esc(error)}</p>' if error else "")
    # Every account but the very first confirms its address with a code.
    confirm_note = (
        '<p class="muted" style="margin:-8px 0 4px">'
        'We will email a 6-digit code to this address to confirm it is '
        'yours.</p>' if confirm_email else "")
    return _auth_page("Create account",
            f'{_region_banner(has_regions, "signup")}'
            f'<h1 style="margin-top:0">Create your company account</h1>'
            f'<p class="muted" style="margin-top:0">You\'ll be the owner: you can '
            f'invite team members and choose which devices each one can see.</p>{msg}'
            f'<form method="POST" action="/signup">'
            # Bot protection: a time stamp the server signed when it made
            # this page, and a field people never see (bots fill in every
            # field they find). See _signup_looks_automated in web.py.
            f'<input type="hidden" name="form_stamp" value="{esc(form_stamp)}">'
            f'<div aria-hidden="true" style="position:absolute;left:-10000px;'
            f'top:auto;width:1px;height:1px;overflow:hidden">'
            f'<label>Leave this empty<input name="website" tabindex="-1" '
            f'autocomplete="off"></label></div>'
            f'<p><input name="company" placeholder="Company name" autofocus '
            f'value="{esc(v.get("company", ""))}" style="width:100%"></p>'
            f'<p><input name="email" type="email" placeholder="Your email" '
            f'value="{esc(v.get("email", ""))}" style="width:100%"></p>'
            f'{confirm_note}'
            f'<p><input name="phone" type="tel" placeholder="Mobile number (e.g. +27 82 555 1234)" '
            f'value="{esc(v.get("phone", ""))}" style="width:100%"></p>'
            f'<p class="muted" style="margin:-8px 0 4px">'
            f'We collect your mobile number to help prevent abuse. '
            f'We will never share it or use it for marketing.</p>'
            f'<p><input name="password" type="password" '
            f'placeholder="Password (min 6 characters)" style="width:100%"></p>'
            f'<p style="margin-top:16px"><b style="font-size:13px">WAN failover '
            f'alert recipients</b><br>'
            f'<span style="color:var(--text-faint);font-size:12px">Who should receive an '
            f'email when a router switches to its backup WAN link? '
            f'Separate multiple addresses with commas.</span></p>'
            f'<p><input name="alert_emails" type="text" '
            f'placeholder="it@company.com, manager@company.com" '
            f'value="{esc(v.get("alert_emails", ""))}" style="width:100%"></p>'
            f'{terms_checkbox()}'
            f'<button class="btn" type="submit" style="width:100%">'
            f'{"Continue" if confirm_email else "Create account"}</button></form>'
            f'<p class="muted" style="margin:14px 0 0;text-align:center">'
            f'Already have an account? <a href="/login">Sign in</a></p>',
            description=_SIGNUP_DESCRIPTION)


def _render_signup_verify(token: str, email: str, company: str,
                          error: str = "", notice: str = "") -> str:
    """Step two of signing up: the code from the email."""
    from .auth import OTP_TTL
    msg = (f'<p role="alert" style="color:var(--danger-text)">{esc(error)}</p>' if error else
           f'<p style="color:var(--success-text)">{esc(notice)}</p>' if notice else "")
    hidden = f'<input type="hidden" name="t" value="{esc(token)}">'
    return _auth_page("Confirm your email",
            f'<h1 style="margin-top:0">Check your email</h1>'
            f'<p class="muted" style="margin-top:0">We sent a 6-digit code to '
            f'<b style="color:var(--text);word-break:break-all">{esc(email)}</b>. '
            f'Type it below to finish creating <b style="color:var(--text)">'
            f'{esc(company)}</b>.</p>{msg}'
            f'<form method="POST" action="/signup/verify">{hidden}'
            f'<p><input name="code" aria-label="6-digit code" inputmode="numeric" '
            f'autocomplete="one-time-code" maxlength="7" required autofocus '
            f'pattern="[0-9 ]{{6,7}}" placeholder="000000" aria-label="Code" '
            f'style="width:100%;font-size:24px;letter-spacing:8px;'
            f'text-align:center;font-family:Consolas,monospace"></p>'
            f'<button class="btn" type="submit" style="width:100%">'
            f'Confirm and create account</button></form>'
            f'<p class="muted" style="font-size:12px;margin:12px 0 0">'
            f'The code works for {OTP_TTL // 60} minutes. Not there after a '
            f'minute? Check your spam or junk folder.</p>'
            f'<form method="POST" action="/signup/resend" style="display:flex;'
            f'justify-content:space-between;align-items:center;gap:10px;'
            f'flex-wrap:wrap;margin:14px 0 0">{hidden}'
            f'<button class="btn ghost" type="submit">Send a new code</button>'
            f'<a href="/signup" style="font-size:13px">Wrong address? '
            f'Start again</a></form>')


def _plan_upgrade_box(csrf: str, bill, device_count: int = 0,
                      yoco_on: bool = False) -> str:
    """"I need more routers" answered where the owner already is.

    The Billing tab has the full ladder with every price; this is the short
    version, because somebody who has just hit their device limit is not
    looking for a price list, they are looking for the next size up.

    Only packets LARGER than the current one are offered. Selling somebody a
    downgrade through a payment button would take their money and shrink
    their account, and there is no way to read that as anything but a bug.
    """
    from .billing import PLANS, plan_by_name, MAX_TIER_DEVICES

    b = bill or {}
    cap = b.get("device_limit")
    cur = plan_by_name(b.get("plan", "") or "")
    cur_devices = cur["devices"] if cur else (cap if isinstance(cap, int) else 0)
    if cap is None:
        used = (f'{device_count} of unlimited devices'
                if device_count else 'Unlimited devices')
    else:
        used = f'{device_count} of {cap} device{"" if cap == 1 else "s"} in use'
    name = (f'{cur["devices"]} devices' if cur
            else ("Unlimited" if cap is None else
                  f'{cap} device{"" if cap == 1 else "s"}'))

    bigger = [p for p in PLANS if p["devices"] > (cur_devices or 0)]
    if not bigger:
        # Past the ladder: the answer is a person, not a payment button.
        return (
            f'<div class="box"><h2 style="margin-top:0">Your plan</h2>'
            f'<p style="margin:0 0 6px"><b>{esc(name)}</b> '
            f'<span class="muted">&middot; {esc(used)}</span></p>'
            f'<p class="muted" style="margin:0">Above {MAX_TIER_DEVICES} '
            f'devices we quote per company. '
            f'<a href="/billing">Request a quote on the Billing tab</a>.</p>'
            f'</div>')

    opts = "".join(
        f'<option value="{esc(p["name"])}">{p["devices"]} devices '
        f'&mdash; ${p["price_usd"]:,.2f} per month</option>' for p in bigger)
    if not yoco_on:
        # Card payment off: say where to go rather than showing a button that
        # cannot charge anything.
        return (
            f'<div class="box"><h2 style="margin-top:0">Your plan</h2>'
            f'<p style="margin:0 0 6px"><b>{esc(name)}</b> '
            f'<span class="muted">&middot; {esc(used)}</span></p>'
            f'<p class="muted" style="margin:0">Need more routers? '
            f'<a href="/billing">Pick a bigger packet on the Billing tab</a> '
            f'&mdash; it shows the reference to use when you pay.</p></div>')
    return (
        f'<div class="box"><h2 style="margin-top:0">Your plan</h2>'
        f'<p style="margin:0 0 12px"><b>{esc(name)}</b> '
        f'<span class="muted">&middot; {esc(used)}</span></p>'
        f'<form method="POST" action="/billing/checkout" '
        f'style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<label style="flex:1;min-width:240px">Move up to'
        f'<br><select name="plan" style="width:100%">{opts}</select></label>'
        f'<button class="btn" type="submit">Upgrade</button>'
        f'<div style="flex-basis:100%">{terms_checkbox()}</div>'
        f'</form>'
        f'<p class="muted" style="margin:10px 0 0;font-size:12px">'
        f'You pay by card on Yoco. The bigger packet switches on by itself as '
        f'soon as the payment clears &mdash; usually a few seconds &mdash; '
        f'and the invoice appears on the Billing tab. Time you have already '
        f'paid for is added to, not lost.</p>'
        f'</div>')


def _fmt_api_when(ts) -> str:
    if not ts:
        return "—"
    try:
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(ts)))
    except (TypeError, ValueError, OSError):
        return "—"


def _api_keys_box(user, csrf: str, keys: list, base_url: str = "") -> str:
    """Company API keys: create, list, revoke, and short usage docs."""
    if not AuthStore.is_owner(user):
        return ""
    base = (base_url or "").rstrip("/") or "https://your-server"
    rows = []
    for k in keys or []:
        rows.append(
            f'<tr><td>{esc(k.get("label") or "")}</td>'
            f'<td><code>{esc(k.get("prefix") or "")}…</code></td>'
            f'<td>{esc(_fmt_api_when(k.get("created")))}</td>'
            f'<td>{esc(_fmt_api_when(k.get("last_used")))}</td>'
            f'<td><form method="POST" action="/account" class="inline" '
            f'onsubmit="{confirm_attr("Revoke this API key? External programs using it will stop working.")}">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="action" value="api_key_revoke">'
            f'<input type="hidden" name="key_id" value="{esc(str(k.get("id")))}">'
            f'<button class="btn red" type="submit">Revoke</button>'
            f'</form></td></tr>')
    table = (
        '<div style="overflow-x:auto">'
        '<table class="tbl" style="width:100%;margin:12px 0">'
        '<thead><tr><th>Label</th><th>Prefix</th><th>Created</th>'
        '<th>Last used</th><th></th></tr></thead><tbody>'
        + ("".join(rows) if rows else
           '<tr><td colspan="5" class="muted">No API keys yet.</td></tr>')
        + '</tbody></table></div>')
    docs = f'''
<details style="margin-top:16px">
<summary style="cursor:pointer;font-weight:600">API usage</summary>
<p class="muted" style="font-size:13px">Send the key as
<code>Authorization: Bearer &lt;key&gt;</code> or <code>X-API-Key: &lt;key&gt;</code>.
Every call is limited to this company's routers. Passwords are never returned.</p>
<pre style="white-space:pre-wrap;font-size:12px;background:var(--surface-2);padding:12px;border-radius:8px;overflow:auto"># List this company's devices
curl -sS -H "Authorization: Bearer $EMT_KEY" {esc(base)}/api/v1/devices

# Device details, status and alerts
curl -sS -H "Authorization: Bearer $EMT_KEY" {esc(base)}/api/v1/devices/HQ-Router

# Add a device
curl -sS -X POST -H "Authorization: Bearer $EMT_KEY" -H "Content-Type: application/json" \\
  -d '{{"name":"Branch-1","host":"203.0.113.10","username":"admin","password":"secret"}}' \\
  {esc(base)}/api/v1/devices

# Read interfaces (live)
curl -sS -H "Authorization: Bearer $EMT_KEY" {esc(base)}/api/v1/devices/HQ-Router/interfaces

# Preview then apply a feature (scripts example)
curl -sS -X POST -H "Authorization: Bearer $EMT_KEY" -H "Content-Type: application/json" \\
  -d '{{"apply":false,"new_name":"hello","new_source":":log info hi"}}' \\
  {esc(base)}/api/v1/devices/HQ-Router/features/scripts

# Run a RouterOS API command
curl -sS -X POST -H "Authorization: Bearer $EMT_KEY" -H "Content-Type: application/json" \\
  -d '{{"path":"/interface","command":"print"}}' \\
  {esc(base)}/api/v1/devices/HQ-Router/command

# Run RouterOS script source
curl -sS -X POST -H "Authorization: Bearer $EMT_KEY" -H "Content-Type: application/json" \\
  -d '{{"source":":put [/system identity get name]"}}' \\
  {esc(base)}/api/v1/devices/HQ-Router/script
</pre>
<p class="muted" style="font-size:13px">Other useful paths:
<code>GET .../status</code>, <code>.../alerts</code>, <code>.../snapshot</code>,
<code>GET .../features</code>, <code>PUT/PATCH/DELETE .../devices/{{name}}</code>.
A suspended company receives HTTP 402.</p>
</details>'''
    return (
        f'<div class="box" id="api-keys"><h2 style="margin-top:0">API keys</h2>'
        f'<p class="muted" style="margin-top:0">Create a key so an external '
        f'program can manage this company\'s MikroTik routers over the REST API. '
        f'The key is shown once. Store it somewhere safe.</p>'
        f'<form method="POST" action="/account" style="display:flex;gap:8px;'
        f'flex-wrap:wrap;align-items:end;margin-bottom:8px">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="hidden" name="action" value="api_key_create">'
        f'<label class="f">Label<br><input name="label" maxlength="80" '
        f'placeholder="e.g. Office automation" required '
        f'style="min-width:220px"></label>'
        f'<button class="btn" type="submit">Create API key</button>'
        f'</form>'
        f'{table}{docs}</div>')


def _render_new_api_key(user, raw_key: str, label: str) -> str:
    """Shown once, immediately after a key is created."""
    inner = (
        f'<div class="wrap"><h1>API key created</h1>'
        f'<div class="box">'
        f'<p>Copy this key now. It will not be shown again.</p>'
        f'<p class="muted">Label: <b>{esc(label)}</b></p>'
        f'<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">'
        f'<input id="emt-api-key" readonly value="{esc(raw_key)}" '
        f'style="flex:1;min-width:240px;font-family:ui-monospace,monospace">'
        f'<button class="btn" type="button" id="emt-api-copy">Copy</button>'
        f'</div>'
        f'<p style="margin-top:16px"><a class="btn" href="/account#api-keys">'
        f'Back to API keys</a></p>'
        f'</div></div>'
        f'<script>(function(){{'
        f'var b=document.getElementById("emt-api-copy");'
        f'var i=document.getElementById("emt-api-key");'
        f'function ok(){{b.textContent="Copied";}}'
        f'b.onclick=function(){{'
        f'if(navigator.clipboard&&window.isSecureContext){{'
        f'navigator.clipboard.writeText(i.value).then(ok);return;}}'
        f'i.select();try{{document.execCommand("copy");ok();}}catch(e){{}}'
        f'}};}})();</script>')
    return _page("API key created", _header(user, "/account") + inner)


def _render_account(user, csrf: str, msg: str = "", error: str = "",
                    org: dict | None = None, bill=None,
                    device_count: int = 0,
                    yoco_on: bool = False, twofa=None,
                    telegram_html: str = "",
                    api_html: str = "") -> str:
    note = _flash(msg, error)
    org_name = user.get("org_name", "")
    uname_row = (f'<p>Username <span class="muted">(your existing login — you can '
                 f'keep using it)</span><br><input value="{esc(user["username"])}" '
                 f'disabled style="width:100%;max-width:360px;background:var(--surface-2)">'
                 f'</p>') if user.get("username") else ""
    email_hint = ("Add an email to sign in with it too"
                  if user.get("username") and not user.get("email")
                  else "Used to sign in")
    personal_box = (
        f'<div class="box"><h2 style="margin-top:0">Personal details</h2>'
        f'<form method="POST" action="/account">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="action" value="personal">'
        f'{uname_row}'
        f'<p>Email <span class="muted">({email_hint})</span><br>'
        f'<input name="email" type="email" aria-label="Email" value="{esc(user.get("email") or "")}" '
        f'style="width:100%;max-width:360px"></p>'
        f'<p>New password <span class="muted">(leave blank to keep current)</span>'
        f'<br><input name="password" type="password" aria-label="New password" placeholder="min 6 characters" '
        f'autocomplete="new-password" style="width:100%;max-width:360px"></p>'
        f'<p>Current password <span class="muted">(needed to change your '
        f'email or password)</span><br><input name="current_password" aria-label="Current password" '
        f'type="password" autocomplete="current-password" '
        f'style="width:100%;max-width:360px"></p>'
        f'<button class="btn" type="submit">Save changes</button>'
        f'</form></div>')

    # Opt-in per person rather than one company-wide list. An owner who ticks
    # this hears about every router; a member hears only about the ones
    # allocated to them, which is the difference between a useful alert and
    # one more mail rule. Scoped by the same check that decides what they can
    # see in the dashboard, so the two can never disagree.
    _mine = ("every router in the company" if AuthStore.is_owner(user)
             else "only the routers allocated to you")
    alerts_box = (
        f'<div class="box"><h2 style="margin-top:0">Alert emails</h2>'
        f'<form method="POST" action="/account">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="action" value="alerts">'
        f'<label class="chk" style="display:block;margin:0 0 10px">'
        f'<input type="checkbox" name="alert_optin" value="1"'
        + (" checked" if user.get("alert_optin") else "")
        + f'> Email me when a router goes down or comes back</label>'
        f'<p class="muted" style="margin:0 0 12px;font-size:13px">'
        f'Sent to <b>{esc(user.get("email") or "your account email")}</b>, '
        f'covering <b>{_mine}</b>. Turning this on does not affect anyone '
        f'else, and the company-wide list on the Company details page keeps '
        f'working alongside it.</p>'
        + ('<p class="muted" style="margin:0 0 12px;font-size:13px;'
           'color:var(--warning-text)">Add an email address above first — there is '
           'nowhere to send these yet.</p>' if not user.get("email") else "")
        + f'<button class="btn" type="submit">Save</button>'
        f'</form></div>')
    company_box = ""
    if AuthStore.is_owner(user) and org is not None:
        o = org
        sched = o.get("report_schedule") or "none"
        def _sched_opt(val, label):
            sel = ' selected' if sched == val else ''
            return f'<option value="{val}"{sel}>{label}</option>'
        company_box = (
            f'<div class="box"><h2 style="margin-top:0">Company details</h2>'
            f'<form method="POST" action="/account">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="action" value="company">'
            f'<div class="fields">'
            f'<label class="f full">Company name <span style="color:var(--danger-text)">*</span>'
            f'<input name="org_name" value="{esc(o.get("name", ""))}" '
            f'style="width:100%" required></label>'
            f'<label class="f">Primary contact'
            f'<input name="org_contact" value="{esc(o.get("contact", ""))}" '
            f'placeholder="Contact person name" style="width:100%"></label>'
            f'<label class="f">Company phone'
            f'<input name="org_phone" value="{esc(o.get("phone", ""))}" '
            f'placeholder="+27 11 555 0000" style="width:100%"></label>'
            f'<label class="f">VAT / Tax number'
            f'<input name="org_vat" value="{esc(o.get("vat_number", ""))}" '
            f'placeholder="VAT number" style="width:100%"></label>'
            f'<label class="f full">Physical address'
            f'<input name="org_address" value="{esc(o.get("address", ""))}" '
            f'placeholder="Street, City, Province, Postal code" style="width:100%"></label>'
            f'</div>'
            f'<h3 style="margin:20px 0 8px">Alert notifications</h3>'
            f'<div class="fields">'
            f'<label class="f full">WAN alert recipients'
            f'<span style="color:var(--text-faint);font-size:12px;font-weight:normal;margin-left:6px">'
            f'Comma-separated — notified when any WAN uplink changes state</span>'
            f'<div style="display:flex;gap:8px;align-items:center">'
            f'<input name="alert_emails" type="text" id="alert_emails_input" '
            f'value="{esc(", ".join(o.get("alert_emails") or []))}" '
            f'placeholder="it@company.com, manager@company.com" '
            f'style="flex:1;min-width:0"></div></label>'
            f'<label class="f full">Status report emails'
            f'<span style="color:var(--text-faint);font-size:12px;font-weight:normal;margin-left:6px">'
            f'Send a device status summary to alert recipients</span>'
            f'<select name="report_schedule" style="width:auto">'
            + _sched_opt("none", "Disabled")
            + _sched_opt("weekly", "Weekly (every 7 days)")
            + _sched_opt("biweekly", "Bi-weekly (every 14 days)")
            + _sched_opt("monthly", "Monthly (every 30 days)")
            + f'</select></label>'
            f'<label class="f full">While a site runs on its backup line'
            f'<span style="color:var(--text-faint);font-size:12px;font-weight:normal;'
            f'margin-left:6px">Remind the alert recipients that it is still '
            f'on the backup, until the main line is back</span>'
            f'<select name="backup_reminder_hours" style="width:auto">'
            + "".join(
                f'<option value="{h}"'
                f'{" selected" if h == o.get("backup_reminder_hours", 2) else ""}>'
                f'{"Never" if not h else ("Every hour" if h == 1 else f"Every {h} hours")}'
                f'</option>' for h in (1, 2, 4, 8, 12, 0))
            + f'</select></label>'
            f'<label class="chk full" style="margin-top:4px">'
            f'<input type="checkbox" name="cause_emails" value="1"'
            f'{" checked" if o.get("cause_emails", True) else ""}> '
            f'Email the possible cause once the AI monitor has looked online '
            f'for outages in the area</label>'
            f'</div>'
            f'<div style="margin-top:16px;display:flex;gap:8px;flex-wrap:wrap">'
            f'<button class="btn" type="submit">Save company details</button>'
            f'</div></form>'
            f'<div style="margin-top:12px;display:flex;align-items:center;gap:10px">'
            f'<button class="btn" data-csrf="{esc(csrf)}" '
            f'style="background:#0f766e;border-color:#0f766e" '
            f'onclick="mmSendTestEmail(this)">'
            f'&#9993; Send test email</button>'
            f'<span style="color:var(--text-faint);font-size:12px">'
            f'Sends a test notification to the alert recipients above</span>'
            f'</div>'
            + (telegram_html or "")
            + '</div>'
            + _EMAIL_POPUP_HTML)
    plan_box = (_plan_upgrade_box(csrf, bill, device_count, yoco_on)
                if AuthStore.is_owner(user)
                and user.get("_show_billing") else "")
    inner = (
        f'<div class="wrap"><h1>My account</h1>'
        f'<p class="muted" style="margin-top:-8px">'
        f'Company: <b>{esc(org_name)}</b> &middot; Role: <b>{esc(user["role"])}</b></p>'
        f'{note}'
        f'{plan_box}{personal_box}{_two_factor_box(user, csrf, twofa)}'
        f'{alerts_box}'
        f'{company_box}'
        f'{api_html}'
        f'</div>')
    return _page("My account", _header(user, "/account") + inner)


_EMAIL_POPUP_HTML = """
<div id="mm-email-popup" style="display:none;position:fixed;inset:0;
  background:rgba(0,0,0,.5);z-index:9999;align-items:center;justify-content:center">
 <div style="background:var(--surface);color:var(--text);border-radius:10px;max-width:440px;width:90%;
   padding:28px 28px 20px;box-shadow:0 8px 32px rgba(0,0,0,.25)">
  <div id="mm-ep-icon" style="font-size:36px;margin-bottom:10px"></div>
  <div id="mm-ep-title" style="font-weight:700;font-size:17px;margin-bottom:8px"></div>
  <div id="mm-ep-msg" style="font-size:14px;line-height:1.6;color:#374151;
    word-break:break-word"></div>
  <button class="btn" style="margin-top:20px"
    onclick="document.getElementById('mm-email-popup').style.display='none'">
   Close</button>
 </div>
</div>
<script>
function mmSendTestEmail(btn) {
  btn.textContent = '⏳ Sending…';
  btn.disabled = true;
  fetch('/account/send-test-email', {
    method: 'POST',
    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: 'csrf=' + encodeURIComponent(btn.getAttribute('data-csrf'))
  })
  .then(function(r) { return r.json(); })
  .then(function(d) {
    btn.textContent = '✉ Send test email';
    btn.disabled = false;
    var ok = d.ok;
    document.getElementById('mm-ep-icon').textContent  = ok ? '✅' : '❌';
    document.getElementById('mm-ep-title').style.color = ok ? '#16a34a' : '#dc2626';
    document.getElementById('mm-ep-title').textContent = ok ? 'Email sent!' : 'Failed to send';
    document.getElementById('mm-ep-msg').textContent   = ok ? d.msg : d.error;
    document.getElementById('mm-email-popup').style.display = 'flex';
  })
  .catch(function(e) {
    btn.textContent = '✉ Send test email';
    btn.disabled = false;
    document.getElementById('mm-ep-icon').textContent  = '❌';
    document.getElementById('mm-ep-title').style.color = '#dc2626';
    document.getElementById('mm-ep-title').textContent = 'Failed to send';
    document.getElementById('mm-ep-msg').textContent   = 'Network error: ' + e.message;
    document.getElementById('mm-email-popup').style.display = 'flex';
  });
}
</script>"""


_ADMIN_JS = """
<script>
 // When "All devices" is ticked, grey out + ignore the individual chips.
 // Exclude .allbox itself so name="all" is still submitted with the form.
 function syncAll(box){
   var grp=box.closest('.devsel');
   grp.querySelectorAll('.chips input:not(.allbox)').forEach(function(c){
     c.disabled=box.checked; c.closest('label').style.opacity=box.checked?.45:1;});
 }
 document.querySelectorAll('.allbox').forEach(function(b){
   syncAll(b); b.addEventListener('change',function(){syncAll(b);});});
</script>"""


def _device_chips(known_devices, selected, all_on) -> str:
    """A wrapped set of device toggles + an 'All devices' master toggle."""
    chips = "".join(
        f'<label><input type="checkbox" name="devices" value="{esc(d)}"'
        f'{" checked" if all_on or d in selected else ""}> {esc(d)}</label>'
        for d in known_devices) or '<span class="muted">no devices yet</span>'
    return (f'<div class="devsel"><div class="chips">'
            f'<label style="background:var(--accent-soft)"><input type="checkbox" name="all" '
            f'class="allbox"{" checked" if all_on else ""}> <b>All devices</b></label>'
            f'{chips}</div></div>')


def _render_admin(auth: AuthStore, known_devices, csrf: str, user,
                  msg: str = "", error: str = "", roadwarrior_box: str = "") -> str:
    rows = []
    for u in auth.list_users(user["org_id"]):
        is_all = u["devices"] == "*"
        selected = set() if is_all else set(u["devices"])
        acct = u["login"]
        is_self = acct == user["login"]
        reset_2fa = ""
        if u.get("totp_on") and not is_self and not u.get("is_superadmin"):
            reset_2fa = f'''
            <form method="POST" action="/admin/reset-2fa" style="margin-top:6px"
              onsubmit="{confirm_attr(f"Reset two-factor sign-in for {_who(u)}? Their password alone will sign them in until they set it up again.")}">
              <input type="hidden" name="csrf" value="{csrf}">
              <input type="hidden" name="account" value="{esc(acct)}">
              <button class="btn" type="submit">Reset two-factor</button>
            </form>'''
        rows.append(f"""<tr>
          <td><b>{esc(_who(u))}</b><div class="muted" style="font-size:12px">two-factor {"on" if u.get("totp_on") else "off"}</div></td>
          <td><span class="pill {esc(u['role'])}">{esc(u['role'])}</span></td>
          <td>
            <form method="POST" action="/admin/update">
              <input type="hidden" name="csrf" value="{csrf}">
              <input type="hidden" name="account" value="{esc(acct)}">
              <div class="actions" style="margin-bottom:8px">
                <select name="role" aria-label="Role">
                  <option value="member"{' selected' if u['role']=='member' else ''}>member</option>
                  <option value="owner"{' selected' if u['role']=='owner' else ''}>owner</option>
                </select>
                <button class="btn" type="submit">Save changes</button>
              </div>
              {_device_chips(known_devices, selected, is_all)}
            </form>
          </td>
          <td>{'' if is_self else f'''
            <form method="POST" action="/admin/delete"
              onsubmit="{confirm_attr(f"Delete user {_who(u)}?")}">
              <input type="hidden" name="csrf" value="{csrf}">
              <input type="hidden" name="account" value="{esc(acct)}">
              <button class="btn red" type="submit">Delete</button>
            </form>'''}{reset_2fa}
          </td></tr>""")
    note = _flash(msg, error)
    inner = (
        f'<div class="wrap"><h1>Team &mdash; {esc(user.get("org_name", ""))}</h1>'
        f'{note}'
        f'<p class="muted" style="margin-top:-8px">'
        f'Company details and alert settings are in '
        f'<a href="/account">Account</a>.</p>'
        f'<div class="box"><table>'
        f'<tr><th>Email</th><th>Role</th><th>Allowed devices</th><th><span class="sr-only">Actions</span></th></tr>'
        f'{"".join(rows)}</table></div>'
        f'<div class="box"><h2>Add a team member</h2>'
        f'<form method="POST" action="/admin/add">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<div class="actions" style="margin-bottom:12px;flex-wrap:wrap">'
        f'<input name="email" type="email" aria-label="Email" placeholder="email">'
        f'<input name="password" type="password" aria-label="Password" placeholder="password (min 6)">'
        f'<select name="role" aria-label="Role"><option value="member">member</option>'
        f'<option value="owner">owner</option></select>'
        f'</div>'
        f'<p class="muted" style="margin:0 0 6px">Which devices may this member see?</p>'
        f'{_device_chips(known_devices, set(), False)}'
        f'<div style="margin-top:14px">'
        f'<button class="btn" type="submit">Add member</button></div>'
        f'</form></div>'
        f'{roadwarrior_box}'
        f'</div>')
    return _page("Team", _header(user, "/admin") + inner + _ADMIN_JS)


def _contact_line(contact: dict | None) -> str:
    """'Email Jane at jane@x.com' — or '' if the superadmin never set one."""
    if not contact or not contact.get("email"):
        return ""
    email = contact["email"]
    name = (contact.get("name") or "").strip()
    who = f"{esc(name)} at " if name else ""
    return (f'Email {who}<a href="mailto:{esc(email)}">{esc(email)}</a> to '
            f'arrange payment and reactivation.')


def _grace_banner_html(days_left: float, contact: dict | None = None) -> str:
    days = max(1, int(days_left) + 1)
    plural = "day" if days == 1 else "days"
    line = _contact_line(contact)
    return (f'<div style="background:#fef3c7;border-bottom:2px solid #d97706;'
            f'padding:10px 20px;text-align:center;font-size:13px;color:#92400e">'
            f'<b>Payment due.</b> You have {days} {plural} before your '
            f'account is paused. '
            + (f'{line} ' if line else "")
            + f'<a href="/billing" style="color:#92400e;font-weight:700">Pay now</a>'
            f'</div>')


def _change_packet_box(csrf, current_plan, device_count, period_end,
                       pending=None, currency="USD") -> str:
    """Pick a different packet, and choose when it takes effect.

    Deliberately shows both prices before anything is chosen. The customer
    is deciding between paying part of a month now and waiting a fortnight,
    and they cannot make that decision from a list of monthly prices alone.
    """
    from .billing import (PLANS, plan_by_name, upgrade_quote, money,
                          BILLING_DAY, UPGRADE_HOLD_DAYS)
    cur = plan_by_name(current_plan) if current_plan else None
    when = (time.strftime("%d %B %Y", time.localtime(period_end))
            if period_end else f"the {BILLING_DAY}th")

    if pending:
        from_txt = time.strftime("%d %B %Y", time.localtime(pending["from"]))
        return (
            f'<div class="box"><h2>Plan change booked</h2>'
            f'<p style="margin:0 0 10px">You move to '
            f'<b>{esc(pending["label"])}</b> on <b>{esc(from_txt)}</b>. '
            f'Nothing changes before then, and nothing more is owed.</p>'
            f'<form method="POST" action="/billing/change-plan">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="cancel" value="1">'
            f'<button class="btn ghost" type="submit">Cancel this change'
            f'</button></form></div>')

    rows = []
    for p in PLANS:
        q = upgrade_quote(cur, p, period_end) if period_end else None
        if cur and p["name"] == cur["name"]:
            note = "current plan"
        elif q and q["kind"] == "upgrade":
            note = f'{money(q["due_now"], currency)} now, or free on the {BILLING_DAY}th'
        elif q and q["kind"] == "downgrade":
            note = f'free, from the {BILLING_DAY}th'
        else:
            # Nothing to add to the price the option already shows.
            note = ""
        fits = "" if p["devices"] >= device_count else " — too small for your "
        fits += f"{device_count} devices" if fits else ""
        rows.append(
            f'<option value="{esc(p["name"])}"'
            f'{" selected" if cur and p["name"] == cur["name"] else ""}'
            f'{" disabled" if p["devices"] < device_count else ""}>'
            f'{p["devices"]} devices &mdash; {money(p["price"], currency)}/mo'
            f'{f" ({esc(note)})" if note else ""}{esc(fits)}</option>')

    return (
        f'<div class="box" id="change-plan"><h2>Change your plan</h2>'
        f'<p class="muted" style="margin:0 0 12px">You are on '
        f'<b>{esc((cur or {}).get("label", "the free plan"))}</b>, paid until '
        f'<b>{esc(when)}</b>.</p>'
        f'<form method="POST" action="/billing/change-plan">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<label class="f">New plan<br>'
        f'<select name="plan" style="width:100%;max-width:420px;padding:7px">'
        f'{"".join(rows)}</select></label>'
        f'<div style="margin-top:14px;display:flex;gap:10px;flex-wrap:wrap">'
        f'<button class="btn" type="submit" name="when" value="renewal">'
        f'Change on the {BILLING_DAY}th</button>'
        f'<button class="btn ghost" type="submit" name="when" value="now">'
        f'Change now &mdash; invoice me the difference</button></div>'
        f'</form>'
        f'<div style="margin-top:14px;padding:10px 12px;border-radius:6px;'
        f'background:rgba(148,163,184,0.12);font-size:12px">'
        f'<p style="margin:0 0 6px"><b>Change on the {BILLING_DAY}th</b> '
        f'costs nothing now. Your next invoice is simply the new price. A '
        f'smaller plan can only start then, because this month is already '
        f'paid.</p>'
        f'<p style="margin:0"><b>Change now</b> invoices only the difference '
        f'for the days left this month. Your renewal date does not move. '
        f'The bigger plan starts when that invoice is paid. If it is not '
        f'paid within {UPGRADE_HOLD_DAYS} days, the request lapses and you '
        f'can ask again.</p></div></div>')


def _fitting_tier(device_count: int):
    """The smallest packet that holds this many devices, or None if the
    company is past the last tier (and so needs a quote) or has none yet.

    Smallest-that-fits rather than nearest: a packet the company has already
    outgrown is not a recommendation, it is a cap they hit on the first day.
    """
    if not device_count or device_count <= 0:
        return None
    for p in PLANS:
        if p["devices"] >= device_count:
            return p
    return None


def _quote_request_box(csrf: str, device_count: int = 0) -> str:
    """The path out of the ladder for a company bigger than the last packet.

    Above 100 devices the shape of the deal stops being something a price
    table can answer -- support terms, onboarding, billing cycle -- so this
    asks for a conversation instead of quoting a number nobody can honour.
    Shown to everyone, not only to companies already over the line: a customer
    planning a 300-site rollout needs to know the door exists BEFORE they
    conclude the product stops at 100 and go elsewhere.
    """
    over = needs_quote(device_count)
    prompt = (f'You are monitoring {device_count} devices, which is past the '
              f'largest plan. Tell us what you need and we will come back '
              f'to you with a quote.'
              if over else
              f'Plans go up to {MAX_TIER_DEVICES} devices. If you need more '
              f'than that, ask for a quote and we will put together pricing '
              f'that fits.')
    return (
        f'<div class="box"'
        + (' style="border-color:#2563eb"' if over else '')
        + f'><h2>More than {QUOTE_ABOVE_DEVICES} devices?</h2>'
        f'<p class="muted" style="margin-top:0">{esc(prompt)}</p>'
        f'<form method="POST" action="/billing/quote">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<div style="display:grid;grid-template-columns:'
        f'repeat(auto-fit,minmax(200px,1fr));gap:10px">'
        f'<label>Devices you need<br><input name="devices" type="number" '
        f'min="{QUOTE_ABOVE_DEVICES + 1}" max="100000" '
        f'value="{max(int(device_count or 0), QUOTE_ABOVE_DEVICES + 1)}" '
        f'required style="width:100%"></label>'
        f'<label>Best contact<br><input name="contact" '
        f'placeholder="name@company.com or a phone number" '
        f'style="width:100%"></label>'
        f'</div>'
        f'<label style="display:block;margin-top:10px">Anything we should '
        f'know<br><textarea name="note" rows="3" style="width:100%" '
        f'placeholder="Timelines, sites, support needs — whatever helps us '
        f'quote accurately."></textarea></label>'
        f'<div style="margin-top:10px"><button class="btn" type="submit">'
        f'Request a quote</button></div>'
        f'</form></div>')


def _order_usd(order: dict, plan: dict | None) -> str:
    """An order's amount as the dollar figure the customer chose.

    A card payment is stored in rands, because Yoco settles in rands, with
    the rate it was converted at. The list shows the dollars that came from;
    the invoice behind the button keeps the rand charge, since that is the
    record of what the card was actually charged.
    """
    amount = (order.get("amount_cents") or 0) / 100
    cur = str(order.get("currency") or BILLING_CURRENCY).upper()
    if cur == "ZAR":
        rate = float(order.get("fx_rate") or 0.0)
        if rate > 0:
            return money(round(amount / rate, 2), "USD")
        if plan and plan.get("price_usd"):
            return money(float(plan["price_usd"]) * int(order.get("months")
                                                        or 1), "USD")
    return money(amount, cur)


def _waiting_box(orders, csrf: str = "", reference: str = "",
                 current_label: str = "") -> str:
    """An upgrade asked for and not yet paid, at the top -- where whoever
    pressed Change now is looking: how to pay it (card, or a transfer with
    the reference), the day it lapses, and a way to withdraw it. It used to
    appear only when card payment was on, so on an EFT-only server the
    request vanished from view with nothing anybody could do about it."""
    from .billing import upgrade_lapses_at
    for o in orders:
        if o.get("kind") != "upgrade" or o.get("status") in (
                "paid", "cancelled", "lapsed", "replaced"):
            continue
        plan = plan_by_name(o.get("plan", ""))
        what = (f'Upgrade to {plan["devices"]} devices' if plan
                else "Upgrade")
        until = time.strftime("%d %B %H:%M",
                              time.localtime(upgrade_lapses_at(o)))
        how = ("" if o.get("pay_link") else
               f' Pay by bank transfer quoting <b>{esc(reference)}</b>.'
               if reference else "")
        pay = (f'<a class="btn" href="{esc(o["pay_link"])}">Pay now</a>'
               if o.get("pay_link") else "")
        withdraw = (
            f'<form method="POST" action="/billing/change-plan" '
            f'style="display:inline">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="withdraw" value="{int(o["id"])}">'
            f'<button class="btn ghost" type="submit">Cancel this upgrade'
            f'</button></form>' if csrf else "")
        stay = f" on {esc(current_label)}" if current_label else ""
        return (f'<div class="box" style="border-left:4px solid #d97706;'
                f'display:flex;align-items:center;justify-content:space-between;'
                f'gap:12px;flex-wrap:wrap"><div><b>{esc(what)}</b> &middot; '
                f'{_order_usd(o, plan)} waiting for payment'
                f'<div class="muted" style="font-size:13px">The bigger '
                f'plan starts as soon as it is paid.{how} Not paid by '
                f'<b>{esc(until)}</b>, the request lapses and you stay'
                f'{stay}; you can ask again.</div></div>'
                f'<div style="display:flex;gap:8px;flex-wrap:wrap">{pay}'
                f'{withdraw}</div></div>')
    return ""


def _owed_box(order, reference: str = "", grace_end=None) -> str:
    """The renewal invoice a company that has fallen behind still owes, at
    the top of Billing: what it is, how much, and how to pay it.

    The same invoice, for the same amount, that the email, the reminders and
    the suspended page all point at -- the Billing tab used to offer its own
    pro rata price beside it instead, and the invoice stayed open to be paid
    a second time."""
    plan = plan_by_name(order.get("plan", ""))
    if str(order.get("plan") or "") == "quoted":
        what = "your agreed plan"
    else:
        what = (f'{plan["devices"]} devices' if plan
                else order.get("plan") or "your packet")
    due = (time.strftime("%d %B %Y", time.localtime(float(order["due"])))
           if order.get("due") else "")
    when = (f' Pay it by <b>{esc(time.strftime("%d %B %Y", time.localtime(float(grace_end))))}'
            f'</b> or the account is suspended.'
            if grace_end and float(grace_end) > time.time() else "")
    how = ("" if order.get("pay_link") else
           f' Pay by bank transfer quoting <b>{esc(reference)}</b>; the bank '
           f'details are on the invoice.' if reference else "")
    pay = (f'<a class="btn" href="{esc(order["pay_link"])}">Pay now</a>'
           if order.get("pay_link") else "")
    view = (f'<a class="btn ghost" href="/billing/invoice?id='
            f'{int(order["id"])}">View invoice</a>')
    return (f'<div class="box" style="border-left:4px solid #dc2626;'
            f'display:flex;align-items:center;justify-content:space-between;'
            f'gap:12px;flex-wrap:wrap"><div><b>Invoice for {esc(what)}</b> '
            f'&middot; {_order_usd(order, plan)} overdue'
            + (f' since {esc(due)}' if due else "")
            + f'<div class="muted" style="font-size:13px">This month has '
            f'already started, so the invoice is owed in full.{when}{how}</div></div>'
            f'<div style="display:flex;gap:8px;flex-wrap:wrap">{pay}{view}'
            f'</div></div>')


def _orders_box(orders) -> str:
    """What this company has bought, newest first, each with its invoice.

    A payment with no document is a line on a bank statement and an argument
    six months later. The invoice is generated from the order row, so it says
    what was actually charged rather than what the price list says today.
    """
    if not orders:
        return ""
    rows = ""
    for o in orders:
        when = time.strftime("%d %b %Y", time.localtime(
            o.get("paid") or o.get("created") or 0))
        plan = plan_by_name(o.get("plan", ""))
        if str(o.get("plan") or "") == "quoted":
            what = "Custom quote"
        else:
            what = (f'{plan["devices"]} devices' if plan else o.get("plan", "?"))
        months = int(o.get("months") or 1)
        upgrade = o.get("kind") == "upgrade"
        span = ("upgrade for the rest of the month" if upgrade else
                f'{months} month{"" if months == 1 else "s"}')
        amount = _order_usd(o, plan)
        if o.get("status") == "paid":
            # Beside the price, what the card was charged: the figure on
            # the bank statement.
            from .billing import money, order_amounts
            _amt = order_amounts(o)
            if (_amt["charged"] is not None
                    and _amt["charged_currency"] not in (None, "USD")):
                amount += (f' <span class="muted">('
                           f'{money(_amt["charged"], _amt["charged_currency"])}'
                           f')</span>')
            state = '<span class="badge ok">Paid</span>'
            act = (
                '<span style="display:inline-flex;gap:6px;flex-wrap:wrap">'
                f'<a class="btn ghost" style="padding:4px 12px" '
                f'href="/billing/invoice?id={int(o["id"])}">View</a>'
                f'<a class="btn ghost" style="padding:4px 12px" '
                f'href="/billing/payslip.pdf?id={int(o["id"])}">Download</a>'
                '</span>')
        elif o.get("status") == "lapsed" and not upgrade:
            state = ('<span class="muted">Lapsed &mdash; the month it was '
                     'for ended unpaid</span>')
            act = ""
        elif o.get("status") == "lapsed":
            from .billing import UPGRADE_HOLD_DAYS
            state = (f'<span class="muted">Lapsed &mdash; not paid within '
                     f'{UPGRADE_HOLD_DAYS} days</span>')
            act = ""
        elif o.get("status") == "cancelled":
            state = '<span class="muted">Cancelled</span>'
            act = ""
        elif o.get("status") == "replaced":
            state = ('<span class="muted">Replaced by the invoice for your '
                     'new packet</span>')
            act = ""
        elif o.get("pay_link"):
            state = '<span class="badge warn">Due</span>'
            act = (f'<a class="btn" style="padding:4px 12px" '
                   f'href="{esc(o["pay_link"])}">Pay</a>')
        elif o.get("due") and not upgrade:
            # A renewal invoice, raised before its 28th. It used to read
            # "Not completed" with nothing to click: the one row a company
            # paying by transfer needed to open.
            state = '<span class="badge warn">Due</span>'
            act = (f'<a class="btn ghost" style="padding:4px 12px" '
                   f'href="/billing/invoice?id={int(o["id"])}">View</a>')
        else:
            state = '<span class="badge warn">Pending</span>'
            act = ""
        rows += (f'<tr><td>{esc(when)}</td>'
                 f'<td>{esc(what)} &middot; {esc(span)}</td>'
                 f'<td style="white-space:nowrap">{amount}</td>'
                 f'<td>{state}</td><td>{act}</td></tr>')
    return (f'<div class="box" id="invoices"><h2>Invoices &amp; payments</h2>'
            f'<table><thead><tr><th>Date</th><th>Description</th><th>Amount</th>'
            f'<th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>{rows}</tbody></table>'
            f'</div>')


def _invoice_logo() -> str:
    """The mark and wordmark, for a document somebody prints or saves.

    Inlined rather than linked: an invoice gets saved as a PDF, emailed, and
    opened months later on a machine that cannot reach this server, and a
    logo that resolves to a broken image then is worse than no logo.
    """
    from .brand import lockup_svg
    return ('<div style="display:flex;justify-content:flex-end">'
            + lockup_svg(34) + '</div>')


def _pay_page(order, error: str, *, paid: bool = False,
              org_name: str = "", token: str = "") -> str:
    """Pay one invoice by card. No login, and nothing else on the page.

    Deliberately bare. Somebody arriving here has an invoice in front of
    them and one thing to do; a menu, a login prompt or an account summary
    would be an invitation to go and do something else, and the whole point
    of this page is that the automatic path is the easy one.
    """
    from .billing import money, plan_by_name

    if error:
        inner = (f'<h1 style="font-size:20px;margin:0 0 10px">Payment link'
                 f'</h1><p>{esc(error)}</p>')
    elif paid:
        inner = (f'<h1 style="font-size:20px;margin:0 0 10px;color:#15803d">'
                 f'Already paid</h1>'
                 f'<p>This invoice has been settled &mdash; nothing more is '
                 f'owed, and your service carries on. Thank you.</p>')
    else:
        plan = plan_by_name(order.get("plan", "")) or {}
        amount = (order.get("amount_cents") or 0) / 100
        cur = str(order.get("currency") or "USD").upper()
        devices = plan.get("devices")
        inner = (
            f'<h1 style="font-size:20px;margin:0 0 4px">Pay your invoice</h1>'
            f'<p class="muted" style="margin:0 0 18px">'
            f'{esc(org_name) if org_name else "Your account"}'
            f'{f" &middot; up to {devices} devices" if devices else ""}</p>'
            f'<div style="font-size:34px;font-weight:700;letter-spacing:-.02em;'
            f'margin-bottom:4px">{esc(money(amount, cur))}</div>'
            f'<p class="muted" style="margin:0 0 20px;font-size:13px">'
            + ("Upgrade for the rest of this month: the difference between "
               "your packets. Your renewal date does not change."
               if order.get("kind") == "upgrade" else
               "Pro rata for the days until the next 28th. After that, "
               "the packet renews at the full monthly price."
               if order.get("kind") == "first" else
               "Router monitoring, the full monthly price.")
            + '</p>'
            f'<form method="POST" action="/pay">'
            f'<input type="hidden" name="t" value="{esc(token)}">'
            f'{terms_checkbox("Payments are not refundable.")}'
            f'<button class="btn" type="submit" style="width:100%;'
            f'padding:12px;font-size:15px">Pay by card</button></form>'
            f'<p class="muted" style="font-size:12px;margin:14px 0 0">'
            f'Your service continues the moment the payment goes through '
            f'&mdash; nobody here has to do anything. You can also pay by '
            f'bank transfer using the details on your invoice.</p>')

    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<meta name="description" content="Pay your {esc(_BRAND)} invoice.">'
            f'{_THEME_INIT_JS}{_auth_favicon()}'
            f'<title>Pay your invoice &middot; {esc(_BRAND)}</title>'
            f'<style>{_THEME_VARS}{_PAGE_CSS}</style></head><body>'
            f'<main id="main" class="wrap" style="max-width:420px;margin-top:9vh">'
            f'{_auth_brand()}<div class="box">{inner}</div>'
            f'</main></body></html>')


def _invoice_money(order: dict, settled: bool, local: str = "",
                   card: bool = False) -> dict:
    """What an invoice shows its figures in: {total, currency, note}.

    Prices are in dollars, but a card is charged in rands (Yoco settles in
    nothing else), and the rand figure is the one on the bank statement. An
    invoice that only ever said $25 left a customer who paid R411 to look
    the rate up for themselves -- and find a slightly different one, since
    a live rate moves all day and ours is the ECB's daily reference.

    So:
      * a receipt is in what the card was charged, with the dollar price
        and the exact rate between them
      * an unpaid invoice is in rand for a customer whose region is South
        Africa (`local`), at the last published rate, saying the rate on the
        day it is paid is the one charged; anybody else sees dollars, with
        the rand figure a card payment would come to today
    """
    from .billing import order_amounts
    from .fxrate import cached

    amt = order_amounts(order)
    base = {"total": (order.get("amount_cents") or 0) / 100,
            "currency": str(order.get("currency") or BILLING_CURRENCY).upper(),
            "note": ""}

    def rate_words(basis):
        b = (basis or "").rstrip(".")
        return f"{b[:1].lower()}{b[1:]}" if b else ""

    if settled:
        if amt["charged"] is not None and amt["charged_currency"]:
            note = ""
            if amt["usd"] is not None and amt["charged_currency"] != "USD":
                how = rate_words(amt["basis"])
                note = (f"Price US${amt['usd']:,.2f}, charged by card in rand"
                        + (f", {how}." if how else "."))
            return {"total": amt["charged"],
                    "currency": amt["charged_currency"], "note": note}
        card_paid = str(order.get("payment_id") or "")
        if card_paid and not card_paid.startswith("eft:") and base["currency"] == "USD":
            base["note"] = ("Paid by card in rand. The rand amount for this "
                            "payment was not recorded at the time; it is the "
                            "figure on your bank statement.")
        return base
    if card and amt["usd"] is not None:
        row = cached("USD", "ZAR")
        if row and row.get("rate"):
            zar = round(amt["usd"] * float(row["rate"]), 2)
            at = (f"the {row.get('source', 'published rate')} of "
                  f"{row.get('date', '')} (1 USD = {float(row['rate']):,.4f} ZAR)")
            if local == "ZAR":
                return {"total": zar, "currency": "ZAR",
                        "note": f"Price US${amt['usd']:,.2f}, shown in rand at "
                                f"{at}. A card payment is charged at the rate "
                                f"on the day it is paid."}
            base["note"] = (f"Card payments are charged in rand: about "
                            f"R{zar:,.2f} at {at}.")
    return base


def _invoice_data(org: dict, order: dict, contact: dict | None,
                  pay_link: str = "", due_days: int = 7,
                  local: str = "", plan=None) -> dict:
    """Everything an invoice says, as plain values -- one source for both the
    page (_invoice_fields) and the PDF that is emailed (invoice_pdf), so the
    two cannot come to say different things.

    Built from the ORDER, not from today's price list: an invoice that
    changes when prices change is not a record of anything.

    `local` is the currency the reader's region uses ("ZAR" for South
    Africa); see _invoice_money for what the figures are shown in.
    """
    plan = plan or plan_by_name(order.get("plan", ""))
    if plan is None:
        devices, cap = "?", "up to ? devices"
    elif plan.get("quoted") and not int(plan.get("devices") or 0):
        devices, cap = "unlimited", "unlimited devices"
    else:
        devices = plan["devices"]
        cap = f"up to {devices} devices"
    months = max(1, int(order.get("months") or 1))
    settled = bool(order.get("paid"))
    shown = _invoice_money(order, settled, local, bool(pay_link))
    total, cur, fx_note = shown["total"], shown["currency"], shown["note"]
    sym = CURRENCY_SYMBOL.get(cur, "")
    unit = total / months if months else total

    issued = order.get("created") or order.get("paid") or time.time()
    due = order.get("due") or (issued + due_days * 86400)
    c = contact or {}
    ref = payment_reference(order.get("org_id", 0), org.get("name", ""))

    seller_bits = []
    if c.get("web"):
        seller_bits.append(("Web", c["web"]))
    if c.get("email"):
        seller_bits.append(("Email", c["email"]))
    client_bits = []
    if org.get("email"):
        client_bits.append(("Email", org["email"]))
    client_bits.append(("Reference", ref))

    # A first payment is pro rata to the first 28th, and says so: an invoice
    # that reads like a full month for thirteen days' money is a dispute.
    covers = ""
    if str(order.get("kind") or "") == "upgrade":
        from .billing import first_payment_quote
        _to = first_payment_quote(0, float(issued))["period_end"]
        covers = (f' Upgrade for the rest of the month, to '
                  f'{time.strftime("%d %B %Y", time.localtime(_to))}: the '
                  f'difference between the two packets for the days that '
                  f'were left. The renewal date does not change.')
    if str(order.get("kind") or "") == "first":
        from .billing import BILLING_DAY, first_payment_quote
        _q = first_payment_quote(0, float(issued))   # the checkout's own sum
        _days = _q["days"]
        covers = (f' Pro rata: {_days} day{"" if _days == 1 else "s"} to '
                  f'{time.strftime("%d %B %Y", time.localtime(_q["period_end"]))}'
                  f', after which the packet renews monthly on the '
                  f'{BILLING_DAY}th.')

    bank_rows = [(k, v) for k, v in (
        ("Bank", c.get("bank_name")),
        ("Account Holder", c.get("bank_holder")),
        ("Account Number", c.get("bank_account")),
        ("Branch Code", c.get("bank_branch")),
    ) if v]
    return {
        "settled": settled,
        "issue_date": time.strftime("%d %B %Y", time.localtime(issued)),
        "due_date": time.strftime("%d %B %Y", time.localtime(due)),
        "paid_on": (time.strftime("%d %B %Y", time.localtime(order["paid"]))
                    if settled else ""),
        "number": f'{int(order.get("id") or 0):05d}',
        "invoice_no": (f'EMT-{time.strftime("%Y", time.localtime(issued))}-'
                       f'{int(order.get("id") or 0):04d}'),
        "reference": ref,
        "seller_name": c.get("name") or _BRAND,
        "seller_tagline": "Automated Network Solutions & Cloud RouterOS",
        "seller_bits": seller_bits,
        "seller": " · ".join(str(v) for v in (
            c.get("name"), c.get("email")) if v),
        "support_email": c.get("email") or "",
        "company": org.get("name", ""),
        "client_bits": client_bits,
        "devices": devices,
        "cap": cap,
        "months": months,
        "item": f"Router monitoring — {cap}",
        "item_detail": (f"Continuous polling, alerting, remote access and "
                        f"configuration push across up to {devices} "
                        f"RouterBOARD devices.{covers}"),
        "unit": unit, "total": total, "sym": sym, "currency": cur,
        "total_label": "Total Paid" if settled else "Total Due",
        "fx_note": fx_note,
        # How it is paid: a receipt has nothing left to pay; card payment
        # on means the card and only the card; otherwise the bank.
        "pay": "paid" if settled else "card" if pay_link else "bank",
        "pay_link": pay_link,
        "bank_rows": bank_rows,
        "due_days": due_days,
    }


def _invoice_fields(org: dict, order: dict, contact: dict | None,
                    pay_link: str = "", due_days: int = 7,
                    local: str = "", plan=None) -> dict:
    """Every value the invoice design places, for one order -- the page's
    markup around _invoice_data.

    The blocks that would otherwise print blanks -- bank details nobody has
    saved, a pay button on an invoice already settled -- come back empty
    rather than half-filled. A wrong account number on an invoice is the
    most expensive kind of placeholder there is.
    """
    from .brand import lockup_svg

    d = _invoice_data(org, order, contact, pay_link, due_days, local,
                      plan=plan)
    settled, devices, months = d["settled"], d["devices"], d["months"]
    total, cur, fx_note = d["total"], d["currency"], d["fx_note"]
    sym, unit = d["sym"], d["unit"]
    issue_date, due_date, paid_on = (d["issue_date"], d["due_date"],
                                     d["paid_on"])
    ref, number, invoice_no = d["reference"], d["number"], d["invoice_no"]
    c = contact or {}
    seller_name, support = d["seller_name"], d["support_email"]
    seller_lines = "".join(
        f'<p><b>{esc(k)}:</b> {esc(str(v))}</p>' for k, v in d["seller_bits"])
    client_lines = "".join(
        f'<p><b>{esc(k)}:</b> {esc(str(v))}</p>' for k, v in d["client_bits"])

    # One line, because a renewal charges for one thing. A legacy order
    # bought for several months at once shows the months as the quantity.
    items = (
        f'<tr><td class="n">1</td>'
        f'<td class="item">Router monitoring &mdash; {esc(d["cap"])}'
        f'<small>{esc(d["item_detail"])}</small></td>'
        f'<td class="n">{months}</td>'
        f'<td class="n">{unit:,.2f}</td>'
        f'<td class="n">{total:,.2f}</td></tr>')

    pill = ('<span class="pill paid">Paid</span>' if settled
            else f'<span class="pill">Due {esc(due_date)}</span>')
    fx_html = (f'<p style="color:#64748b;font-size:12.5px;margin:8px 0 0">'
               f'{esc(fx_note)}</p>' if fx_note else "")

    if settled:
        # A receipt. Payment instructions on it -- above all bank details --
        # read as "this is still owed", which is how somebody pays twice.
        payment_block = (
            f'<div class="eyebrow">Payment information</div>'
            f'<p style="margin:0">Paid on {esc(paid_on)}. Thank you.</p>'
            f'{fx_html}')
    elif pay_link:
        # Card payment is on, so the invoice offers that and only that. It
        # is the route that settles itself: the packet carries on the moment
        # the card clears. Bank details beside it are what turned invoices
        # into payments somebody here had to find on a statement and record
        # by hand -- and one nobody recorded is a paying company suspended.
        payment_block = (
            f'<div class="eyebrow">Payment information</div>'
            f'<table><tr><td>Pay online:</td>'
            f'<td class="v" style="font-weight:400;word-break:break-all">'
            f'<a href="{esc(pay_link)}">{esc(pay_link)}</a></td></tr></table>'
            f'<p style="color:#64748b;font-size:12.5px;margin:8px 0 0">'
            f'Pay by card with the button on this invoice or the link above. '
            f'Your service carries on the moment the payment clears.</p>'
            f'{fx_html}')
    else:
        # No card payment on this server: the bank transfer is the only
        # route, so it is spelled out. Nothing hardcodes an account number.
        # The design came with one in it, from a sample, and an account
        # number that is not this business's is the single worst thing that
        # can be printed on an invoice.
        rows = d["bank_rows"]
        pay_rows = "".join(
            f'<tr><td>{esc(k)}:</td><td class="v">{esc(str(v))}</td></tr>'
            for k, v in rows)
        pay_rows += (f'<tr><td>Payment Ref:</td>'
                     f'<td class="v">{esc(ref)}</td></tr>')
        payment_block = (
            f'<div class="eyebrow">Payment information</div>'
            f'<table>{pay_rows}</table>'
            + ('<p style="color:#64748b;font-size:12.5px;margin:8px 0 0">'
               'Quote the reference above on the bank transfer.</p>' if rows
               else '<p style="color:#64748b;font-size:12.5px;margin:8px 0 0">'
                    'To pay, sign in and open the Billing tab.</p>'))

    pay_button = ("" if settled or not pay_link else
                  f'<a class="cta" href="{esc(pay_link)}">Pay by card</a>')

    return {
        "logo": lockup_svg(30),
        "status_pill": pill,
        "invoice_no": invoice_no,
        "number": number,
        "issue_date": issue_date,
        "date": issue_date,
        "due_date": due_date,
        "due_days": due_days,
        "company": d["company"],
        "client_lines": client_lines,
        "seller_name": seller_name,
        "seller_tagline": d["seller_tagline"],
        "seller_lines": seller_lines,
        "seller": d["seller"],
        "support_email": support,
        "reference": ref,
        "description": d["item"],
        "devices": devices,
        "unit": f"{sym}{unit:,.2f}",
        "months": months,
        "items": items,
        "total": f"{sym}{total:,.2f}",
        "total_label": d["total_label"],
        "currency": cur,
        "paid_on": paid_on,
        "payment_block": payment_block,
        "pay_button": pay_button,
        "pay_link": pay_link,
    }


def _invoice_pay_block(pay_link: str, ref: str) -> str:
    """How to pay, on the invoice itself.

    An invoice gets forwarded to whoever settles the bills, and that person
    has no login here. A button that pays it is the difference between the
    card rail and somebody at our end reading a bank statement -- so it is
    on the document, not only in the email that carried it.
    """
    if pay_link:
        card = (f'<a href="{esc(pay_link)}" '
                f'style="display:inline-block;background:#2563eb;color:#fff;'
                f'text-decoration:none;padding:11px 20px;border-radius:6px;'
                f'font-weight:700">Pay by card</a>'
                f'<div class="muted" style="font-size:12px;margin-top:8px">'
                f'Secured by Yoco. Your service carries on the moment the '
                f'payment clears &mdash; nobody here has to do anything. '
                f'Or open <code>{esc(pay_link)}</code>.</div>')
    else:
        card = ('<div class="muted" style="font-size:12px">To pay by card, '
                'sign in and open the Billing tab.</div>')
    return (f'<div style="margin-top:24px;padding:16px;border:1px solid '
            f'var(--border);border-radius:8px">'
            f'<div style="font-size:11px;text-transform:uppercase;'
            f'letter-spacing:.08em;color:#64748b;margin-bottom:8px">'
            f'How to pay</div>{card}'
            f'<div class="muted" style="font-size:12px;margin-top:10px">'
            f'Paying by bank transfer instead? Quote <code>{esc(ref)}</code> '
            f'so the payment can be matched to your account.</div></div>')


def _render_invoice(user, org: dict, order: dict, contact: dict | None,
                    brand: str = "", pay_link: str = "",
                    due_days: int = 7, local: str = "",
                    pdf_href: str = "", payslip_href: str = "",
                    plan=None) -> str:
    """The invoice, as a document.

    One code path: the built-in design and an uploaded one are both
    templates, so the thing being previewed and the thing being sent cannot
    drift apart.

    No VAT line and the word "Invoice" rather than "Tax Invoice", because a
    business that is not VAT registered may not issue one -- when the number
    arrives the design grows a VAT block, and until then claiming one would
    be a real problem rather than a cosmetic one.

    Before payment it says what is due and carries a button that pays it;
    after, it says what was paid and carries none, because an invoice
    already settled with a working Pay button is how somebody pays twice.
    """
    from . import invoice_template as _tpl

    html = _tpl.render(_tpl.load(),
                       _invoice_fields(org, order, contact, pay_link,
                                       due_days, local=local, plan=plan))
    return _invoice_actions(html, pdf_href, payslip_href)


def _invoice_actions(html: str, pdf_href: str = "",
                     payslip_href: str = "") -> str:
    """A print/back bar on the document, which the document does not carry.

    Injected into the page rather than written into the design, so it cannot
    end up on a printed invoice and an uploaded design does not have to know
    about it. The PDF links are the documents the email carries, to download;
    the payslip is offered only for an invoice that was actually settled.
    """
    def link(href: str, label: str) -> str:
        return (f'<a href="{esc(href)}" style="background:#2563eb;color:#fff;'
                f'border-radius:6px;padding:10px 18px;font:600 14px system-ui,'
                f'sans-serif;text-decoration:none">{esc(label)}</a>')

    pdf = link(pdf_href, "Download PDF") if pdf_href else ""
    payslip = link(payslip_href, "Download Payslip") if payslip_href else ""
    bar = ('<div class="mm-actions" style="max-width:860px;margin:18px auto '
           '0;padding:0 18px;display:flex;gap:10px;flex-wrap:wrap">'
           + pdf + payslip +
           '<button type="button" onclick="window.print()" '
           'style="background:#2563eb;color:#fff;border:0;border-radius:6px;'
           'padding:10px 18px;font:600 14px system-ui,sans-serif;'
           'cursor:pointer">Print or save as PDF</button>'
           '<a href="/billing" style="background:#fff;color:#0f172a;'
           'border:1px solid #cbd5e1;border-radius:6px;padding:10px 18px;'
           'font:600 14px system-ui,sans-serif;text-decoration:none">'
           'Back to billing</a></div>'
           '<style>@media print{.mm-actions{display:none!important}}</style>')
    i = html.find("<body>")
    if i < 0:
        return bar + html
    i += len("<body>")
    return html[:i] + bar + html[i:]


def _pending_from_row(bill) -> dict | None:
    """A booked packet change, read off the billing row.

    Read here rather than queried again so the page cannot show a status and
    a pending change that came from two different reads of the same row.
    """
    name = (bill or {}).get("pending_plan")
    if not name:
        return None
    from .billing import plan_by_name
    plan = plan_by_name(name) or {}
    return {"plan": name, "label": plan.get("label", name),
            "devices": plan.get("devices"), "price": plan.get("price"),
            "from": float((bill or {}).get("pending_from") or 0.0)}


def _quoted_account(bill) -> bool:
    """A company whose price was agreed, rather than picked from the list."""
    b = bill or {}
    return (str(b.get("plan") or "") == "quoted"
            or int(b.get("custom_cents") or 0) > 0)


def _day(ts, fmt="%d %b %Y") -> str:
    if not ts:
        return ""
    try:
        return time.strftime(fmt, time.localtime(float(ts)))
    except (TypeError, ValueError, OSError):
        return ""


def _devices_label(n) -> str:
    n = int(n or 0)
    if not n:
        return "unlimited devices"
    return f"{n} device" if n == 1 else f"{n} devices"


def _open_upgrade(orders):
    for o in orders or []:
        if o.get("kind") == "upgrade" and o.get("status") not in (
                "paid", "cancelled", "lapsed", "replaced"):
            return o
    return None


def _how_billing_works(first_time: bool, quoted: bool) -> str:
    """The rules, tucked away so the main view stays short."""
    from .billing import BILLING_DAY, UPGRADE_HOLD_DAYS
    lines = [
        f"Every account is billed monthly and renews on the {BILLING_DAY}th.",
    ]
    if first_time:
        lines.append(
            f"Your first payment covers only the days until the "
            f"{BILLING_DAY}th. After that, each payment is a full month.")
    else:
        lines.append(
            "You pay the full monthly price. The shorter first-month price "
            "is only for a company signing up for the first time.")
    if quoted:
        lines.append(
            "A custom quote is billed at the agreed monthly amount, in full.")
    else:
        lines.append(
            "To move up a plan this month, you pay only the difference for "
            "the days left. Your renewal date stays the same.")
        lines.append(
            f"A smaller plan starts on the next {BILLING_DAY}th, because "
            f"this month is already paid.")
        lines.append(
            f"An upgrade invoice must be paid within {UPGRADE_HOLD_DAYS} "
            f"days, or the request lapses and you can ask again.")
    lines.append(
        "If you cancel, you keep access until the date you have already "
        "paid for.")
    items = "".join(f"<li>{esc(line)}</li>" for line in lines)
    return (f'<details class="bill-how box"><summary>How billing works'
            f'</summary><ul>{items}</ul></details>')


def _plan_cards(bill, status, plan_name, device_count, owed, yoco_on,
                card_rate_ok, pf_enabled, csrf, first_time, paid_running):
    """Scannable plan cards: current plan, size, monthly price, action."""
    from .billing import BILLING_DAY, first_payment_quote

    fits = _fitting_tier(device_count)
    cards = ""
    for p in PLANS:
        is_current = (status in ("active", "trialing")
                      and plan_name == p["name"])
        fit = bool(fits and p["name"] == fits["name"] and not is_current)
        cls = "bill-plan"
        if is_current:
            cls += " current"
        elif fit:
            cls += " fits"
        badge = ""
        if is_current:
            badge = '<span class="badge ok">Current plan</span>'
        elif fit:
            badge = (f'<span class="badge warn">Fits your '
                     f'{device_count} device'
                     f'{"" if device_count == 1 else "s"}</span>')
        btn = ""
        price_note = ""
        if is_current:
            btn = ""
        elif owed:
            btn = ""
        elif paid_running:
            btn = ('' if p["devices"] >= device_count else
                   f'<div class="muted">Too small for your '
                   f'{device_count} devices</div>')
        elif yoco_on:
            q = first_payment_quote(p["price_usd"]) if first_time else None
            if q and q["amount"] < q["full"]:
                to = time.strftime("%d %b", time.localtime(q["period_end"]))
                label = f'Pay ${q["amount"]:,.2f} to {to}'
                price_note = (f'<div class="muted">{q["days"]} day'
                              f'{"" if q["days"] == 1 else "s"} to the '
                              f'{BILLING_DAY}th, then ${p["price_usd"]:,.2f} '
                              f'a month</div>')
            else:
                label = f'Pay ${p["price_usd"]:,.2f} for the month'
            btn = (f'<button class="btn" type="submit" name="plan" '
                   f'value="{esc(p["name"])}">{label}</button>{price_note}'
                   if card_rate_ok else
                   '<div class="muted">Card payment is unavailable right '
                   'now. Please pay by bank transfer.</div>')
        elif pf_enabled:
            btn = (f'<form method="POST" action="/billing/subscribe">'
                   f'<input type="hidden" name="csrf" value="{csrf}">'
                   f'<input type="hidden" name="plan" value="{esc(p["name"])}">'
                   f'<button class="btn" type="submit">Subscribe</button>'
                   f'</form>')
        cards += (
            f'<div class="{cls}" data-devices="{p["devices"]}">'
            f'<div class="nm">{esc(p["label"])}</div>'
            f'{badge}'
            f'<div class="price">${p["price_usd"]:,.2f} <span>/ month</span></div>'
            f'<div class="act">{btn}</div></div>')
    return cards


def _quoted_plan_box(bill) -> str:
    """What a quoted company needs to see: the deal they agreed, not the
    standard list they are not on."""
    plan = plan_for(bill or {}) or {}
    devices = int((bill or {}).get("device_limit") or plan.get("devices") or 0)
    price = plan.get("price_usd") or (
        int((bill or {}).get("custom_cents") or 0) / 100)
    label = (plan.get("label") or (bill or {}).get("custom_label")
             or "Custom quote")
    until = _day((bill or {}).get("current_period_end"), "%d %B %Y")
    return (
        f'<div class="box" id="plans"><h2>Your plan</h2>'
        f'<div class="bill-plan current" data-quoted="1">'
        f'<div class="nm">{esc(label)}</div>'
        f'<span class="badge ok">Custom quote</span>'
        f'<div class="price">{money(price)} <span>/ month</span></div>'
        + (f'<div class="muted">{_devices_label(devices)}</div>'
           if _devices_label(devices) not in (label or "") else "")
        + (f'<div class="muted">Paid until {esc(until)}</div>' if until else "")
        + f'<p class="muted" style="margin:4px 0 0">This price was agreed '
        f'for your company. Standard plans do not apply. To change it, '
        f'ask us for a new quote.</p></div></div>')


def _render_billing(user, bill: dict | None, pf_enabled: bool, csrf: str,
                    msg: str = "", error: str = "", contact: dict | None = None,
                    device_count: int = 0, yoco_on: bool = False,
                    orders=None, owed=None) -> str:
    """Billing page: a short summary a client can read at a glance, then
    plans and invoices.

    `owed` is the renewal invoice a company that has fallen behind still
    owes (billing.outstanding_renewal). It goes at the top, and the plan
    buttons wait until it is paid: they would otherwise offer a second,
    shorter first-month price for the same month.

    The plan prices render whether or not card payment is configured. What
    a plan costs is the customer's business; which gateway the server has
    keys for is not.
    """
    status = (bill or {}).get("status", "none")
    plan_name = (bill or {}).get("plan") or ""
    device_limit = int((bill or {}).get("device_limit") or FREE_DEVICES)
    trial_end = (bill or {}).get("trial_end")
    grace_end = (bill or {}).get("grace_period_end")
    pf_token = (bill or {}).get("pf_token") or ""
    quoted = _quoted_account(bill)
    current = plan_for(bill or {}) if bill else None
    orders = orders or []

    note = _flash(msg, error)

    # Cancelling: the month already paid for runs to the 28th, then access to
    # every unit stops until the next invoice is paid. Said in the confirm
    # dialog as well as on the page, because it is the one click on this page
    # that turns routers off.
    cancel_btn = ""
    cancel_note = ""
    cpe = float((bill or {}).get("current_period_end") or 0.0)
    paid_running = (status in ("active", "trialing") and cpe > time.time()
                    and bool(plan_name))
    ends = time.strftime("%d %B %Y", time.localtime(cpe)) if cpe else ""
    if paid_running and not pf_token:
        if (bill or {}).get("cancel_requested"):
            cancel_note = (
                f'<div class="box" style="border-left:4px solid #d97706">'
                f'<b>Cancellation requested.</b> You keep access until '
                f'<b>{esc(ends)}</b>. After that you lose access to all of '
                f'your units, and get it back when you pay the next invoice.'
                f'<form method="POST" action="/billing/cancel" '
                f'style="margin-top:10px">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<input type="hidden" name="action" value="undo">'
                f'<button class="btn" type="submit">Keep my subscription'
                f'</button></form></div>')
        else:
            warn = (f"Cancel your subscription? You keep access until {ends}. "
                    f"After that you lose access to ALL of your units until "
                    f"you pay the next invoice.")
            cancel_btn = (
                f'<form method="POST" action="/billing/cancel" '
                f'style="display:inline" '
                f'onsubmit="return confirm({esc(json.dumps(warn))});">'
                f'<input type="hidden" name="csrf" value="{csrf}">'
                f'<button class="btn ghost" type="submit" '
                f'style="color:var(--danger-text);border-color:#dc2626">'
                f'Cancel subscription</button></form>')
    # The old PayFast subscription, for any company still on one.
    if pf_token and status in ("active", "trialing"):
        cancel_btn = (f'<form method="POST" action="/billing/cancel-sub" '
                      f'style="display:inline" '
                      f'onsubmit="{confirm_attr("Cancel your subscription? You will keep access until the end of the grace period.")}">'
                      f'<input type="hidden" name="csrf" value="{csrf}">'
                      f'<button class="btn ghost" type="submit" '
                      f'style="color:var(--danger-text);border-color:#dc2626">Cancel subscription</button>'
                      f'</form>')

    # --- at-a-glance summary --------------------------------------------
    if quoted and current:
        plan_txt = current.get("label") or "Custom quote"
        plan_sub = (f'{_devices_label(device_limit)} · '
                    f'{money(current.get("price_usd") or 0)} / month')
    elif current and status in ("active", "trialing", "grace"):
        plan_txt = current.get("label") or _devices_label(device_limit)
        plan_sub = f'{money(current.get("price_usd") or current.get("price") or 0)} / month'
    elif status == "trial":
        plan_txt = "Free trial"
        plan_sub = _devices_label(device_limit)
    else:
        plan_txt = "Free plan"
        plan_sub = _devices_label(FREE_DEVICES)

    if status in ("active", "trialing"):
        status_txt, status_tone = "Active", "green"
    elif status == "trial":
        status_txt, status_tone = "Trial", ""
    elif status == "grace":
        status_txt, status_tone = "Payment due", "amber"
    elif status in ("canceled", "locked", "inactive", "suspended"):
        status_txt, status_tone = "Suspended", "red"
    else:
        status_txt, status_tone = "Free plan", ""

    if status == "trial":
        next_lbl, next_txt = "Trial ends", (_day(trial_end) or "soon")
    elif status == "grace":
        next_lbl, next_txt = "Pay by", (_day(grace_end) or "soon")
    elif cpe:
        next_lbl, next_txt = "Paid until", _day(cpe)
    else:
        next_lbl, next_txt = "Next payment", "—"

    upgrade = _open_upgrade(orders)
    if owed:
        due_txt = _order_usd(owed, plan_by_name(owed.get("plan", "")))
        due_tone = "red"
    elif upgrade:
        due_txt = _order_usd(upgrade, plan_by_name(upgrade.get("plan", "")))
        due_tone = "amber"
    else:
        due_txt, due_tone = "Nothing due", "green"

    if owed and owed.get("pay_link"):
        primary = (f'<a class="btn" href="{esc(owed["pay_link"])}">Pay now</a>')
        lead = "Please pay the open invoice to keep everything running."
    elif owed:
        primary = (f'<a class="btn" href="/billing/invoice?id='
                   f'{int(owed["id"])}">View invoice</a>')
        lead = "Please pay the open invoice to keep everything running."
    elif upgrade and upgrade.get("pay_link"):
        primary = (f'<a class="btn" href="{esc(upgrade["pay_link"])}">Pay now</a>')
        lead = "Your plan upgrade is waiting for payment."
    elif status == "trial" or not paid_running:
        primary = '<a class="btn" href="#plans">Choose a plan</a>'
        if status == "trial":
            lead = (f"Your free trial ends on {esc(_day(trial_end) or 'soon')}. "
                    f"Choose a plan to keep monitoring after that.")
        elif status in ("canceled", "locked", "inactive", "suspended"):
            lead = "Choose a plan below to switch your account back on."
        elif status == "grace":
            lead = "Please pay to keep your account running."
        else:
            lead = (f"You can monitor {_devices_label(FREE_DEVICES)} on the "
                    f"free plan. Choose a plan to add more.")
    else:
        primary = ""
        lead = (f"You are paid until {esc(ends)}. Nothing is due right now."
                if ends else "Your account is up to date.")

    contact_p = ""
    if status in ("grace", "canceled", "locked", "inactive", "suspended"):
        line = _contact_line(contact)
        if line:
            contact_p = f'<p class="muted" style="margin:8px 0 0">{line}</p>'

    summary = (
        f'<div class="box">'
        f'<div class="bill-sum">'
        f'<div class="tile"><div class="num">{esc(plan_txt)}</div>'
        f'<div class="lbl">Your plan</div>'
        f'<div class="muted" style="margin-top:6px">{esc(plan_sub)}</div></div>'
        f'<div class="tile {status_tone}"><div class="num">{esc(status_txt)}</div>'
        f'<div class="lbl">Account status</div></div>'
        f'<div class="tile"><div class="num">{esc(next_txt)}</div>'
        f'<div class="lbl">{esc(next_lbl)}</div></div>'
        f'<div class="tile {due_tone}"><div class="num">{esc(due_txt)}</div>'
        f'<div class="lbl">Amount due</div></div>'
        f'</div>'
        f'<div class="bill-hero"><p>{lead}</p>'
        f'<div class="bill-cta">{primary}{cancel_btn}</div></div>'
        f'{contact_p}</div>{cancel_note}')

    # Change-plan is only meaningful once a paid month is running, and never
    # for a custom quote: that price is agreed, not picked from the list.
    change_box = ""
    if paid_running and not quoted and not owed:
        change_box = _change_packet_box(
            csrf, plan_name, device_count,
            (bill or {}).get("current_period_end"),
            pending=_pending_from_row(bill))

    # A card charge needs today's published USD/ZAR rate (Yoco settles in
    # rands). Asked once for the whole list: without one, no card button
    # is offered rather than a charge at a rate somebody made up.
    card_rate_ok = False
    if yoco_on:
        try:
            from .billing import zar_amount
            zar_amount(1.0)
            card_rate_ok = True
        except Exception:  # noqa: BLE001 - no rate: say so, charge nothing
            card_rate_ok = False

    first_time = prorata_applies(bill)

    if quoted:
        plans_html = _quoted_plan_box(bill)
    else:
        # Twenty tiers is a lot to read, so the card that actually fits this
        # company is marked. Without it the customer has to do the arithmetic
        # themselves, and the usual outcome of that is picking the cheapest
        # plan and hitting the device cap a week later.
        pay_line = ("Pay the overdue invoice above first. After that you can "
                    "change plan here."
                    if owed else
                    "Pick the plan that fits, then pay by card. It switches "
                    "on as soon as the payment goes through."
                    if yoco_on and not paid_running else
                    "Need a different size? Use Change your plan above."
                    if paid_running else
                    "Cancel anytime." if pf_enabled
                    else "Pay monthly by bank transfer. The reference is on "
                    "your invoice.")
        # Checkout is for starting or restarting a plan. A company already
        # in a paid month changes size with Change your plan, which charges
        # only the difference rather than a fresh full month.
        card_ladder = (yoco_on and card_rate_ok and not owed
                       and not paid_running)
        ladder_open = (f'<form method="POST" action="/billing/checkout">'
                       f'<input type="hidden" name="csrf" value="{csrf}">'
                       f'{terms_checkbox("Payments are not refundable.")}'
                       if card_ladder else "")
        ladder_close = "</form>" if card_ladder else ""
        heading = ("Your plan" if paid_running else
                   "Plans" if owed else "Choose a plan")
        cards = _plan_cards(
            bill, status, plan_name, device_count, owed, yoco_on,
            card_rate_ok, pf_enabled, csrf, first_time, paid_running)
        current_html = ""
        if paid_running:
            curp = plan_by_name(plan_name)
            if curp:
                current_html = (
                    f'<div class="bill-plans" style="margin-bottom:12px">'
                    f'<div class="bill-plan current" data-devices="{curp["devices"]}">'
                    f'<div class="nm">{esc(curp["label"])}</div>'
                    f'<span class="badge ok">Current plan</span>'
                    f'<div class="price">${curp["price_usd"]:,.2f} '
                    f'<span>/ month</span></div>'
                    f'</div></div>')
        cards_html = f'<div class="bill-plans">{cards}</div>'
        # A paid month already has Change your plan; an overdue invoice has
        # to be paid first. In both cases the full list is there if they
        # want it, without filling the page.
        if paid_running or owed:
            cards_html = (f'<details class="bill-how"><summary>See all plans '
                          f'and prices</summary>{cards_html}</details>')
        elif len(PLANS) > 8:
            # Twenty cards at once is the wall of prices clients said they
            # could not follow. The first rows cover a small company; the
            # rest stay one click away, still on the page.
            parts = [p for p in cards.split('<div class="bill-plan') if p]
            rebuilt = ['<div class="bill-plan' + p for p in parts]
            # Keep the current plan and the one that fits this company on
            # the first screen, even when that size sits further down.
            featured, rest = [], []
            for card in rebuilt:
                if (' current"' in card or "Fits your " in card
                        or len(featured) < 8):
                    featured.append(card)
                else:
                    rest.append(card)
            first, extra = featured, rest
            cards_html = f'<div class="bill-plans">{"".join(first)}</div>'
            if extra:
                cards_html += (
                    f'<details class="bill-how" style="margin-top:12px">'
                    f'<summary>See more plans</summary>'
                    f'<div class="bill-plans" style="margin-top:12px">'
                    f'{"".join(extra)}</div></details>')
        plans_html = (f'<div class="box" id="plans"><h2>{heading}</h2>'
                      f'<p class="muted" style="margin-top:0">{pay_line}</p>'
                      f'{current_html}'
                      f'{ladder_open}'
                      f'{cards_html}'
                      f'{ladder_close}</div>')

    plans_html += _how_billing_works(first_time, quoted)
    plans_html += _orders_box(orders)
    plans_html += _quote_request_box(csrf, device_count)

    from .billing import payment_reference
    _cur = current or plan_by_name(plan_name)
    _ref = payment_reference(user.get("org_id") or 0,
                             user.get("org_name") or "")
    waiting = ((_owed_box(owed, _ref, grace_end) if owed else "")
               + _waiting_box(orders, csrf, _ref,
                              (_cur or {}).get("label", "")))
    inner = (f'<div class="wrap"><h1>Billing</h1>{note}'
             f'{waiting}{summary}{change_box}{plans_html}</div>')
    return _page("Billing", _header(user, "/billing") + inner)


def _locked_pay_block(user, csrf: str, yoco_on: bool, bill,
                      contact: dict | None, org_name: str,
                      owed=None) -> str:
    """How a suspended company actually pays, on the page that suspends them.

    The old button here linked to /billing, which redirects locked companies
    straight back to this page -- a customer being told to pay, with nowhere
    to pay and no reference to quote.

    Only offered to an owner: a member who happens to log in during a
    suspension cannot commit the company to a payment, and showing them a
    button that will 403 is worse than showing nothing.

    `owed` is the renewal invoice still outstanding (billing.
    outstanding_renewal): what comes back on is paid with THAT invoice, in
    full, and the invoice can be opened from here -- the copy somebody asks
    for again when the email is lost. With none (the month it was for is
    over) they start again at the full monthly price. Pro rata is only
    for a company paying for the first time.
    """
    from .billing import PLANS, payment_reference, plan_by_name

    if not AuthStore.is_owner(user):
        return ('<p class="muted" style="margin-top:14px">Ask the account '
                'owner to settle this &mdash; only they can pay.</p>')
    if owed:
        oplan = plan_by_name(owed.get("plan", ""))
        what = (f'{oplan["devices"]} devices' if oplan
                else owed.get("plan") or "your packet")
        amount = _order_usd(owed, oplan)
        due = (time.strftime("%d %B %Y", time.localtime(float(owed["due"])))
               if owed.get("due") else "")
        head = (f'<p style="margin:18px 0 0;text-align:left">'
                f'<b>Outstanding:</b> {amount} for {esc(what)}'
                + (f', due {esc(due)}' if due else "") + '. '
                f'<a href="/billing/invoice?id={int(owed["id"])}">View or '
                f'print the invoice</a></p>')
        if yoco_on:
            return (
                head +
                f'<form method="POST" action="/billing/checkout" '
                f'style="margin:12px 0 0;text-align:left">'
                f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                f'<input type="hidden" name="plan" '
                f'value="{esc(owed.get("plan", ""))}">'
                f'{terms_checkbox()}'
                f'<button class="btn" type="submit" style="width:100%">'
                f'Pay {amount} and switch everything back on</button>'
                f'<p class="muted" style="font-size:12px;margin:10px 0 0;'
                f'text-align:center">Paid by card on Yoco. Your account comes '
                f'back on by itself the moment the payment clears.</p>'
                f'</form>')
        ref = payment_reference(user.get("org_id", 0), org_name or "")
        return (
            head +
            f'<div style="margin-top:12px;text-align:left;padding:14px;'
            f'border-radius:8px;background:rgba(148,163,184,0.12)">'
            f'<p style="margin:0 0 8px">Pay {amount} by bank transfer, '
            f'quoting this reference so it can be matched to your account:'
            f'</p><code style="display:inline-block;font-size:17px;'
            f'padding:8px 12px;border-radius:6px;background:var(--surface);'
            f'border:1px solid var(--border)">{esc(ref)}</code>'
            f'<p class="muted" style="font-size:12px;margin:10px 0 0">The '
            f'bank details are on the invoice. Everything comes back on once '
            f'the payment is recorded.</p></div>')
    b = bill or {}
    cur = plan_by_name(b.get("plan", "") or "")
    cap = b.get("device_limit")
    # Renewing what they had, not upselling: the packet they are already on
    # is preselected. Somebody locked out is trying to get back in, not
    # shopping.
    want = cur["devices"] if cur else (cap if isinstance(cap, int) else 0)
    if yoco_on:
        opts = "".join(
            f'<option value="{esc(p["name"])}"'
            f'{" selected" if p["devices"] == want else ""}>'
            f'{p["devices"]} devices &mdash; ${p["price_usd"]:,.2f} per month'
            f'</option>' for p in PLANS)
        return (
            f'<form method="POST" action="/billing/checkout" '
            f'style="margin:18px 0 0;text-align:left">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<label style="display:block;margin-bottom:8px">Packet'
            f'<br><select name="plan" style="width:100%">{opts}</select>'
            f'</label>'
            f'{terms_checkbox()}'
            f'<button class="btn" type="submit" style="width:100%">'
            f'Pay now and switch everything back on</button>'
            f'<p class="muted" style="font-size:12px;margin:10px 0 0;'
            f'text-align:center">'
            + ('You pay for the days from today to the next 28th. '
               'That pro rata price is only for a first signup. '
               if prorata_applies(b) else
               'You pay the full monthly price. An existing account is '
               'not charged pro rata. ')
            + f'Paid by card on Yoco; your account comes back on by itself '
            f'the moment the payment clears.</p>'
            f'</form>')
    # No card payment on this server. This page exists to tell a locked-out
    # customer how to get back on, so it has to answer that -- the reference
    # to quote, and where the rest of the detail is. Not the bank details
    # themselves: those are on the invoice, and two copies could only ever
    # disagree.
    from .billing import payment_reference
    ref = payment_reference(user.get("org_id", 0), org_name or "")
    return (
        f'<div style="margin-top:18px;text-align:left;padding:14px;'
        f'border-radius:8px;background:rgba(148,163,184,0.12)">'
        f'<p style="margin:0 0 8px"><b>To switch everything back on</b>, '
        f'ask us for an invoice '
        + ('from today to the next 28th' if prorata_applies(b)
           else 'for the full month')
        + f', and quote '
        f'this reference on the payment so it can be matched to your '
        f'account:</p>'
        f'<code style="display:inline-block;font-size:17px;padding:8px 12px;'
        f'border-radius:6px;background:var(--surface);'
        f'border:1px solid var(--border)">{esc(ref)}</code>'
        f'<p class="muted" style="font-size:12px;margin:10px 0 0">'
        f'This reference belongs to your account and never changes. '
        f'Everything comes back on once the payment is recorded.</p></div>')


def _render_locked(user, contact: dict | None = None,
                   manual: bool = False, csrf: str = "",
                   yoco_on: bool = False, bill=None,
                   org_name: str = "", owed=None, msg: str = "",
                   error: str = "") -> str:
    """Full-page lockout shown when an org has lost access.

    The reason is stated because the two paths here need different actions
    from the customer. A lapsed subscription is fixed by paying; a suspension
    an admin applied by hand is fixed by talking to someone, and telling that
    customer to "reactivate" would send them round a loop that cannot work.
    """
    line = _contact_line(contact)
    contact_p = f'<p style="margin-top:14px">{line}</p>' if line else ""
    if manual:
        why = ('<p>Your account has been suspended pending payment. '
               'Monitoring, alerts and remote access are paused until the '
               'outstanding balance is settled.</p>'
               '<p class="muted" style="font-size:13px">Your devices and '
               'settings are untouched — everything comes straight back on '
               'once payment is confirmed.</p>')
    else:
        why = (f'<p>Your payment is overdue and the {GRACE_DAYS} extra days '
               f'have ended. Access is paused until this is paid.</p>')
    # What just happened -- a card payment that did not go through, say.
    # Every checkout error lands back here for a suspended company, and this
    # page used to drop it, leaving them looking at the same button.
    inner = (f'<div class="wrap" style="max-width:560px;margin-top:10vh;text-align:center">'
             f'{_flash(msg, error)}'
             f'<div class="box">'
             f'<h1 style="color:var(--danger-text);margin-bottom:8px">Account Suspended</h1>'
             f'{why}'
             f'{contact_p}'
             + _locked_pay_block(user, csrf, yoco_on, bill, contact,
                                 org_name, owed=owed)
             + f'<p class="muted" style="margin-top:18px">'
             f'<a href="/logout">Log out</a></p>'
             f'</div></div>')
    return _page("Account Suspended", _header(user, "") + inner)


def _sample_bar(html: str, what: str, plan_name: str) -> str:
    """Stamp SAMPLE across a rendered customer document.

    Injected into the wrapper rather than written into the document, so the
    real thing never carries a banner and a printed preview can never be
    mistaken for a real invoice -- which, on a document with an amount and a
    bank reference on it, is the one confusion worth engineering against.
    """
    bar = (f'<div style="position:sticky;top:0;z-index:99;background:#b45309;'
           f'color:#fff;padding:9px 16px;font:600 13px/1.4 system-ui,'
           f'sans-serif;display:flex;gap:12px;align-items:center;'
           f'flex-wrap:wrap">'
           f'<span style="background:#fff;color:var(--warning-text);padding:1px 7px;'
           f'border-radius:3px;letter-spacing:.06em">SAMPLE</span>'
           f'<span>{esc(what)} for the {esc(plan_name)} packet. Nothing was '
           f'charged, nothing was sent, and no order exists.</span>'
           f'<a href="/superadmin/test-invoice?plan={esc(plan_name)}" '
           f'style="color:#fff;margin-left:auto">Back to the preview</a>'
           f'</div>')
    marker = "<body>"
    i = html.find(marker)
    return html[:i + len(marker)] + bar + html[i + len(marker):] if i >= 0 \
        else bar + html


def _invoice_template_box(csrf: str, have: bool, warnings=()) -> str:
    """Upload your own invoice design, or go back to the built-in one."""
    warn = ""
    if warnings:
        warn = ("<ul style=\"margin:0 0 10px;padding-left:18px;color:var(--warning-text)\">"
                + "".join(f"<li>{esc(str(w))}</li>" for w in warnings)
                + "</ul>")
    if have:
        state = ('<p class="muted" style="margin:0 0 8px">'
                 '<b>Your own template is in use.</b> Every invoice and '
                 'receipt is rendered from it. The preview above shows it '
                 'with real figures.</p>'
                 f'<form method="POST" action="/superadmin/invoice-template" '
                 f'style="display:inline" '
                 f'onsubmit="{confirm_attr("Go back to the built-in invoice?")}">'
                 f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
                 f'<input type="hidden" name="remove" value="1">'
                 f'<button class="btn ghost" type="submit">Use the built-in '
                 f'invoice again</button></form> ')
    else:
        state = ('<p class="muted" style="margin:0 0 8px">The built-in '
                 'invoice is in use. Upload an HTML file with '
                 '<code>{{placeholders}}</code> where the figures go and it '
                 'replaces it &mdash; <code>{{logo}}</code> becomes the '
                 'EasyMikroTik mark, drawn at document size rather than '
                 'pasted in as a picture.</p>')
    return (f'<div class="card" style="margin-bottom:16px">'
            f'<h3 style="margin:0 0 6px">Your own invoice design</h3>'
            f'{warn}{state}'
            f'<form method="POST" action="/superadmin/invoice-template" '
            f'enctype="multipart/form-data" style="display:flex;gap:8px;'
            f'flex-wrap:wrap;align-items:center;margin-top:6px">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="file" name="template" aria-label="Invoice template file" accept=".html,.htm,text/html">'
            f'<button class="btn" type="submit">Upload</button>'
            f'<a class="btn ghost" '
            f'href="/superadmin/invoice-template?example=1">Download a '
            f'starting point</a></form></div>')


def _test_invoice_box() -> str:
    """The way into the preview, from the panel."""
    return ('<div class="card" style="margin-bottom:16px">'
            '<h3 style="margin:0 0 6px">See an invoice before one goes out</h3>'
            '<p class="muted" style="margin:0 0 8px">The renewal email, the '
            'pay page and the receipt, for any packet, built from a made-up '
            'order. Nothing is written down and nothing is sent.</p>'
            '<a class="btn" href="/superadmin/test-invoice">Preview an '
            'invoice</a></div>')


def _test_invoice_page(user, plan, plan_name: str, subject: str, body: str,
                       to: str, link: str) -> str:
    """Everything a customer receives for one renewal, before one is due.

    Three documents go out in a renewal -- this email a week early, the page
    its link opens, and the receipt after payment -- and until now the only
    way to read any of them was to wait for a real one to fire at a real
    customer. Which makes the first proper reader the person being billed.
    """
    opts = "".join(
        f'<option value="{esc(p["name"])}"'
        f'{" selected" if p["name"] == plan_name else ""}>'
        f'{p["devices"]} devices &mdash; ${p["price_usd"]:,.2f} per month'
        f'</option>' for p in PLANS)
    warn = "" if link else (
        '<p class="muted" style="color:var(--danger-text);margin:0 0 12px">'
        '<b>There is no pay link in this email</b>, because card payment '
        'is off or no public address is set. A real invoice would go out '
        'the same way, offering a bank transfer instead, and every renewal '
        'would then need recording by hand.</p>')
    inner = (
        f'<div class="wrap" style="max-width:820px">'
        f'<h1 style="margin:0 0 4px">What the customer gets</h1>'
        f'<p class="muted" style="margin:0 0 18px">Built from a made-up '
        f'order by the same code that builds the real ones. Nothing is '
        f'written down, nothing is emailed, and no company is touched.</p>'
        f'<form method="GET" action="/superadmin/test-invoice" class="box" '
        f'style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap">'
        f'<label style="flex:1;min-width:240px">Packet'
        f'<br><select name="plan" style="width:100%">{opts}</select></label>'
        f'<button class="btn" type="submit">Show me</button></form>'
        f'<div class="box">'
        f'<h2 style="margin-top:0">1. The email, seven days before it is '
        f'due</h2>{warn}'
        f'<table style="margin-bottom:12px"><tbody>'
        f'<tr><td style="width:80px" class="muted">To</td>'
        f'<td><code>{esc(to)}</code></td></tr>'
        f'<tr><td class="muted">Subject</td><td><b>{esc(subject)}</b></td>'
        f'</tr></tbody></table>'
        f'<pre style="white-space:pre-wrap;margin:0;padding:14px;'
        f'background:var(--bg);border:1px solid var(--border);'
        f'border-radius:6px;font-size:13px">{esc(body)}</pre></div>'
        f'<div class="box">'
        f'<h2 style="margin-top:0">2. The page that link opens</h2>'
        f'<p class="muted">No login. One amount and one button &mdash; a '
        f'customer who has to sign in to pay takes the bank transfer '
        f'instead, and that is the path that needs somebody here.</p>'
        f'<a class="btn" target="_blank" '
        f'href="/superadmin/test-invoice?doc=pay&plan={esc(plan_name)}">'
        f'Open the pay page</a></div>'
        f'<div class="box">'
        f'<h2 style="margin-top:0">3. The receipt, after they have paid</h2>'
        f'<p class="muted">What they can print or file. No VAT line and the '
        f'word &ldquo;Invoice&rdquo; rather than &ldquo;Tax Invoice&rdquo;, '
        f'because a business that is not VAT-registered may not issue '
        f'one.</p>'
        f'<a class="btn" target="_blank" '
        f'href="/superadmin/test-invoice?doc=receipt&plan={esc(plan_name)}">'
        f'Open the receipt</a> '
        f'<a class="btn ghost" target="_blank" '
        f'href="/superadmin/test-invoice?doc=payslip&plan={esc(plan_name)}">'
        f'Open the payslip PDF</a></div>'
        f'<div class="box">'
        f'<h2 style="margin-top:0">4. The invoice itself, before it is '
        f'paid</h2>'
        f'<p class="muted">What gets forwarded to whoever settles the '
        f'bills. That person has no login here, so the Pay by card button '
        f'is on the document rather than only in the email that carried '
        f'it &mdash; which is the difference between the card rail and '
        f'somebody here reading a bank statement.</p>'
        f'<a class="btn" target="_blank" '
        f'href="/superadmin/test-invoice?doc=invoice&plan={esc(plan_name)}">'
        f'Open the invoice</a> '
        f'<a class="btn ghost" target="_blank" '
        f'href="/superadmin/test-invoice?doc=pdf&plan={esc(plan_name)}">'
        f'Open the PDF the email carries</a></div>'
        f'<div class="actions" style="margin-top:14px">'
        f'<a class="btn ghost" href="/superadmin">Back to Platform '
        f'admin</a></div></div>')
    return _page("Invoice preview", _header(user, "/superadmin") + inner)


def _paylink_base_box(base: str, csrf: str) -> str:
    """Where invoices tell customers to go.

    Shown even when it is right, because the failure it prevents is silent:
    an invoice with no pay link looks exactly like an invoice with one until
    somebody tries to pay it.
    """
    if base:
        body = (f'<p class="muted" style="margin:0 0 8px">Invoices link to '
                f'<code>{esc(base)}/pay</code>. Learned from the address '
                f'you are reading this on.</p>')
        tone = ""
    else:
        body = ('<p class="muted" style="margin:0 0 8px;color:var(--danger-text)">'
                '<b>Invoices are going out with no way to pay them.</b> '
                'Open this panel on your public address (not an IP, not '
                'localhost) and it records itself, or set it here.</p>')
        tone = "border-color:#dc2626;"
    return (f'<div class="card" style="{tone}margin-bottom:16px">'
            f'<h3 style="margin:0 0 6px">Pay link address</h3>'
            f'{body}'
            f'<form method="post" action="/superadmin/pay-base" '
            f'style="display:flex;gap:8px;flex-wrap:wrap">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input name="base" aria-label="Public address" value="{esc(base)}" '
            f'placeholder="https://your.domain" style="flex:1;min-width:220px">'
            f'<button type="submit">Save</button></form></div>')


def _countdown(bill: dict, status: str) -> str:
    """How long this account has before it is cut off.

    Silent for an account with nothing counting down -- a free company, or
    one already suspended -- because a row that says nothing is read faster
    than a row that says "n/a". Red inside a week, because that is the point
    at which somebody here still has time to do something about it.
    """
    days = days_until_suspension(bill, status)
    if days is None:
        return ""
    # Rounded UP, because the deadline is a date at midnight, not a moment:
    # a cut-off tonight is one day away, and truncating would call it none.
    whole = int(math.ceil(days))
    if whole >= 1:
        when = f"in {whole} day" + ("" if whole == 1 else "s")
    else:
        when = "on the next pass"
    colour = "#dc2626" if days < GRACE_DAYS else "#64748b"
    return (f'<br><span class="muted" style="font-size:11px;'
            f'color:{colour};font-weight:600">suspends {when}</span>')


_STATUS_COLOR = {
    "active":   ("#16a34a", "Active"),
    "trialing": ("#16a34a", "Active"),
    "trial":    ("#2563eb", "Trial"),
    "grace":    ("#d97706", "Grace"),
    "canceled": ("#dc2626", "Lapsed"),
    "locked":   ("#dc2626", "Locked"),
    "suspended": ("#dc2626", "Suspended"),
    "inactive": ("#64748b", "Free"),
    "none":     ("#64748b", "Free"),
}


def _suspend_button(org_id, status: str, csrf: str,
                    is_staff_org: bool = False) -> str:
    """Cut a company off, or let them back in.

    One button with two states rather than a dropdown: this gets reached for
    when an invoice has gone unpaid for weeks, and the admin should not have
    to pick the right value from a list. Suspending confirms first because
    the company loses the site the moment it is clicked; restoring does not,
    because letting a paying customer back in is never the risky direction.
    """
    suspended = status == "suspended"
    # Platform staff are exempt from the lockout, so offering the button on
    # their company would be offering an action that does nothing. Say why
    # once, here, rather than letting an admin click it and get an error.
    if is_staff_org and not suspended:
        return ('<div class="muted" style="font-size:11px;margin-top:6px">'
                'Platform admin &mdash; exempt from lockout</div>')
    action = "restore" if suspended else "suspend"
    confirm = ("" if suspended else
               ' onclick="' + confirm_attr(
                   "Suspend this company? They lose access to the site and "
                   "stop receiving alert emails until you restore them.") + '"')
    style = ("padding:5px 12px;margin-top:6px;width:100%"
             + ("" if suspended else ";color:var(--danger-text);border-color:#dc2626"))
    return (f'<form method="POST" action="/superadmin/{action}" '
            f'style="margin-top:6px">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="org_id" value="{int(org_id or 0)}">'
            f'<button class="btn ghost" type="submit" style="{style}"{confirm}>'
            f'{"Restore access" if suspended else "Suspend"}</button></form>')


def _delete_org_button(row, status: str, csrf: str, viewer_org) -> str:
    """Delete a company for good: only one that is suspended and has no
    router that ever reported in, and never the platform's own. The server
    checks all of it again; this only decides whether to offer it."""
    org_id = int(row.get("id") or 0)
    if (status != "suspended" or row.get("active_count", 0)
            or row.get("has_superadmin") or org_id == viewer_org):
        return ""
    users = int(row.get("user_count") or 0)
    devs = int(row.get("device_count") or 0)
    what = (f"{users} login{'' if users == 1 else 's'}"
            + (f" and {devs} device{'' if devs == 1 else 's'} that never "
               f"connected" if devs else ""))
    ask = (f"Delete {row.get('name') or 'this company'} for good? Its {what} "
           f"will be removed, and this cannot be undone. Paid invoices are "
           f"kept.").replace("'", "&#39;").replace('"', "&quot;")
    return (f'<form method="POST" action="/superadmin/delete-org" '
            f'style="margin-top:6px">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="org_id" value="{org_id}">'
            f'<button class="btn red" type="submit" '
            f'style="padding:5px 12px;width:100%" '
            f'onclick="return confirm(this.dataset.ask)" '
            f'data-ask="{ask}">Delete company</button></form>')


def _dormant_box(rows, names, csrf: str) -> str:
    """Accounts suspended long enough to be at risk, and what to do with them.

    Shown so that removing a customer's history is a decision somebody makes
    with the list in front of them, rather than something a clock does. The
    hold button is the useful one: it is what gets pressed when a customer
    replies "we are waiting on funds", which is the one answer that makes
    deletion wrong.
    """
    if not rows:
        return ""
    out = []
    for r in rows:
        org_id = r["org_id"]
        name = names.get(org_id, f"Company {org_id}")
        months = int(r["days"] // 30)
        if r.get("on_hold"):
            state = (f'<span class="badge" style="background:#dcfce7;'
                     f'color:#15803d">waiting on funds until '
                     f'{time.strftime("%d %b", time.localtime(r["funds_hold_until"]))}'
                     f'</span>')
        elif r.get("dormant_warned"):
            state = (f'<span class="muted" style="font-size:11px">asked '
                     f'{time.strftime("%d %b", time.localtime(r["dormant_warned"]))}'
                     f'</span>')
        else:
            state = ('<span class="muted" style="font-size:11px">not asked '
                     'yet</span>')
        out.append(
            f'<tr><td><b>{esc(name)}</b></td>'
            f'<td>{months} months</td>'
            f'<td>{esc(str(r.get("plan") or ""))} &middot; '
            f'{r.get("device_limit") or 0} dev</td>'
            f'<td>{state}</td>'
            f'<td><form method="POST" action="/superadmin/funds-hold" '
            f'style="display:inline">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="org" value="{org_id}">'
            f'<button class="btn ghost" type="submit" '
            f'style="padding:3px 8px;font-size:12px">They are waiting on '
            f'funds</button></form></td></tr>')
    return (f'<div class="card" style="margin-bottom:16px">'
            f'<h3 style="margin:0 0 6px">Suspended three months or more</h3>'
            f'<p class="muted" style="margin:0 0 8px">Their owners are asked '
            f'by email, and asked again every month until something changes. '
            f'<b>Nothing is deleted automatically</b> &mdash; removing a '
            f'company is a decision to make here, with this list in front '
            f'of you: <b>Delete company</b> appears beside a suspended '
            f'company in the companies table above once none of its devices is '
            f'active. If one replies that they are waiting on '
            f'funds, press the button and they are left alone for '
            f'{int(FUNDS_HOLD_DAYS)} days.</p>'
            f'<table><thead><tr><th>Company</th><th>Suspended</th>'
            f'<th>Was on</th><th>Asked</th><th><span class="sr-only">Actions</span></th></tr></thead>'
            f'<tbody>{"".join(out)}</tbody></table></div>')


def _quoted_plan_form(org_id, bill, csrf) -> str:
    """Set the agreed monthly price for a company past the last packet.

    Shown on every row, because a quote can be agreed for anybody -- but it
    says loudly when a company is active with NO price, since that is a
    customer running for free that nothing else will mention.
    """
    bill = bill or {}
    cents = bill.get("custom_cents") or 0
    price = f"{cents / 100:.2f}" if cents else ""
    cap = bill.get("device_limit") or ""
    plan = bill.get("plan") or ""
    unpriced = (not cents and plan
                and plan_by_name(plan) is None and plan != "free")
    warn = ""
    if unpriced:
        warn = ('<div style="color:var(--danger-text);font-size:11px;margin-bottom:4px">'
                '<b>No price.</b> Nothing invoices this company.</div>')
    elif cents:
        warn = (f'<div class="muted" style="font-size:11px;margin-bottom:4px">'
                f'Agreed: ${cents / 100:,.2f}/month</div>')
    warn += ('<div class="muted" style="font-size:11px;margin-bottom:4px">'
             'Saving emails the invoice. An existing customer is charged '
             'the full month; only a first signup is pro rata.</div>')
    return (f'{warn}'
            f'<form method="POST" action="/superadmin/quoted-plan" '
            f'style="display:flex;gap:4px;flex-wrap:wrap;align-items:center">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="org" value="{esc(str(org_id))}">'
            f'<input name="devices" value="{esc(str(cap))}" size="4" '
            f'placeholder="devices" title="Device cap; 0 for unlimited">'
            f'<input name="price" value="{esc(price)}" size="7" '
            f'placeholder="$/month" title="The agreed monthly price in '
            f'{esc(BILLING_CURRENCY)}">'
            f'<button class="btn ghost" type="submit" '
            f'style="padding:3px 8px;font-size:12px">Set quote</button>'
            f'</form>')


def _paid_to_select(org_id, bill: dict | None, csrf: str) -> str:
    """Correct a company's paid-up date: one of the next twelve 28ths.

    Only offered for a company on a packet with a paid-up date, and only
    28ths, so a correction cannot knock an account off the renewal day.
    """
    from .billing import BILLING_DAY, add_billing_months, next_billing_date
    bill = bill or {}
    cpe = bill.get("current_period_end")
    if not cpe or not bill.get("plan"):
        return ""
    current = time.strftime("%Y-%m-%d", time.localtime(float(cpe)))
    first = next_billing_date()
    dates = [first] + [add_billing_months(first, i) for i in range(1, 12)]
    values = [time.strftime("%Y-%m-%d", time.localtime(t)) for t in dates]
    opts = "".join(
        f'<option value="{v}"{" selected" if v == current else ""}>'
        f'{time.strftime("%d %b %Y", time.localtime(t))}</option>'
        for t, v in zip(dates, values))
    if current not in values:
        # A date outside the list (passed, or set long ago) is still shown,
        # so the control never claims a date the account does not have.
        opts = (f'<option value="" selected>'
                f'{time.strftime("%d %b %Y", time.localtime(float(cpe)))}'
                f'</option>' + opts)
    paid_ask = ("Change this company's paid-up date? Their renewal moves "
                "with it.")
    return (f'<form method="POST" action="/superadmin/paid-until" '
            f'style="display:flex;gap:4px;align-items:center;margin-top:4px" '
            f'onsubmit="{confirm_attr(paid_ask)}">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="org_id" value="{esc(str(org_id))}">'
            f'<span class="muted" style="font-size:11px">Paid to</span>'
            f'<select name="date" style="font-size:12px" '
            f'title="Every account renews on the {BILLING_DAY}th">{opts}'
            f'</select>'
            f'<button class="btn ghost" type="submit" '
            f'style="font-size:12px;padding:2px 8px">Set</button></form>')


def _plan_select(org_id, current_plan, csrf) -> str:
    """A per-company plan-assign control for the superadmin (manual billing)."""
    opts = ['<option value="">— assign —</option>']
    known = {p["name"] for p in PLANS}
    # A company still on a retired plan name would otherwise show "— assign —",
    # which reads as "no plan" and invites an admin to overwrite a cap the
    # customer is paying for. Surface it instead, clearly marked.
    if current_plan and current_plan not in known and current_plan != "unlimited":
        legacy = plan_by_name(current_plan)
        opts.append(f'<option value="{esc(current_plan)}" selected>'
                    f'{esc(current_plan)} (retired · '
                    f'{legacy["devices"] if legacy else "?"} dev)</option>')
    for p in PLANS:
        sel = " selected" if current_plan == p["name"] else ""
        opts.append(f'<option value="{esc(p["name"])}"{sel}>'
                    f'{p["devices"]} dev · ${p["price_usd"]:.2f}/mo</option>')
    opts.append('<option value="unlimited"'
                + (" selected" if current_plan == "unlimited" else "")
                + '>Unlimited</option>')
    opts.append(f'<option value="free">Free ({FREE_DEVICES})</option>')
    return (f'<form method="POST" action="/superadmin/billing" '
            f'style="display:flex;gap:4px">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="org_id" value="{esc(str(org_id))}">'
            f'<select name="plan" style="font-size:12px">{"".join(opts)}</select>'
            f'<button class="btn ghost" type="submit" '
            f'style="font-size:12px;padding:2px 8px">Set</button></form>')


def _smtp_settings_box(smtp, csrf, test_to: str = "") -> str:
    """Superadmin email settings: own mail server, stored sealed in auth.db."""
    s = smtp or {}
    imap = s.get("imap") if isinstance(s.get("imap"), dict) else {}

    def v(src, k, d=""):
        return esc(str((src or {}).get(k, d)))

    enc = str(s.get("encryption") or (
        "ssl" if s.get("use_ssl") else
        "starttls" if s.get("use_tls", True) else "none"))
    def opt(value, label):
        sel = " selected" if enc == value else ""
        return f'<option value="{value}"{sel}>{label}</option>'

    has_pw = "•••••• (saved)" if s.get("password_saved") or s.get("password") else ""
    imap_pw = ("•••••• (saved)" if imap.get("password_saved") or imap.get("password")
               else "")
    imap_ssl = " checked" if imap.get("use_ssl", True) else ""
    source = s.get("source") or ""
    source_note = ""
    if source == "config":
        source_note = ('<p class="muted">These values currently come from '
                       'config.yaml. Save them here to manage mail from this '
                       'page; saved Platform settings take effect immediately.</p>')
    elif source == "platform":
        source_note = ('<p class="muted">Saved Platform settings are in use. '
                       'Changes apply immediately — no restart needed.</p>')
    return (
        f'<div class="box" id="email"><h2>Email settings</h2>'
        f'<p class="muted">Send alerts, invoices, password resets and other '
        f'system mail from your own mail server. Any standard SMTP server '
        f'works — set the host, port, encryption, username and password your '
        f'provider gave you. Companies still pick their own recipient '
        f'addresses on Company details.</p>'
        f'{source_note}'
        f'<form method="POST" action="/superadmin/smtp">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<h3 style="margin:12px 0 8px;font-size:15px">Outgoing mail (SMTP)</h3>'
        f'<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px">'
        f'<label>SMTP host / server<br><input name="host" value="{v(s, "host")}" '
        f'placeholder="mail.yourdomain.com" style="width:100%"></label>'
        f'<label>Port<br><input name="port" value="{v(s, "port", "587")}" '
        f'placeholder="587" style="width:100%"></label>'
        f'<label>Encryption<br><select name="encryption" style="width:100%">'
        f'{opt("starttls", "STARTTLS (typically 587)")}'
        f'{opt("ssl", "SSL/TLS (typically 465)")}'
        f'{opt("none", "None (typically 25)")}'
        f'</select></label>'
        f'<label>Username<br><input name="username" value="{v(s, "username")}" '
        f'placeholder="noreply@yourdomain.com" style="width:100%"></label>'
        f'<label>Password<br><input name="password" type="password" value="" '
        f'autocomplete="new-password" '
        f'placeholder="{has_pw or "SMTP password"}" style="width:100%"></label>'
        f'<label>From email<br><input name="from_addr" value="{v(s, "from_addr")}" '
        f'placeholder="noreply@yourdomain.com" style="width:100%"></label>'
        f'<label>From name<br><input name="from_name" value="{v(s, "from_name")}" '
        f'placeholder="EasyMikroTik" style="width:100%"></label>'
        f'<label>Reply-To<br><input name="reply_to" value="{v(s, "reply_to")}" '
        f'placeholder="optional" style="width:100%"></label>'
        f'<label>Subject prefix<br><input name="subject_prefix" '
        f'value="{v(s, "subject_prefix", "[EasyMikrotik]")}" style="width:100%"></label>'
        f'</div>'
        f'<p class="muted" style="margin:10px 0 6px">Leave the password blank '
        f'to keep the one already saved. It is stored encrypted and never shown '
        f'again.</p>'
        f'<h3 style="margin:16px 0 8px;font-size:15px">IMAP details (optional)</h3>'
        f'<p class="muted">Outgoing emails are sent over SMTP. IMAP details are '
        f'saved for mailbox access and reference.</p>'
        f'<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px">'
        f'<label>IMAP host<br><input name="imap_host" value="{v(imap, "host")}" '
        f'placeholder="mail.yourdomain.com" style="width:100%"></label>'
        f'<label>IMAP port<br><input name="imap_port" value="{v(imap, "port", "993")}" '
        f'placeholder="993" style="width:100%"></label>'
        f'<label>IMAP username<br><input name="imap_username" '
        f'value="{v(imap, "username")}" style="width:100%"></label>'
        f'<label>IMAP password<br><input name="imap_password" type="password" '
        f'value="" autocomplete="new-password" '
        f'placeholder="{imap_pw or "IMAP password"}" style="width:100%"></label>'
        f'</div>'
        f'<div style="margin:10px 0"><label class="chk"><input type="checkbox" '
        f'name="imap_ssl" value="1"{imap_ssl}> IMAP SSL/TLS</label></div>'
        f'<button class="btn" type="submit">Save email settings</button>'
        f'</form>'
        f'<form method="POST" action="/superadmin/smtp-test" '
        f'style="margin-top:12px;display:flex;flex-wrap:wrap;gap:8px;align-items:end">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<label>Send test email to<br><input name="test_to" type="email" '
        f'value="{esc(test_to)}" placeholder="you@yourdomain.com" '
        f'style="min-width:240px"></label>'
        f'<button class="btn ghost" type="submit">Send test email</button>'
        f'</form></div>')


def _billing_contact_box(contact, csrf) -> str:
    """Superadmin setting: who a trial-expired/locked company should email to
    arrange payment — shown to them on the grace banner and lockout page."""
    c = contact or {}
    def v(k, d=""):
        return esc(str(c.get(k, d)))
    return (
        f'<div class="box"><h2>Billing contact</h2>'
        f'<p class="muted">Shown to a company once their free trial or '
        f'subscription lapses, so they know who to email to arrange payment '
        f'and get reactivated. Leave blank to hide this message.</p>'
        f'<form method="POST" action="/superadmin/billing-contact">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px">'
        f'<label>Name<br><input name="name" value="{v("name")}" '
        f'placeholder="Jane Smith" style="width:100%"></label>'
        f'<label>Email<br><input name="email" type="email" value="{v("email")}" '
        f'placeholder="billing@yourdomain.com" style="width:100%"></label>'
        f'</div>'
        # The account customers paying by EFT actually pay INTO. Shown on
        # every company's billing page beside the reference they must quote --
        # a reference with nowhere to send the money is only half the
        # instruction.
        # Loud while empty: until these are filled in, every company's billing
        # page shows a reference with no account behind it, and the first time
        # anyone notices is when an invoice goes unpaid.
        + ('<p style="margin:14px 0 6px;font-size:12px;padding:8px 10px;'
           'border-radius:6px;background:rgba(217,119,6,0.12);'
           'color:var(--warning-text)">&#9888; <b>No bank details set.</b> Every '
           'company&rsquo;s billing page is currently showing a payment '
           'reference with nowhere to send the money. Fill these in and they '
           'can pay by EFT.</p>'
           if not any(str(c.get(k) or "").strip()
                      for k in ("bank_name", "bank_account",
                                "bank_holder", "bank_branch"))
           else '<p class="muted" style="margin:14px 0 6px;font-size:12px">'
                'Bank details for customers paying by EFT. Shown on their '
                'billing page next to the reference they quote.</p>')
        + f'<div style="display:grid;grid-template-columns:'
        f'repeat(auto-fit,minmax(220px,1fr));gap:10px">'
        f'<label>Bank<br><input name="bank_name" value="{v("bank_name")}" '
        f'placeholder="Capitec" style="width:100%"></label>'
        f'<label>Account number<br><input name="bank_account" '
        f'value="{v("bank_account")}" placeholder="1234567890" '
        f'style="width:100%"></label>'
        f'<label>Account name<br><input name="bank_holder" '
        f'value="{v("bank_holder")}" placeholder="Your company (Pty) Ltd" '
        f'style="width:100%"></label>'
        f'<label>Branch code<br><input name="bank_branch" '
        f'value="{v("bank_branch")}" placeholder="470010" '
        f'style="width:100%"></label>'
        f'</div>'
        f'<div style="margin-top:10px"><button class="btn" type="submit">'
        f'Save billing contact</button></div>'
        f'</form></div>')


def _yoco_box(cfg, csrf: str, webhook_url: str = "") -> str:
    """Superadmin setting: the two Yoco keys that switch card payment on.

    Both are write-only in this form. A saved key is shown as a masked
    placeholder and an empty box leaves it alone, so re-saving the panel to
    change something else cannot wipe the keys and quietly stop every
    payment -- which would look exactly like Yoco being down.
    """
    c = cfg or {}
    has_secret = bool(str(c.get("secret_key") or "").strip())
    has_hook = bool(str(c.get("webhook_secret") or "").strip())
    live = has_secret and has_hook
    if live:
        state = ('<p style="margin:0 0 10px;font-size:12px;padding:8px 10px;'
                 'border-radius:6px;background:rgba(22,163,74,0.12);'
                 'color:#15803d">&#10003; <b>Card payment is on.</b> '
                 'Companies can buy and upgrade their own packet, and the '
                 'plan changes the moment Yoco confirms the payment.</p>')
    elif has_secret:
        # The dangerous half-state: checkouts open and customers are charged,
        # but nothing tells us they paid, so nobody's plan ever changes.
        state = ('<p style="margin:0 0 10px;font-size:12px;padding:8px 10px;'
                 'border-radius:6px;background:rgba(217,119,6,0.12);'
                 'color:var(--warning-text)">&#9888; <b>Half configured.</b> Customers '
                 'can be charged, but without the webhook secret nothing '
                 'tells this server they paid, so their packet will not '
                 'change. Add the signing secret below.</p>')
    else:
        state = ('<p class="muted" style="margin:0 0 10px;font-size:12px">'
                 'Card payment is off. Companies see EFT details and the '
                 'reference to quote, and you grant packets by hand from the '
                 'table above.</p>')
    # Registering the webhook is API-only -- it cannot be done from the Yoco
    # Business Portal -- and the signing secret comes back exactly once. So
    # the server does it and keeps the secret, rather than asking somebody
    # to copy a value that can never be looked up again.
    _warn = ("Register again? The signing secret is replaced, and Yoco keeps "
             "delivering to the old registration too until you remove it. "
             "Only do this if payments have stopped arriving.")
    _confirm = (f' onsubmit="{confirm_attr(_warn)}"' if has_hook else "")
    if not webhook_url:
        hook = ''
    elif not has_secret:
        hook = ('<p class="muted" style="font-size:12px;margin:10px 0 0">'
                'Save the secret key first. This server can then register '
                'the payment notification with Yoco for you.</p>')
    elif not webhook_url.lower().startswith('https://'):
        # Yoco will not deliver to plain http, and finding that out from a
        # rejected registration is a poor way to learn it.
        hook = (f'<p style="font-size:12px;margin:10px 0 0;padding:8px 10px;'
                f'border-radius:6px;background:rgba(217,119,6,0.12);'
                f'color:var(--warning-text)">&#9888; Yoco only sends payment '
                f'notifications to an <b>https://</b> address, and this '
                f'server is currently reached at '
                f'<code>{esc(webhook_url)}</code>. Put it behind HTTPS '
                f'before switching card payment on.</p>')
    else:
        _lead = ('Registered. Yoco sends payment notifications to'
                 if has_hook else
                 'Yoco still needs to be told where to send payment '
                 'notifications:')
        hook = (
            f'<p class="muted" style="font-size:12px;margin:12px 0 6px">'
            f'{_lead} <code>{esc(webhook_url)}</code></p>'
            f'<form method="POST" action="/superadmin/yoco"{_confirm}>'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="register" value="1">'
            f'<button class="btn{" ghost" if has_hook else ""}" '
            f'type="submit">'
            f'{"Register again" if has_hook else "Register the webhook with Yoco"}'
            f'</button></form>')
    return (
        f'<div class="box"><h2>Card payment (Yoco)</h2>'
        f'{state}'
        f'<form method="POST" action="/superadmin/yoco">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<div style="display:grid;grid-template-columns:'
        f'repeat(auto-fit,minmax(260px,1fr));gap:10px">'
        f'<label>Secret key<br><input name="secret_key" type="password" '
        f'placeholder="{"saved - leave blank to keep" if has_secret else "sk_live_..."}" '
        f'style="width:100%"></label>'
        f'<label>Webhook signing secret<br><input name="webhook_secret" '
        f'type="password" placeholder='
        f'"{"saved - leave blank to keep" if has_hook else "whsec_..."}" '
        f'style="width:100%"></label>'
        f'</div>'
        f'<div style="margin-top:10px"><button class="btn" type="submit">'
        f'Save Yoco settings</button></div></form>'
        f'{hook}'
        f'{"" if not (has_secret or has_hook) else _yoco_clear_form(csrf)}'
        f'</div>')


def _yoco_clear_form(csrf: str) -> str:
    """Turning card payment off again. Separate form so it cannot be hit by
    tabbing past Save, and confirmed, because it stops customers paying."""
    return (
        f'<form method="POST" action="/superadmin/yoco" style="margin-top:8px" '
        f'onsubmit="{confirm_attr("Remove the Yoco keys? Companies will go back to paying by EFT.")}">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="hidden" name="clear" value="1">'
        f'<button class="btn ghost" type="submit">Turn card payment off'
        f'</button></form>')


def _money(amount, currency="USD") -> str:
    from .billing import money
    return money(amount, currency)


def _outstanding_box(rows, csrf: str) -> str:
    """Invoices raised and not paid, each with the one button that matters.

    With EFT nothing tells the invoicing system the money arrived -- it
    lands in a bank account it has no sight of. So a person has to say so,
    and this is where: one click records it at the provider AND here, so the
    books and the service cannot end up disagreeing, and the customer is
    switched back on immediately rather than at the next reconcile.
    """
    if not rows:
        return ""

    def paid_ask(r):
        return (f"Record {_money(r['amount'], r['currency'])} received from "
                f"{r['name']}? This marks the invoice paid and switches their "
                f"account on.")
    trs = []
    for r in rows:
        raised = (time.strftime("%d %b", time.localtime(r["raised"]))
                  if r["raised"] else "")
        age = (time.time() - (r["raised"] or time.time())) / 86400
        if age > 14:
            chase = ('<span style="color:#b91c1c">'
                     f'{age:.0f} days outstanding</span>')
        elif age > 7:
            chase = f'<span style="color:var(--warning-text)">{age:.0f} days</span>'
        else:
            chase = f'<span class="muted">{age:.0f} days</span>'
        trs.append(
            f'<tr><td><b>{esc(r["name"])}</b><br>'
            f'<code style="font-size:11px">{esc(r["reference"])}</code></td>'
            f'<td>{esc(r["plan"])}'
            f'{" (upgrade)" if r["kind"] == "upgrade" else ""}</td>'
            f'<td>{esc(raised)}<br>{chase}</td>'
            f'<td style="text-align:right"><b>'
            f'{esc(_money(r["amount"], r["currency"]))}</b></td>'
            f'<td style="text-align:right">'
            f'<form method="POST" action="/superadmin/mark-paid" '
            f'onsubmit="{confirm_attr(paid_ask(r))}">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="order" value="{r["order_id"]}">'
            f'<button class="btn" type="submit">Paid</button>'
            f'</form></td></tr>')
    return (
        f'<div class="box"><h2>Waiting for payment</h2>'
        f'<p class="muted" style="margin:0 0 10px;font-size:12px">'
        f'A bank transfer arrives where the invoicing system cannot see it, '
        f'so nothing can mark these paid on its own. One click here records '
        f'the payment on the invoice <b>and</b> carries the packet on &mdash; '
        f'both at once, so the books and the service cannot disagree.</p>'
        f'<table><thead><tr><th>Company</th><th>Packet</th>'
        f'<th>Raised</th><th style="text-align:right">Amount</th>'
        f'<th><span class="sr-only">Actions</span></th></tr></thead><tbody>{"".join(trs)}</tbody></table>'
        f'</div>')


def _upcoming_box(rows, status=None) -> str:
    """What the billing timer is going to do, before it does it.

    The renewal pass runs every 15 minutes in a background thread and says
    nothing unless it acts, so "is anybody actually going to be invoiced?"
    had no answer short of reading the log -- and a thread that had died
    looked exactly like a quiet month. Money not arriving is a slow way to
    find that out.
    """
    # `status is None` means billing is not configured on this server at all,
    # and a self-hosted install has no business being told its billing timer
    # is dead. An EMPTY status means billing IS in play and the timer is not
    # running -- which is the loudest thing this panel can say, so it must
    # not be the case that makes the panel disappear.
    if not rows and status is None:
        return ""

    st = status or {}
    ran = float(st.get("ran") or 0.0)
    if st.get("error"):
        beat = (f'<span style="color:#b91c1c">&#9888; the last pass failed: '
                f'{esc(str(st["error"])[:120])}</span>')
    elif ran:
        mins = (time.time() - ran) / 60
        when = "just now" if mins < 1.5 else f"{mins:.0f} minutes ago"
        beat = (f'<span style="color:#15803d">&#10003;</span> '
                f'<span class="muted">Last checked {esc(when)}; '
                f'again every 15 minutes.</span>')
    elif st.get("started"):
        beat = ('<span class="muted">Started. The first pass runs within '
                '15 minutes.</span>')
    else:
        beat = ('<span style="color:#b91c1c">&#9888; the renewal timer is '
                'not running, so no invoice will go out.</span>')

    if not rows:
        body = ('<p class="muted" style="margin:0">Nothing is due. Companies '
                'appear here as soon as they are on a paid packet with a '
                'renewal date.</p>')
    else:
        trs = []
        for r in rows:
            days = r["days_until_invoice"]
            end = time.strftime("%d %b %Y", time.localtime(r["period_end"]))
            on = time.strftime("%d %b %Y", time.localtime(r["invoice_on"]))
            _c = str(r.get("currency") or BILLING_CURRENCY).upper()
            _s = CURRENCY_SYMBOL.get(_c, "")
            amount = (f'{_s}{r["amount"]:,.2f}' if r["amount"] is not None
                      else '<span class="muted">by hand</span>')
            if r["already_raised"]:
                state = ('<span style="color:#15803d">invoice sent</span>')
            elif days <= 0:
                state = ('<span style="color:var(--warning-text)">due on the next pass'
                         '</span>')
            elif days < 1:
                state = f'<b>today</b>'
            else:
                state = f'in {days:.0f} day{"" if 0.5 < days < 1.5 else "s"}'
            trs.append(
                f'<tr><td><b>{esc(r["name"])}</b><br>'
                f'<span class="muted" style="font-size:12px">'
                f'{esc(r["plan"])}</span></td>'
                f'<td>{esc(on)}<br><span class="muted" '
                f'style="font-size:12px">{state}</span></td>'
                f'<td>{esc(end)}</td>'
                f'<td style="text-align:right">{amount}</td></tr>')
        body = (f'<table><thead><tr><th>Company</th><th>Invoice goes out</th>'
                f'<th>Packet ends</th>'
                f'<th style="text-align:right">Amount</th></tr></thead>'
                f'<tbody>{"".join(trs)}</tbody></table>')

    return (f'<div class="box"><h2>Next invoices</h2>'
            f'<p style="margin:0 0 10px;font-size:12px">{beat}</p>'
            f'{body}'
            f'<p class="muted" style="font-size:12px;margin:10px 0 0">'
            f'This server decides when, not the invoicing system: it checks '
            f'every 15 minutes for packets about to lapse, raises the '
            f'invoice and asks for it to be emailed. Payment is then read '
            f'back from the provider, so a missed callback delays a '
            f'reactivation by minutes rather than leaving somebody who has '
            f'paid switched off.</p></div>')


def _tunnel_health_box(rows, wg_err: str = "") -> str:
    """Intended -> written -> loaded -> heard, per router, in one table.

    Everything that went wrong this week was invisible from here: we could
    see what mikromon meant to do and what it wrote, but never what the hub
    was actually running or whether a packet had ever arrived. A key
    mismatch, a peer the hub never applied, and an ISP blocking UDP all
    presented as "the router is offline", and each was diagnosed by
    guesswork over days.

    The three columns separate them, so the verdict is read rather than
    deduced.
    """
    if not rows:
        return ""
    if wg_err:
        note = (f'<p style="margin:0 0 10px;font-size:12px;padding:8px 10px;'
                f'border-radius:6px;background:rgba(217,119,6,0.12);'
                f'color:var(--warning-text)">&#9888; Cannot read what WireGuard is '
                f'actually running ({esc(wg_err)}), so the last two columns '
                f'are blank. That reading is the difference between "the hub '
                f'never loaded this router" and "the router is not reaching '
                f'us" &mdash; two problems with opposite fixes. The '
                f'dashboard cannot use sudo, so a root timer reads it; '
                f'install it with:<br><code>sudo bash deploy/install.sh'
                f'</code></p>')
    else:
        bad = [r for r in rows if not r["ok"]]
        note = (f'<p style="margin:0 0 10px;font-size:12px;padding:8px 10px;'
                f'border-radius:6px;background:rgba(22,163,74,0.12);'
                f'color:#15803d">&#10003; All {len(rows)} tunnels are up.</p>'
                if not bad else
                f'<p style="margin:0 0 10px;font-size:12px;padding:8px 10px;'
                f'border-radius:6px;background:rgba(220,38,38,0.10);'
                f'color:#b91c1c">{len(bad)} of {len(rows)} routers are not '
                f'carrying traffic. The verdict column says which half of '
                f'the problem each one is.</p>')

    body = ""
    for r in rows:
        tick = ('<span style="color:var(--success-text)">&#10003;</span>' if r["ok"]
                else '<span style="color:var(--danger-text)">&#10007;</span>')
        yn = lambda v: ('<span style="color:var(--success-text)">yes</span>' if v
                        else '<span style="color:var(--danger-text)">no</span>')
        heard = "&mdash;"
        if r["loaded"]:
            heard = ("never" if r["age"] is None
                     else (f'{int(r["age"])}s ago' if r["age"] < 120
                           else f'{int(r["age"] // 60)} min ago'))
        body += (f'<tr><td>{tick} {esc(r["name"])}</td>'
                 f'<td><code>{esc(r["ip"])}</code></td>'
                 f'<td>{yn(r["in_file"])}</td>'
                 f'<td>{yn(r["loaded"])}</td>'
                 f'<td style="white-space:nowrap">{heard}</td>'
                 f'<td style="font-size:12px">{esc(r["verdict"])}</td></tr>')
    return (
        f'<div class="box"><h2>Tunnel health</h2>{note}'
        f'<div style="overflow-x:auto"><table>'
        f'<thead><tr><th>Router</th><th>Tunnel IP</th><th>In peers '
        f'file</th><th>Loaded by WireGuard</th><th>Last heard</th>'
        f'<th>Verdict</th></tr></thead><tbody>{body}</tbody></table></div>'
        f'<p class="muted" style="font-size:12px;margin-top:8px">'
        f'<b>In peers file</b> is what mikromon wrote. <b>Loaded</b> is what '
        f'the hub is actually running &mdash; if a router is in the file but '
        f'not loaded, the fault is here, not at the site. <b>Last heard</b> '
        f'is the last completed handshake: never means either the router\'s '
        f'own key differs from the one registered for it, or its packets are '
        f'not arriving at all.</p></div>')


def _share_box(device: str, shares, csrf: str, org_name: str = "") -> str:
    """Give one person at another company access to this one router.

    Listing what has already been granted is half the point. Access nobody
    can enumerate is access nobody revokes, and a share that outlives the
    reason for it is the kind of thing found during an incident rather than
    before one.
    """
    rows = ""
    for sh in shares or []:
        when = time.strftime("%d %b %Y", time.localtime(sh.get("created") or 0))
        rights = ('<span class="badge warn">can change it</span>'
                  if sh.get("can_manage") else
                  '<span class="badge ok">view only</span>')
        unshare_ask = (f"Stop sharing this router with {sh.get('email', '')}? "
                       f"They lose access immediately.")
        rows += (
            f'<tr><td>{esc(sh.get("email", ""))}</td>'
            f'<td>{rights}</td>'
            f'<td class="muted" style="white-space:nowrap">{esc(when)}</td>'
            f'<td><form method="POST" action="/device/unshare" '
            f'onsubmit="{confirm_attr(unshare_ask)}">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="device" value="{esc(device)}">'
            f'<input type="hidden" name="email" value="{esc(sh.get("email", ""))}">'
            f'<button class="btn ghost" style="padding:4px 12px" '
            f'type="submit">Stop sharing</button></form></td></tr>')
    table = (f'<table style="margin:10px 0"><thead><tr><th>Person</th>'
             f'<th>Rights</th><th>Since</th><th><span class="sr-only">Actions</span></th></tr></thead>'
             f'<tbody>{rows}</tbody></table>' if rows else
             '<p class="muted" style="font-size:13px;margin:8px 0">'
             'Not shared with anyone outside this company.</p>')

    return (
        f'<div class="box"><h2>Share this router</h2>'
        f'<p class="muted" style="font-size:13px;margin:0 0 10px">'
        f'Give one person at another company access to <b>this router '
        f'only</b>. They see nothing else of '
        f'{esc(org_name) if org_name else "yours"} &mdash; not your other '
        f'routers, your team, or your billing. Enter the email they sign in '
        f'with; they must already have an account.</p>'
        f'{table}'
        f'<form method="POST" action="/device/share" '
        f'style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;'
        f'margin-top:6px">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="hidden" name="device" value="{esc(device)}">'
        f'<label style="flex:1;min-width:240px">Their email'
        f'<br><input name="email" type="email" required style="width:100%" '
        f'placeholder="person@theircompany.co.za"></label>'
        f'<label class="chk" style="padding-bottom:8px">'
        f'<input type="checkbox" name="can_manage" value="1"> '
        f'Let them manage</label>'
        f'<button class="btn" type="submit">Share</button>'
        f'</form>'
        f'<p class="muted" style="font-size:12px;margin:10px 0 0">'
        f'Leave the box unticked and they can watch it but not touch it: no '
        f'config changes, no reboot, no login or provisioning script. You can '
        f'stop a share at any time, and only you can &mdash; the other '
        f'company cannot remove itself from this list or add anyone to it.'
        f'</p></div>')


def _transfer_box(device: str, offer, csrf: str, to_company: str = "") -> str:
    """Hand this router to another company for good -- the alternative to
    sharing it. An offer the other company's owner accepts, because the
    router then counts against their packet."""
    if offer:
        when = time.strftime("%d %b %Y", time.localtime(offer["created"]))
        until = time.strftime("%d %b", time.localtime(offer["expires"]))
        return (
            f'<div class="box" style="border-left:4px solid #d97706">'
            f'<h2>Transfer to another company</h2>'
            f'<p style="margin:0 0 10px">Offered to '
            f'<b>{esc(offer["to_email"])}</b>'
            + (f' ({esc(to_company)})' if to_company else "")
            + f' on {esc(when)}. It moves when they accept, on their Devices '
            f'page; until then it stays yours and keeps working. The offer '
            f'lapses on {esc(until)}.</p>'
            f'<form method="POST" action="/device/transfer">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="device" value="{esc(device)}">'
            f'<input type="hidden" name="action" value="cancel">'
            f'<button class="btn ghost" type="submit">Cancel the transfer'
            f'</button></form></div>')
    ask = (f"Offer {device} to another company? When they accept, it leaves "
           f"your account for good, with its history, and anyone you shared "
           f"it with loses access.").replace("'", "&#39;").replace('"', "&quot;")
    return (
        f'<div class="box"><h2>Transfer to another company</h2>'
        f'<p class="muted" style="font-size:13px;margin:0 0 10px">'
        f'Instead of sharing it, hand this router over for good: it moves to '
        f'their account with its history and settings, and leaves yours. '
        f'Enter the email of an <b>owner</b> of that company; they accept it '
        f'on their Devices page, since it then counts towards their packet. '
        f'Until they do, nothing changes.</p>'
        f'<form method="POST" action="/device/transfer" '
        f'style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="hidden" name="device" value="{esc(device)}">'
        f'<input type="hidden" name="action" value="offer">'
        f'<label style="flex:1;min-width:240px">Their owner\'s email'
        f'<br><input name="email" type="email" required style="width:100%" '
        f'placeholder="owner@theircompany.co.za"></label>'
        f'<button class="btn" type="submit" data-ask="{ask}" '
        f'onclick="return confirm(this.dataset.ask)">Offer to transfer'
        f'</button></form></div>')


def _incoming_transfers_box(offers, csrf: str, names=None) -> str:
    """Routers another company is offering to this one."""
    if not offers:
        return ""
    names = names or {}
    rows = ""
    for o in offers:
        frm = names.get(o["from_org"]) or "Another company"
        rows += (
            f'<tr><td><b>{esc(o["device"])}</b></td>'
            f'<td>{esc(frm)}<div class="muted" style="font-size:12px">'
            f'offered by {esc(o["offered_by"])}</div></td>'
            f'<td style="white-space:nowrap">'
            f'<form method="POST" action="/transfer/answer" '
            f'style="display:inline">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="unit" value="{esc(o["device"])}">'
            f'<button class="btn" name="answer" value="accept" type="submit" '
            f'style="padding:4px 12px">Accept</button> '
            f'<button class="btn ghost" name="answer" value="decline" '
            f'type="submit" style="padding:4px 12px">Decline</button>'
            f'</form></td></tr>')
    return (f'<div class="box" style="border-left:4px solid var(--accent)">'
            f'<h2>Routers offered to you</h2>'
            f'<p class="muted" style="font-size:13px;margin:0 0 8px">Another '
            f'company wants to hand these over. Accept one and it moves into '
            f'your account with its history and settings, and counts towards '
            f'your packet.</p>'
            f'<table><thead><tr><th>Router</th><th>From</th><th><span class="sr-only">Actions</span></th></tr>'
            f'</thead><tbody>{rows}</tbody></table></div>')


def _selfcheck_box(findings) -> str:
    """What is wrong with this server, and the command that fixes it.

    Every serious fault this system has had was silent: a unit failing on
    every trigger, a peers file the kernel had lost half of, a service
    reporting success because its last command was a `while` loop. None
    needed cleverness to find -- they needed somebody to look.

    Failures first, then warnings. What is fine is folded away, because a
    page that leads with twelve green ticks trains people to skip it, and
    this is the one they will open when something is broken.
    """
    if not findings:
        return ""
    bad = [f for f in findings if not f["ok"] and not f["warn"]]
    warn = [f for f in findings if not f["ok"] and f["warn"]]
    good = [f for f in findings if f["ok"]]

    def row(f, colour):
        fix = (f'<div style="margin-top:6px"><code style="font-size:12px;'
               f'word-break:break-all">{esc(f["fix"])}</code></div>'
               if f.get("fix") else "")
        detail = (f'<div class="muted" style="font-size:12px;margin-top:4px">'
                  f'{esc(f["detail"])}</div>' if f.get("detail") else "")
        return (f'<div style="padding:10px 12px;margin:6px 0;border-radius:6px;'
                f'border-left:3px solid {colour};background:{colour}12">'
                f'<b style="font-size:13px">{esc(f["title"])}</b>'
                f'{detail}{fix}</div>')

    if not bad and not warn:
        head = ('<p style="margin:0 0 4px;font-size:13px;padding:8px 10px;'
                'border-radius:6px;background:rgba(22,163,74,0.12);'
                'color:#15803d">&#10003; Nothing is wrong with this server.'
                '</p>')
    else:
        n, wn = len(bad), len(warn)
        if n:
            msg = f"{n} thing{'' if n == 1 else 's'} need"
            msg += "s" if n == 1 else ""
            msg += " fixing"
            if wn:
                msg += f", plus {wn} worth a look"
            bg, fg = "rgba(220,38,38,0.10)", "#b91c1c"
        else:
            msg = f"{wn} thing{'' if wn == 1 else 's'} worth a look"
            bg, fg = "rgba(217,119,6,0.12)", "#b45309"
        head = (f'<p style="margin:0 0 8px;font-size:13px;padding:8px 10px;'
                f'border-radius:6px;background:{bg};color:{fg}">'
                f'&#9888; {msg}.</p>')

    body = "".join(row(f, "#dc2626") for f in bad)
    body += "".join(row(f, "#d97706") for f in warn)
    if good:
        ticks = "".join(f'<li>{esc(f["title"])}</li>' for f in good)
        body += (f'<details style="margin-top:10px"><summary class="muted" '
                 f'style="cursor:pointer;font-size:12px">'
                 f'{len(good)} check(s) passed</summary>'
                 f'<ul class="muted" style="font-size:12px;margin:6px 0 0 18px">'
                 f'{ticks}</ul></details>')

    return (f'<div class="box"><h2>Server health</h2>{head}{body}'
            f'<p class="muted" style="font-size:12px;margin-top:10px">'
            f'Checked when this page loads. These are the specific failures '
            f'that have cost real time here &mdash; a reload unit failing '
            f'silently, a peers file the kernel never loaded, retention not '
            f'running &mdash; each with the command that repairs it.</p>'
            f'</div>')


def _parse_regions_text(text: str) -> list:
    """One region per line, "Name|https://url" — the textarea format
    _regions_box's form submits and _post_superadmin_regions parses.
    Blank lines are ignored; a line missing "|" or a http(s) URL is
    dropped rather than saved half-broken (see the caller for surfacing
    that as an error instead of silently losing it)."""
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        name, sep, url = line.partition("|")
        name, url = name.strip(), url.strip().rstrip("/")
        if sep and name and (url.startswith("http://") or url.startswith("https://")):
            out.append({"name": name, "url": url})
    return out


def _regions_box(regions, csrf) -> str:
    """Superadmin setting: other independent mikromon deployments (each a
    separate, self-contained install) a visitor can choose between on
    signup/login — e.g. one per geographic region, for latency. Each
    regional server is set up exactly like this one (deploy/install.sh);
    this list is ONLY what powers the "choose your region" picker, it
    doesn't connect the servers to each other in any other way — every
    region keeps its own companies/billing/users entirely independently."""
    text = "\n".join(f'{r.get("name", "")}|{r.get("url", "")}' for r in regions)
    return (
        f'<div class="box"><h2>Regions</h2>'
        f'<p class="muted">Other independent mikromon servers a visitor can '
        f'choose between on the sign-up/sign-in pages — e.g. one server per '
        f'geographic region, for latency. Each is a fully separate install '
        f'(own companies, billing, users) set up the normal way '
        f'(<code>deploy/install.sh</code>) — this list only powers the '
        f'picker, it doesn\'t link the servers together otherwise. Leave '
        f'empty for a single-region install (no picker shown). One per '
        f'line: <code>Name|https://url</code></p>'
        f'<form method="POST" action="/superadmin/regions">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<textarea name="regions" aria-label="Regions" rows="4" style="width:100%;'
        f'font-family:ui-monospace,monospace" '
        f'placeholder="South Africa|https://sa.easymikrotik.com&#10;'
        f'USA|https://us.easymikrotik.com">{esc(text)}</textarea>'
        f'<div style="margin-top:10px"><button class="btn" type="submit">'
        f'Save regions</button></div>'
        f'</form></div>')


def _nextdns_settings_box(nextdns, csrf) -> str:
    """Superadmin setting: the platform's NextDNS.io API key, used to
    auto-create a separate NextDNS profile per router (each company's
    routers get their own blocklists/allowlists/query-logs, not one shared
    globally) — see mikromon/nextdns.py. The optional template profile id
    is an existing NextDNS profile whose settings new profiles are cloned
    from, so routers don't start from a blank NextDNS config."""
    n = nextdns or {}
    has_key = "•••••• (saved)" if n.get("api_key") else ""
    return (
        f'<div class="box"><h2>NextDNS</h2>'
        f'<p class="muted">Lets any router\'s "NextDNS" tab give itself its '
        f'own NextDNS.io profile with one click. Get an API key from '
        f'<a href="https://my.nextdns.io/account" target="_blank" '
        f'rel="noopener">your NextDNS account settings</a>. Leave empty to '
        f'keep the NextDNS tab hidden/unavailable for everyone.</p>'
        f'<form method="POST" action="/superadmin/nextdns">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<div style="display:grid;grid-template-columns:repeat(auto-fit,'
        f'minmax(220px,1fr));gap:10px">'
        f'<label>API key<br><input name="api_key" type="password" '
        f'placeholder="{has_key or "NextDNS API key"}" style="width:100%">'
        f'</label>'
        f'<label>Template profile id (optional)<br>'
        f'<input name="template_profile" '
        f'value="{esc(n.get("template_profile", ""))}" '
        f'placeholder="e.g. abc123" style="width:100%"></label>'
        f'</div>'
        f'<p class="muted" style="font-size:12px;margin:6px 0 0">Template: '
        f'an existing profile\'s blocklists/security/privacy settings to '
        f'clone into every new router\'s profile, instead of starting '
        f'blank. Find its id in the profile\'s NextDNS dashboard URL.</p>'
        f'<div style="margin-top:10px"><button class="btn" type="submit">'
        f'Save NextDNS settings</button></div>'
        f'</form></div>')


def _render_region_picker(regions, go: str, this_url: str = "",
                          this_name: str = "This server") -> str:
    """Public "choose your region" page — linked from the signup/login
    pages (and the marketing landing page) whenever 2+ regions are
    configured. `go` is "signup" or "login": which page each region link
    ultimately lands on. Includes THIS server itself as one of the
    options (so clicking it just proceeds locally, no redirect loop to
    reason about) alongside every other configured region."""
    go = go if go in ("signup", "login") else "signup"
    rows = ""
    if this_url:
        rows += (f'<a class="btn" style="display:block;margin-bottom:8px" '
                 f'href="/{go}">{esc(this_name)} (this server)</a>')
    for r in regions:
        url = str(r.get("url", "")).rstrip("/")
        name = r.get("name") or url
        if not url:
            continue
        rows += (f'<a class="btn ghost" style="display:block;margin-bottom:8px" '
                 f'href="{esc(url)}/{go}">{esc(name)}</a>')
    if not rows:
        rows = f'<a class="btn" href="/{go}">Continue</a>'
    return _auth_page("Choose your region",
            f'<h1 style="margin-top:0">Choose your region</h1>'
            f'<p class="muted" style="margin-top:0">Pick whichever server is '
            f'closest to your routers for the best performance.</p>'
            f'{rows}')


def _hub_endpoint_box(hub_ip, hub_port, router_count, csrf,
                      hub_pubkey_current="") -> str:
    """Superadmin setting: the address every router dials home to. Lets you
    migrate the hub to a new server (or switch to a DDNS hostname) without
    re-provisioning every router by hand — saves the new default for
    future provisions, and can optionally push it out to every already-
    registered router right now. The optional "new public key" field is
    for a full identity migration (the new server generated its own fresh
    keypair rather than the old server's private key ever being copied
    between hosts by hand) — leave it blank for an address-only change on
    the SAME hub identity, e.g. adopting a DDNS hostname. Also displays
    THIS server's own public key read-only, so migrating TO this server
    is a copy-paste from here into the OLD server's "New hub public key"
    field — no SSH needed for that step either."""
    this_key = (
        f'<p class="muted" style="margin-top:10px">This server\'s own hub '
        f'public key (copy this into the OLD server\'s "New hub public '
        f'key" field when migrating TO this server):<br>'
        f'<code style="word-break:break-all">{esc(hub_pubkey_current)}</code></p>'
        if hub_pubkey_current else "")
    return (
        f'<div class="box"><h2>Hub endpoint</h2>'
        f'<p class="muted">The address every router dials home to (its '
        f'own WireGuard peer entry for this server). Changing this alone '
        f'only affects NEW provisions — tick "push to every router now" '
        f'to also update the {router_count} already-registered router(s), '
        f'so a server move or a switch to a DDNS hostname doesn\'t need '
        f're-provisioning anything.</p>'
        f'{this_key}'
        f'<form method="POST" action="/superadmin/hub-endpoint">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px">'
        f'<label>Hostname or IP<br><input name="hub_ip" value="{esc(hub_ip)}" '
        f'placeholder="hub.yourdomain.com" style="width:100%"></label>'
        f'<label>Port<br><input name="hub_port" value="{esc(hub_port)}" '
        f'placeholder="51820" style="width:100%"></label>'
        f'</div>'
        f'<label style="display:block;margin-top:10px">New hub public key '
        f'<span class="muted">(only for a full server migration to a hub '
        f'with a DIFFERENT identity — leave blank otherwise)</span><br>'
        f'<input name="hub_pubkey" '
        f'placeholder="paste the new server\'s WireGuard public key here — only if it changed" '
        f'style="width:100%;font-family:ui-monospace,monospace"></label>'
        f'<label class="chk" style="display:block;margin-top:8px">'
        f'<input type="checkbox" name="push_now" value="1"> Push to every '
        f'already-registered router now (best-effort — an unreachable '
        f'router is skipped, not blocking; save again later to retry it)'
        f'</label>'
        f'<div style="margin-top:10px"><button class="btn" type="submit">'
        f'Save</button></div>'
        f'</form>'
        # Hub-wide, so it belongs here. It used to exist only on an
        # individual router's Hub tunnel tab -- which is unreachable exactly
        # when it is needed, because that tab has to talk to the router
        # first, and the routers you want to re-register are the ones that
        # are not answering.
        f'<hr style="border:0;border-top:1px solid var(--border);margin:16px 0">'
        f'<h3 style="margin:0 0 6px;font-size:14px">Re-register every router '
        f'with WireGuard</h3>'
        f'<p class="muted" style="font-size:12px;margin:0 0 8px">'
        f'Rewrites the peer file on this hub from the saved leases and '
        f'reloads WireGuard. Nothing on any router changes, and nothing is '
        f're-keyed. Use it when a router is provisioned and configured but '
        f'its tunnel never comes up.</p>'
        f'<form method="POST" action="/hub/reload-peers">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="hidden" name="from" value="superadmin">'
        f'<button class="btn ghost" type="submit">Reload hub peers now'
        f'</button></form>'
        f'</div>')


def _quote_inbox(quotes, org_names: dict | None = None, csrf: str = "") -> str:
    """Open quote requests from companies past the last packet.

    These are people who have said they want to pay more, so a request going
    unnoticed is the most expensive kind of silence on the platform. It sits
    at the top of the panel while open, and disappears once marked handled
    rather than piling up as permanent noise.
    """
    if not quotes:
        return ""
    org_names = org_names or {}
    rows = ""
    for q in quotes:
        when = time.strftime("%d %b %Y %H:%M", time.localtime(q.get("created") or 0))
        who = org_names.get(q.get("org_id")) or f'org {q.get("org_id")}'
        note = str(q.get("note") or "").strip()
        rows += (
            f'<tr><td><b>{esc(str(who))}</b><br>'
            f'<span class="muted" style="font-size:11px">{esc(when)}</span></td>'
            f'<td><b>{int(q.get("devices") or 0)}</b> devices</td>'
            f'<td>{esc(str(q.get("contact") or "")) or "<span class='muted'>—</span>"}</td>'
            f'<td style="max-width:340px">{esc(note) if note else "<span class='muted'>—</span>"}</td>'
            f'<td><form method="POST" action="/superadmin/quote-handled">'
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="id" value="{int(q.get("id") or 0)}">'
            f'<button class="btn ghost" type="submit" '
            f'style="padding:5px 12px">Mark handled</button></form></td></tr>')
    n = len(quotes)
    return (f'<div class="box" style="border-color:#2563eb">'
            f'<h2>Quote requests '
            f'<span class="badge" style="background:#2563eb;color:#fff">{n}</span>'
            f'</h2>'
            f'<p class="muted" style="margin-top:0">Companies that need more '
            f'than {QUOTE_ABOVE_DEVICES} devices and asked to be contacted. '
            f'Reach out, agree a price, then assign a cap with '
            f'<b>Unlimited</b> or a custom limit below.</p>'
            f'<table><thead><tr><th>Company</th><th>Needs</th>'
            f'<th>Contact</th><th>Notes</th><th><span class="sr-only">Actions</span></th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div>')


_NEW_KEY_ASK = ("Make a new key pair? Backups made from now on can only be "
                "opened with the NEW private key, which is shown once. Keep "
                "any old key for older backups.")


def _offsite_box(data, csrf: str) -> str:
    """Platform admin -> Off-site backups: where they go, the encryption
    key, and how the last one went."""
    s = (data or {}).get("settings") or {}
    st = (data or {}).get("status") or {}

    def when(ts):
        return time.strftime("%d %b %Y %H:%M", time.localtime(ts))

    if st.get("last_run") and st.get("ok"):
        mb = (st.get("size") or 0) / 1024 / 1024
        state = (f'<p style="color:#15803d;margin:0 0 10px"><b>Last backup '
                 f'{esc(when(st["last_run"]))}: uploaded</b>, {mb:,.1f} MB'
                 + ('' if st.get("wireguard") else
                    ' &mdash; <span style="color:var(--danger-text)">without the hub\'s '
                    'WireGuard key</span> (re-run deploy/install.sh)')
                 + '</p>')
    elif st.get("last_run") and st.get("error") and s.get("enabled"):
        ok = (f' The last one that worked was {esc(when(st["last_ok"]))}.'
              if st.get("last_ok") else " None has worked yet.")
        state = (f'<p role="alert" style="color:var(--danger-text);margin:0 0 10px"><b>Last backup '
                 f'{esc(when(st["last_run"]))} FAILED:</b> '
                 f'{esc(st["error"])}.{ok}</p>')
    elif s.get("enabled"):
        state = ('<p class="muted" style="margin:0 0 10px">Switched on; the '
                 'first one runs tonight around 02:30, or press Back up now.'
                 '</p>')
    else:
        state = ('<p style="color:var(--warning-text);margin:0 0 10px"><b>Off.</b> If '
                 'this server were lost tonight, so would every backup of it.'
                 '</p>')
    secret = s.get("secret_key") or ""
    hint = f"saved ...{esc(secret[-4:])} (blank keeps it)" if secret else ""
    bucket = s.get("bucket") or "YOUR-BUCKET"
    prefix = (s.get("prefix") or "easymikrotik").strip("/")
    policy = ('{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", '
              '"Action": "s3:PutObject", "Resource": '
              f'"arn:aws:s3:::{bucket}/{prefix}/*"}}]}}')

    def field(name, label, value="", placeholder="", kind="text"):
        return (f'<div class="f"><label class="f">{label}</label>'
                f'<input name="{name}" type="{kind}" value="{esc(value)}" '
                f'placeholder="{esc(placeholder)}" autocomplete="off"></div>')

    return (
        f'<div class="card" style="margin-bottom:16px" id="offsite">'
        f'<h3 style="margin:0 0 6px">Off-site backups</h3>'
        f'<p class="muted" style="margin:0 0 10px">Every night around 02:30 '
        f'this server\'s data &mdash; every database and setting, the key '
        f'that unlocks the stored router passwords, and the hub\'s WireGuard '
        f'key every router dials home to &mdash; is encrypted and uploaded to '
        f'your own storage: Amazon S3, or Backblaze B2 / Cloudflare R2 with '
        f'an endpoint. Only you can open them: the private key is shown once, '
        f'when you make it, and is never kept on this server.</p>'
        f'{state}'
        f'<form method="POST" action="/superadmin/offsite">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<label class="chk" style="margin-bottom:8px"><input type="checkbox" '
        f'name="enabled" value="1" class="switch"'
        f'{" checked" if s.get("enabled") else ""}> Back up every night'
        f'</label>'
        f'<div class="fields">'
        + field("bucket", "Bucket", s.get("bucket", ""),
                "e.g. easymikrotik-backups")
        + field("region", "Region", s.get("region", ""),
                "af-south-1 (Cape Town), eu-west-1 ...")
        + field("prefix", "Folder", s.get("prefix", ""), "easymikrotik")
        + field("access_key", "Access key ID", s.get("access_key", ""),
                "AKIA...")
        + field("secret_key", "Secret access key", "", hint or "", "password")
        + field("endpoint", "Endpoint (B2 / R2 only)", s.get("endpoint", ""),
                "leave blank for Amazon")
        + f'<div class="f full"><label class="f">Encryption public key '
          f'<span class="muted">(age1&hellip;; make one below)</span></label>'
          f'<input name="recipient" value="{esc(s.get("recipient", ""))}" '
          f'placeholder="age1..." autocomplete="off"></div>'
        + f'</div>'
        f'<div class="actions" style="margin-top:10px">'
        f'<button class="btn" name="action" value="save">Save</button> '
        f'<button class="btn ghost" name="action" value="test">Save and test '
        f'the upload</button> '
        f'<button class="btn ghost" name="action" value="genkey" '
        f'onclick="{confirm_attr(_NEW_KEY_ASK)}">Make a new key pair'
        f'</button> '
        f'<button class="btn ghost" name="action" value="runnow">Back up now'
        f'</button></div></form>'
        f'<details style="margin-top:12px"><summary><b>Setting up Amazon S3'
        f'</b> (about ten minutes)</summary><ol style="font-size:13.5px">'
        f'<li>In the AWS console, create a bucket (S3 &rarr; Create bucket), '
        f'in a region near you. Leave public access blocked.</li>'
        f'<li>In the bucket\'s <b>Properties</b>, turn on <b>Bucket '
        f'Versioning</b>. In <b>Management</b>, add a lifecycle rule that '
        f'expires objects after 180 days and deletes noncurrent versions '
        f'after 30.</li>'
        f'<li>In <b>IAM</b>, create a user for this server and give it only '
        f'this policy, so it can add backups but never read, change or '
        f'delete them:<pre style="white-space:pre-wrap;font-size:12px">'
        f'{esc(policy)}</pre></li>'
        f'<li>Create an access key for that user (&ldquo;Application running '
        f'outside AWS&rdquo;) and paste both parts above.</li>'
        f'<li>Press <b>Make a new key pair</b>, save the private key it shows '
        f'somewhere safe off this server, then <b>Save and test</b>.</li>'
        f'</ol></details>'
        f'<details style="margin-top:6px"><summary><b>Rebuilding a server from '
        f'one of these</b></summary><ol style="font-size:13.5px">'
        f'<li>On the new server: clone the code and run '
        f'<code>sudo bash deploy/install.sh</code>.</li>'
        f'<li>Download the newest backup from the bucket and copy it, with '
        f'your private key file, to the server.</li>'
        f'<li><code>sudo systemctl stop mikromon mikromon-web</code>, then '
        f'<code>sudo /opt/mikromon/.venv/bin/python -m mikromon '
        f'restore-server -c /opt/mikromon/config.yaml --archive '
        f'BACKUP.tar.gz.age --identity KEY.txt --apply</code></li>'
        f'<li>Run <code>sudo bash deploy/install.sh</code> again: it rebuilds '
        f'the hub from the restored WireGuard key and starts everything. '
        f'Routers dial home to it as before.</li>'
        f'<li>Without this server, <code>age -d -i KEY.txt BACKUP.tar.gz.age '
        f'&gt; backup.tar.gz</code> opens one anywhere (age is free).</li>'
        f'</ol></details></div>')


def _render_offsite_key(identity: str, recipient: str, csrf: str) -> str:
    """The new private key, shown this once and never again."""
    import base64
    body = (f"# EasyMikroTik off-site backup key -- made "
            f"{time.strftime('%Y-%m-%d %H:%M')}\n"
            f"# public key: {recipient}\n{identity}\n")
    href = ("data:text/plain;base64,"
            + base64.b64encode(body.encode()).decode())
    return (
        f'<div class="card" style="max-width:760px;margin:30px auto">'
        f'<h2 style="margin-top:0">Save your backup key now</h2>'
        f'<p>This private key is the <b>only</b> way to open your off-site '
        f'backups. It is shown once and is <b>not</b> kept on this server '
        f'&mdash; if it is lost, so are the backups.</p>'
        f'<pre style="font-size:15px;padding:14px;border:1px solid '
        f'var(--border);border-radius:8px;white-space:pre-wrap;'
        f'word-break:break-all">{esc(identity)}</pre>'
        f'<p><a class="btn" href="{href}" download="easymikrotik-backup-key.txt"'
        f'>Download the key file</a></p>'
        f'<p class="muted" style="font-size:13px">Keep it in two places off '
        f'this server: a password manager, and a USB stick or your own PC. '
        f'Nightly backups are encrypted to its public half:<br>'
        f'<code>{esc(recipient)}</code></p>'
        f'<p><a class="btn ghost" href="/superadmin#offsite">I have saved it '
        f'&mdash; back to Platform admin</a></p></div>')


_RESTORE_UPLOAD_ASK = ("Restore from this file? This OVERWRITES every "
                       "company's current data on this server. You must "
                       "restart the service afterward for it to take effect. "
                       "Continue?")


def _render_superadmin(user, rows: list, backups: list, csrf: str = "",
                       msg: str = "", error: str = "", smtp=None,
                       telegram_html: str = "",
                       billing_on: bool = False, billing_contact=None,
                       hub_ip: str = "", hub_port: str = "",
                       router_count: int = 0, hub_pubkey: str = "",
                       regions=None, nextdns=None, quotes=None,
                       yoco=None, yoco_hook_url: str = "",
                       public_base: str = "",
                       invoice_template_on: bool = False,
                       invoice_template_warnings=(),
                       dormant=None,
                       upcoming=None, runner_status=None,
                       outstanding=None, offsite=None,
                       tunnel_rows=None,
                       tunnel_err: str = "",
                       selfcheck=None, ai_html: str = "") -> str:
    """Platform superadmin panel — shows all orgs, billing status, and device counts."""
    note = _flash(msg, error)

    _status_counts: dict[str, int] = {}
    tbody = ""
    for r in rows:
        bill = r.get("bill") or {}
        status = bill.get("status") or "none"
        color, label = _STATUS_COLOR.get(status, ("#64748b", status.title()))
        _status_counts[label] = _status_counts.get(label, 0) + 1

        plan = bill.get("plan") or ""
        device_limit = bill.get("device_limit") or FREE_DEVICES
        device_count = r.get("device_count", 0)
        active_count = r.get("active_count", device_count)
        trial_end = bill.get("trial_end")
        grace_end = bill.get("grace_period_end")

        trial_str = (time.strftime("%d %b %Y", time.localtime(trial_end))
                     if trial_end and status == "trial" else "")
        grace_str = (time.strftime("%d %b %Y", time.localtime(grace_end))
                     if grace_end and status == "grace" else "")
        cut_str = _countdown(bill, status)
        created_str = (time.strftime("%d %b %Y", time.localtime(r["created"]))
                       if r.get("created") else "")

        tbody += (
            f'<tr>'
            f'<td><b>{esc(r["name"])}</b>'
            f'<br><span class="muted" style="font-size:11px">'
            f'{esc(r.get("owner_email",""))} &middot; '
            f'{r.get("user_count",0)} user(s)</span>'
            # The reference this company was told to quote on an EFT. Shown
            # here so a bank statement line can be traced back to an account
            # by eye, which is the whole point of issuing one.
            f'<br><code style="font-size:11px">'
            f'{esc(payment_reference(r["id"], r.get("name", "")))}</code></td>'
            f'<td><span style="color:{color};font-weight:700">{label}</span>'
            f'{f"<br><span class=\'muted\' style=\'font-size:11px\'>trial ends {trial_str}</span>" if trial_str else ""}'
            f'{f"<br><span class=\'muted\' style=\'font-size:11px;color:var(--warning-text)\'>grace ends {grace_str}</span>" if grace_str else ""}'
            f'{cut_str}'
            f'</td>'
            f'<td>{esc(plan) if plan else "<span class=\'muted\'>—</span>"}</td>'
            f'<td>{active_count}'
            f'{"" if active_count == device_count else f" <span class=\"muted\" style=\"font-size:11px\">({device_count} total)</span>"}'
            f' / {device_limit if device_limit else "∞"}</td>'
            f'<td>{created_str}</td>'
            + (f'<td>{_plan_select(r.get("id"), plan, csrf)}'
               f'{_paid_to_select(r.get("id"), bill, csrf)}'
               f'{_quoted_plan_form(r.get("id"), bill, csrf)}'
               f'{_suspend_button(r.get("id"), status, csrf, r.get("has_superadmin", False))}'
               f'{_delete_org_button(r, status, csrf, (user or {}).get("org_id"))}</td>'
               if billing_on else "")
            + '</tr>'
        )

    # Summary tiles
    total = len(rows)
    active_n = _status_counts.get("Active", 0)
    trial_n = _status_counts.get("Trial", 0)
    grace_n = _status_counts.get("Grace", 0)
    locked_n = _status_counts.get("Locked", 0)
    free_n = _status_counts.get("Free", 0)

    tiles = (
        f'<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));'
        f'gap:12px;margin-bottom:20px">'
        f'{_sa_tile(total, "Total orgs", "#2563eb")}'
        f'{_sa_tile(active_n, "Active", "#16a34a")}'
        f'{_sa_tile(trial_n, "On trial", "#2563eb")}'
        f'{_sa_tile(free_n, "Free plan", "#64748b")}'
        f'{_sa_tile(grace_n, "Grace period", "#d97706")}'
        f'{_sa_tile(locked_n, "Locked", "#dc2626")}'
        f'</div>'
    )

    table = (
        '<div class="box" style="overflow-x:auto">'
        '<table style="min-width:700px"><thead><tr>'
        '<th>Company<br><span class="muted" style="font-weight:400;'
        'font-size:10px">with its EFT reference</span></th>'
        '<th>Status</th><th>Plan</th>'
        '<th>Devices</th><th>Joined</th>'
        + ("<th>Assign plan</th>" if billing_on else "")
        + f'</tr></thead><tbody>{tbody or "<tr><td colspan=6 class=muted>No organisations yet.</td></tr>"}'
        f'</tbody></table></div>'
    )

    def _post(action, label, cls="btn ghost", extra="", confirm=""):
        oc = f' onclick="{confirm_attr(confirm)}"' if confirm else ""
        return (f'<form method="POST" action="{action}" style="display:inline">'
                f'<input type="hidden" name="csrf" value="{esc(csrf)}">{extra}'
                f'<button class="{cls}" type="submit"{oc}>{label}</button></form>')

    backup_rows = ""
    for b in backups:
        when = time.strftime("%d %b %Y %H:%M", time.localtime(b["mtime"]))
        name_q = esc(b["name"])
        backup_rows += (
            f'<tr><td><code>{name_q}</code></td>'
            f'<td>{esc(human_bytes(b["size"]))}</td>'
            f'<td class="muted">{when}</td>'
            f'<td style="white-space:nowrap">'
            f'<a class="btn ghost" href="/superadmin/backup/download?name={name_q}">'
            f'Download</a> '
            + _post("/superadmin/backup/restore", "Restore",
                    extra=f'<input type="hidden" name="name" value="{name_q}">',
                    confirm=f"Restore {b['name']}? This OVERWRITES every "
                            f"company's current data on this server with what "
                            f"was in this backup. You must restart the service "
                            f"afterward for it to take effect. Continue?")
            + " "
            + _post("/superadmin/backup/delete", "Delete",
                    extra=f'<input type="hidden" name="name" value="{name_q}">',
                    confirm=f"Delete backup {b['name']}? This cannot be undone.")
            + '</td></tr>')

    _no_backups = '<tr><td colspan=4 class="muted">No backups yet — create one below.</td></tr>'
    backup_table = (
        f'<table style="min-width:600px"><thead><tr>'
        f'<th>Backup</th><th>Size</th><th>Created</th><th><span class="sr-only">Actions</span></th>'
        f'</tr></thead><tbody>{backup_rows or _no_backups}</tbody></table>'
    )

    backup_box = (
        f'<div class="box"><h2>Server backup</h2>'
        f'<p class="muted">Bundles config, every company\'s accounts/devices/'
        f'billing/metrics, and the tunnel-IP registry into one archive — for '
        f'moving this install to a new server.</p>'
        f'<p class="muted" style="border-left:3px solid #d97706;padding-left:8px">'
        f'⚠ These stay on this server, and do <b>not</b> include the hub\'s '
        f'WireGuard identity or the secrets key that unlocks the stored '
        f'router passwords &mdash; so restored onto another server, every '
        f'router would need setting up again. For a rebuild, use the '
        f'<a href="#offsite">off-site backups</a>, which carry both.</p>'
        f'<div style="overflow-x:auto">{backup_table}</div>'
        f'<div style="margin-top:12px">'
        + _post("/superadmin/backup/create", "Create new backup", cls="btn")
        + '</div>'
        f'<h3 style="margin:20px 0 8px">Restore from a file</h3>'
        f'<p class="muted" style="margin-top:0">Upload a backup archive '
        f'downloaded from this or another mikromon server.</p>'
        f'<form method="POST" action="/superadmin/backup/restore-upload" '
        f'enctype="multipart/form-data" '
        f'onsubmit="{confirm_attr(_RESTORE_UPLOAD_ASK)}">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="file" name="archive" aria-label="Backup archive" accept=".gz,.tar.gz" required> '
        f'<button class="btn ghost" type="submit">Restore uploaded file</button>'
        f'</form>'
        f'</div>'
    )

    diagnostics_box = (
        '<div class="box"><h2>Diagnostics report</h2>'
        '<p class="muted">A plain-text dump of every device\'s live '
        'monitoring state across every company — enabled checks, cached '
        'facts, the latest reachability sample, and the full conditions '
        'list. Download this and share it when troubleshooting an alert '
        'that isn\'t showing up, without needing to SSH into the server.</p>'
        '<a class="btn" href="/superadmin/diagnostics/download">'
        'Download diagnostics report</a>'
        '</div>'
    )

    # Above the org table: a company asking to spend more is the one thing on
    # this page that goes stale if it is not seen today.
    quote_html = _quote_inbox(
        quotes or [], {r["id"]: r.get("name", "") for r in rows}, csrf)

    inner = (f'<div class="wrap"><h1>Platform admin</h1>{note}{tiles}'
             f'{_selfcheck_box(selfcheck or [])}'
             f'{_tunnel_health_box(tunnel_rows or [], tunnel_err)}'
             f'{quote_html}{table}'
             f'{_smtp_settings_box(smtp, csrf, (smtp or {}).get("test_to", ""))}{telegram_html}'
             f'{ai_html}'
             f'{_billing_contact_box(billing_contact, csrf)}'
             f'{_yoco_box(yoco, csrf, yoco_hook_url)}'
             f'{_paylink_base_box(public_base, csrf)}'
             f'{_test_invoice_box()}'
             f'{_invoice_template_box(csrf, invoice_template_on, invoice_template_warnings)}'
             f'{_dormant_box(dormant or [], {r["id"]: r.get("name", "") for r in rows}, csrf)}'
             f'{_outstanding_box(outstanding, csrf)}'
             f'{_upcoming_box(upcoming, runner_status)}'
             f'{_hub_endpoint_box(hub_ip, hub_port, router_count, csrf, hub_pubkey)}'
             f'{_regions_box(regions or [], csrf)}'
             f'{_nextdns_settings_box(nextdns or {}, csrf)}'
             f'{diagnostics_box}'
             f'{_offsite_box(offsite, csrf) if offsite is not None else ""}'
             f'{_twofa_reset_box(csrf)}'
             f'{backup_box}</div>')
    return _page("Platform Admin", _header(user, "/superadmin") + inner)


def _welcome_tip(user, csrf: str, seen=None) -> str:
    """Shown once, on the dashboard, to somebody who has just signed in for
    the first time.

    Four sentences, not a tour. Somebody who has never managed a router does
    not need to be walked through sixteen tabs before they are allowed to
    look at anything -- they need to know what this screen is, that the "?"
    on every tab will explain that tab, and that nothing they press goes to a
    router without showing them first. The rest is learned by doing, with the
    per-tab tips arriving exactly when each tab is first opened.
    """
    seen = seen if seen is not None else set()
    if "*" in seen or "welcome" in seen or not csrf:
        return ""
    owner = AuthStore.is_owner(user)
    scope = ("every router in your company" if owner
             else "the routers you have been given")
    return (
        f'<div class="box tipcard">'
        f'<div class="tiphead"><span class="tipbadge">Welcome</span>'
        f'<h2 style="margin:0">Three things and you are going</h2></div>'
        f'<ol class="gsteps" style="margin:12px 0 0">'
        f'<li><b>This screen is the fleet.</b> Each card is one router, from '
        f'{scope}. Green is fine; anything red or amber wants a look.</li>'
        f'<li><b>Click a router to open it.</b> Its tabs each do one job, and '
        f'every tab has a <b>?</b> on the right that explains that tab in '
        f'plain language.</li>'
        f'<li><b>You cannot break a site by pressing one wrong thing.</b> '
        f'A backup is taken before anything is written, and the router puts '
        f'it back by itself if a change cuts it off from us. Switches take '
        f'effect as you flip them; anything bigger shows you the exact '
        f'commands first.</li>'
        f'</ol>'
        f'<p style="margin:12px 0 0;font-size:13px">'
        f'<a href="/guide">Read the full guide &rarr;</a></p>'
        f'<form method="POST" action="/tips/seen" class="actions" '
        f'style="margin-top:14px">'
        f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
        f'<input type="hidden" name="tip" value="welcome">'
        f'<button class="btn" type="submit" name="mode" value="one">'
        f'Got it</button>'
        f'<button class="btn ghost" type="submit" name="mode" value="all">'
        f'Stop showing me these</button></form></div>')


def _first_visit_tip(slug: str, user, csrf: str, seen=None) -> str:
    """A short explainer the first time somebody opens a tab, and never again.

    Built from guide_tabs, the same copy the "?" buttons link to, so there is
    exactly one description of each tab in the product. A second copy written
    for onboarding would be the one that goes stale, because nobody edits the
    thing they only see once.

    Shown as a panel, never a modal: it must not stand between a person and
    the work, and somebody who already knows should be able to ignore it
    rather than dismiss it. Two ways out -- this one, or all of them -- since
    an experienced user should not have to close sixteen of these one by one.
    """
    seen = seen if seen is not None else set()
    if "*" in seen or slug in seen:
        return ""
    tab = guide_tabs.BY_SLUG.get(slug)
    if not tab or not csrf:
        return ""
    steps = "".join(f"<li>{st}</li>" for st in (tab.get("steps") or [])[:4])
    more = (f'<p style="margin:10px 0 0;font-size:13px">'
            f'<a href="/guide#tab-{esc(slug)}">Full instructions for this tab '
            f'&rarr;</a></p>')
    return (
        f'<div class="box tipcard">'
        f'<div class="tiphead"><span class="tipbadge">First time here</span>'
        f'<h2 style="margin:0">{tab["title"]}</h2></div>'
        f'<p style="margin:8px 0 0">{tab["what"]}</p>'
        + (f'<ol class="gsteps" style="margin:12px 0 0">{steps}</ol>'
           if steps else "")
        + more
        + f'<form method="POST" action="/tips/seen" class="actions" '
          f'style="margin-top:14px">'
          f'<input type="hidden" name="csrf" value="{esc(csrf)}">'
          f'<input type="hidden" name="tip" value="{esc(slug)}">'
          f'<button class="btn" type="submit" name="mode" value="one">'
          f'Got it</button>'
          f'<button class="btn ghost" type="submit" name="mode" value="all">'
          f'Stop showing me these</button></form></div>')


def _guide_tab_block(t: dict) -> str:
    """One device tab's help, anchored so the tab's own "?" can land on it.

    Steps are numbered rather than run together in a paragraph: someone
    reading this is mid-task with the tab open in another window, and a
    numbered list survives being glanced at, which prose does not.
    """
    steps = "".join(f"<li>{st}</li>" for st in t.get("steps") or [])
    steps_html = f'<ol class="gsteps">{steps}</ol>' if steps else ""
    warn = (f'<div class="gwarn"><b>&#9888; Watch out:</b> {t["warn"]}</div>'
            if t.get("warn") else "")
    art_fn = getattr(guide_art, t["art"], None) if t.get("art") else None
    art = art_fn() if art_fn else ""
    return (f'<div class="gtabhead" id="tab-{esc(t["slug"])}">'
            f'<h3>{t["title"]}</h3>'
            f'<span class="gwhere">device tab</span></div>'
            f'<p>{t["what"]}</p>{art}{steps_html}{warn}')


def _guide_section(anchor: str, title: str, body: str) -> str:
    return (f'<div class="box" id="{anchor}"><h2 style="margin-top:0">{title}</h2>'
            f'{body}</div>')


def _render_guide(user, tab_intro: dict | None = None) -> str:
    """A plain-language walkthrough of every tab and a glossary of the
    networking terms used throughout the dashboard — for someone who isn't
    sure what a setting does or what a term means, without having to ask
    or guess. Static content; doesn't touch the database.

    Every device tab gets its own anchored subsection (`#tab-<slug>`) so the
    "?" button on that tab can land the reader exactly where they need to
    be, instead of at the top of a long page they then have to search.

    `tab_intro` is accepted and ignored: the per-tab copy moved into
    guide_tabs when the grey blurb came off the tabs themselves. The
    parameter stays so an older caller does not break."""
    toc_items = [
        ("overview", "What this dashboard does"),
        ("dashboard", "The Dashboard"),
        ("devices", "Devices, ownership &amp; team access"),
        ("provision", "Adding a new router (Provision)"),
        ("tabs", "What each device tab does"),
        ("vpn", "VPN — sites together, and remote users"),
        ("safety", "Backups, Preview/Apply &amp; Safe mode"),
        ("devicemode", "“Device Mode” errors"),
        ("billing", "Trials, plans &amp; billing"),
        ("activity", "Activity log"),
        ("linemon", "When a line drops: the AI monitor"),
        ("alerts", "Who gets told, and about what"),
        ("twofa", "Two-factor sign-in"),
        ("tips", "The tips that appear once"),
        ("glossary", "Glossary — what do these words mean?"),
    ]
    toc = ("<div class=\"box\"><h2 style=\"margin-top:0\">Contents</h2>"
           "<ul style=\"columns:2;column-gap:24px;margin:0;padding-left:20px\">"
           + "".join(f'<li style="margin-bottom:6px"><a href="#{a}">{t}</a></li>'
                     for a, t in toc_items)
           + "</ul></div>")

    overview = _guide_section("overview", "What this dashboard does", (
        '<p>This dashboard monitors and configures MikroTik routers — yours '
        'or your clients\' — from one place, without needing Winbox open on '
        'every site. It polls each router to show whether it\'s online and '
        'what its internet lines are doing, and it can push configuration '
        'changes (firewall, WAN failover, VPN, port forwarding, and more) '
        'to a router the same way you would by hand, just from a web page '
        'instead of the router\'s own tools.</p>'
        '<p>Every change is <b>previewed before it\'s applied</b> — you see '
        'exactly what would change on the router before anything actually '
        'happens, and a backup is taken automatically first. See '
        '<a href="#safety">Backups, Preview/Apply &amp; Safe mode</a>.</p>'))

    dashboard = _guide_section("dashboard", "The Dashboard", (
        '<p>The Dashboard lists every router you manage with its current '
        'status: <b>online/offline</b>, and any active <b>problems</b> '
        '(a WAN line down, high latency, a device that stopped checking in, '
        'etc). Click a router to open its own page, where every '
        'configuration tab for that specific router lives.</p>'
        '<p>A "problem" clears itself automatically once the underlying '
        'condition is fixed — there\'s nothing to manually dismiss.</p>'))

    devices = _guide_section("devices", "Devices, ownership &amp; team access", (
        '<p>The <b>Devices</b> tab (company owners only) is where routers '
        'are added, renamed or removed, and where you see every router '
        'that belongs to your company.</p>'
        '<p>Two account roles:</p>'
        '<ul>'
        '<li><b>Owner</b> — full control of every router in the company, '
        'plus Team, Billing and the Devices inventory.</li>'
        '<li><b>Member</b> — can only see and manage the specific routers '
        'an owner has allocated to them (Team page), and never sees the '
        'Devices inventory or Billing.</li>'
        '</ul>'
        '<p>Every router belongs to exactly one company. Nobody outside '
        'that company — not even another paying customer — can see it, '
        'connect to it, or add it to a VPN group with theirs.</p>'))

    provision = _guide_section("provision", "Adding a new router (Provision)", (
        '<p>The <b>Provision</b> tab generates a small script you paste '
        'into the router\'s own terminal (via Winbox/SSH) once, by hand. '
        'Copy the one-line command it shows; the full script stays folded '
        'underneath. '
        'It creates a dedicated API user this dashboard uses from then on — '
        'your normal admin login is never stored here. It also sets up the '
        'router as a WireGuard peer of this dashboard\'s server (the '
        '<b>hub</b> — see the <a href="#vpn">VPN section</a>) so it can be '
        'reached even behind CGNAT/a home internet connection with no '
        'public IP, and enables Safe mode\'s self-check path.</p>'
        '<p>You only ever do this once per router. After that, every tab '
        'works purely from the dashboard.</p>'))

    tabs = _guide_section("tabs", "What each device tab does", (
        '<p>Open a router from the Dashboard to see its tabs. There are two '
        'ways a change reaches a router, and which one you get depends on how '
        'big the change is.</p>'
        '<p><b>Switches take effect the moment you flip them.</b> A switch '
        'that moved but had not done anything yet would be lying to you, so '
        'they do not work that way. Flip it on and the rule goes to the '
        'router; flip it off and the same rule is removed. You never have to '
        'press anything afterwards.</p>'
        '<p><b>Anything you type or build up shows you first.</b> Rows of '
        'firewall forwards, speed limits, WAN uplinks, a pasted script: you '
        'fill them in, press <b>Preview</b> to see the exact commands, then '
        '<b>Apply</b>. Three tabs keep that step for their switches too, '
        'because instant would be wrong there &mdash; installing RouterOS '
        'reboots the router, a custom script is text nobody has checked, and '
        'a temporary login is a one-way act.</p>'
        '<p><b>Either way the safety net is the same.</b> A full backup is '
        'taken before anything is written, and the router then checks by '
        'itself that it can still reach us &mdash; if it cannot, it puts the '
        'backup back and reboots, with nobody driving to site. That is why '
        'you cannot break a site by flipping the wrong switch once.</p>'
        + guide_art.preview_apply()
        + '<p class="muted">Each tab has a <b>?</b> button on the right of its '
        'tab bar that jumps straight to its section below.</p>'
        + "".join(_guide_tab_block(t) for t in guide_tabs.TABS)))

    vpn = _guide_section("vpn", "VPN — sites together, and remote users", (
        '<p>This dashboard\'s server runs its own always-on WireGuard '
        'VPN — the <b>hub</b>. Every provisioned router dials home to it, '
        'which is also how the dashboard reaches routers with no public IP '
        '(CGNAT, mobile data, etc). This tunnel is what Remote access, '
        'the self-repair check, and the VPN tab all run over — there is '
        'no separate VPN product involved, it\'s all the same tunnel.</p>'
        + guide_art.dial_home()
        + '<h3>Personal VPN access — using Remote access from your own computer</h3>'
        '<p>Remote access shows a "Connect to" address that\'s the '
        'router\'s address <i>on this tunnel</i> — it only works if the '
        'computer running Winbox/SSH is itself connected to the same '
        'tunnel. If it isn\'t, Winbox won\'t show an error, it\'ll just '
        'hang on "Connecting…" forever (there\'s no route to that address '
        'from an ordinary computer, so nothing ever answers). The Team '
        'page\'s <b>Personal VPN access</b> box fixes this: it issues you '
        '(or a teammate) a WireGuard config — import it into the '
        'WireGuard app and your computer becomes a peer of the same '
        'tunnel every router uses, so those addresses become reachable. '
        'It only ever reaches your own company\'s routers and their '
        'linked VPN-group networks, never another company\'s.</p>'
        '<h3>Site-to-site: Main host &amp; sub-units</h3>'
        '<p>To let two (or more) of your sites reach each other\'s local '
        'network — e.g. so a computer at Site A can reach a printer or '
        'server at Site B — open the VPN tab on one router and click '
        '<b>"Make this the main VPN host."</b> Then, still on that same '
        'router\'s VPN tab, pick another one of your routers from the '
        'dropdown and click <b>"Add sub-unit."</b> The dashboard connects '
        'to that router live, detects its own local network automatically '
        '(no typing in IP ranges), and links the two. Routes are pushed to '
        'every affected router automatically the moment you add or remove '
        'a sub-unit — there\'s nothing further to apply by hand.</p>'
        '<p>A router that\'s already the main host of a group, or already '
        'a sub-unit of one, can\'t be reconfigured until it\'s removed from '
        'that group first (from the main host\'s VPN tab).</p>'
        '<p><b>What this does and doesn\'t do:</b> it links whole local '
        'networks together — devices on both sides can reach each other, '
        'and the routes plus the firewall rule that lets that traffic '
        'through the tunnel are both pushed automatically, no manual '
        'firewall work needed. It does not share internet access between '
        'sites, and it routes through this '
        'dashboard\'s hub rather than a direct tunnel between the two '
        'routers, so if the hub is down, cross-site traffic pauses (each '
        'site\'s own local network and internet keep working normally).</p>'
        '<h3>Remote users: a laptop or phone straight onto a site</h3>'
        '<p>The <b>Remote users</b> box on a router\'s VPN tab lets one '
        'device (a laptop, a phone) connect to that site over WireGuard and '
        'reach its network from anywhere. The router itself is the VPN '
        'server, on an interface of its own, kept apart from the tunnel '
        'this dashboard manages it over.</p>'
        '<ol><li>Install the WireGuard app on the device. Either let the '
        'app make the keys (Windows/Mac: <b>Add empty tunnel</b>; '
        'phone: <b>Create from scratch → Generate keypair</b>) and paste '
        'its <b>Public key</b> into the form, or tick <b>Make the keys for '
        'me</b>.</li>'
        '<li>Name the device, tick the networks it may reach (or send all '
        'its traffic through the site), <b>Preview</b>, then <b>Apply</b>.'
        '</li>'
        '<li>The next page shows the settings once: paste them under the '
        'app\'s PrivateKey line, or download the file and import it. Then '
        '<b>Activate</b>.</li></ol>'
        '<p>The box says up front whether a device CAN reach the router: '
        'that needs a public address leading to it. A router whose main '
        'line hands it a private address (every LTE line, and fibre behind '
        'another router or the ISP\'s CGNAT) cannot be reached from outside '
        'unless the device in front forwards the UDP port to it. Each '
        'device can be removed on its own, and <b>Switch remote users off'
        '</b> takes away everything the feature added.</p>'))

    safety = _guide_section("safety", "Backups, Preview/Apply &amp; Safe mode", (
        '<p><b>Preview, then Apply.</b> Every change you make on a tab is a '
        'two-step process: Preview shows exactly what would be added, '
        'changed or removed on the router — nothing happens to the router '
        'yet. Apply actually sends it.</p>'
        + guide_art.preview_apply()
        + '<p><b>Automatic backup.</b> Right before Apply commits anything, '
        'the dashboard takes a full snapshot of the router\'s configuration '
        'and stores it on the Backups tab, so you can restore to exactly '
        'how it was before if something goes wrong.</p>'
        '<p><b>Where backups are kept, and why not in RAM.</b> On the '
        'router\'s own flash. The configuration itself always lives there '
        '&mdash; RouterOS saves every change to flash the moment it is made, '
        'and has no setting to keep it in memory instead &mdash; so the '
        'backup file is the only thing the dashboard places. Flash survives '
        'a reboot or a power cut, and Safe mode needs that: its timer is '
        'stored in the router\'s settings and puts the file back after a '
        'change has cut the router off. If load-shedding struck in that '
        'minute, a copy in RAM would be gone and the change could not be '
        'undone. The cost is space: small routers with 16 MB of flash (hAP '
        'lite, hAP ac lite, hEX lite) can have as little as 1&ndash;3 MB '
        'free. So on those the dashboard keeps only its newest 2 backups '
        '(10 elsewhere), deletes old ones before saving a new one, and '
        'refuses a change rather than fill the flash &mdash; a router whose '
        'flash is full silently stops saving its settings, and loses them '
        'at the next reboot. It only ever deletes files it made itself; '
        '<b>Check for space to free</b> on the Backups tab shows what else '
        'is using the space, for you to remove in Winbox.</p>'
        '<p><b>Safe mode.</b> On by default for any change that could cut '
        'off access to the router (firewall, WAN, routes, VPN). Before the '
        'change is sent, the router is given a safety timer pointing at the '
        'backup just taken. About a minute after the change two checks run: '
        'the router pings the dashboard\'s hub, and the dashboard logs back '
        'in to the router. Both pass, and the timer is taken down and the '
        'change is kept. Either fails, and the router restores that backup '
        'by itself and restarts, so a change that locked everyone out is '
        'undone within about two minutes with no site visit. You get an '
        'email when that happens, and the change shows in the Activity log. '
        'You don\'t have to guess whether a change is risky.</p>'))

    devicemode = _guide_section("devicemode", "“Device Mode” errors", (
        '<p>Some newer MikroTik routers ship with a security feature '
        'called <b>Device Mode</b>, which blocks anything — including this '
        'dashboard — from remotely adding scheduled tasks or scripts '
        'unless someone has physically confirmed it at the router (a '
        'button press or a power-cycle, depending on the model). MikroTik '
        'added this after real-world attacks used remotely-added scheduler '
        'entries as a backdoor.</p>'
        '<p>If a tab reports this error, it means that specific change '
        'needs a one-time physical confirmation at the router before it '
        'can go through — the error message on the page spells out the '
        'exact steps for your router\'s hardware. There\'s no remote way '
        'around this by design, and there shouldn\'t be — an attacker who '
        'ever obtained your login should not also be able to bypass it.</p>'))

    billing = _guide_section("billing", "Trials, plans &amp; billing", (
        f'<p>A brand-new company gets a <b>{TRIAL_DEVICES}-device free '
        f'trial for {_TRIAL_DAYS} days</b>, no card required, to try things '
        f'out. After the trial (or a subscription) lapses, there\'s a '
        f'{GRACE_DAYS}-day grace period — you\'ll see a banner and can '
        f'still use everything — before the account is suspended.</p>'
        '<p>If a "who to contact" address has been set up for this server, '
        'it\'s shown on that banner and on the suspended page once it '
        'gets there, so you know exactly who to email to arrange payment '
        'and get switched back on.</p>'
        f'<p>Without an active plan, a company is capped at '
        f'{FREE_DEVICES} device{"" if FREE_DEVICES == 1 else "s"} — the same '
        f'as the trial, so an evaluation never goes dark, but the fleet stays '
        f'behind a packet. Packets raise that cap — see the Billing page '
        f'(company owners) for sizes and pricing.</p>'
        '<h3>Buying or moving up a packet</h3>'
        '<p>Packets run in steps of five devices. You are only ever '
        'offered packets <b>bigger</b> than the one you have: paying to '
        'shrink your own account is never something you meant to do. Past '
        'the largest packet the Billing tab asks for a quote instead, '
        'because at that size the price is worth a conversation.</p>'
        '<p>There are two ways to pay, and the Billing tab shows whichever '
        'one this server is set up for:</p>'
        '<ul>'
        '<li><b>By card.</b> Pick the packet and you '
        'are taken to Yoco to pay. The new packet switches on <b>by '
        'itself</b> the moment the payment clears — usually a few '
        'seconds. Nobody at our end has to notice and do anything.</li>'
        '<li><b>By EFT</b>, only when card payment is unavailable. The '
        'invoice then carries the bank details and a reference to quote. '
        'Use that reference: it is how the payment is matched to your '
        'company. A packet paid this way is switched on by hand once the '
        'money lands.</li>'
        '</ul>'
        '<p>The owner can also move up straight from <b>Account &rarr; '
        'Your plan</b>, which is where you already are when you run out '
        'of device slots.</p>'
        '<p><b>Months you have already paid for are added to, not thrown '
        'away.</b> Renewing or upgrading early extends the date you are '
        'paid up to; it never restarts it from today. If the company was '
        'suspended for non-payment, paying un-suspends it on its own.</p>'
        '<p><b>Paying late.</b> A renewal paid late is the invoice as it '
        'went out, in full, whichever way it is paid; the Billing tab and '
        'the suspended page show it, with the invoice to view or print. '
        'Still suspended when the month it was for ends, that invoice is '
        'withdrawn, and coming back is the full monthly price. Pro rata '
        'applies only when a company signs up for the first time.</p>'
        '<p>Every completed card payment gets an invoice, listed under '
        '<b>Payments</b> on the Billing tab and emailed to the alert '
        'recipients. It is generated from what you were actually charged, '
        'so it stays correct even if prices change later.</p>'))

    activity = _guide_section("activity", "Activity log", (
        '<p>The <b>Activity</b> tab is a timeline of every preview, apply and '
        'result — who did what, when, and whether it worked. Use it to check '
        'what changed recently, or to see exactly why a change failed.</p>'
        '<p>It shows the routers you are allowed to see: an owner gets the '
        'whole company, a member gets the routers allocated to them. Members '
        'are not shut out of it, because the person standing at the branch is '
        'usually not the owner.</p>'))

    alerts = _guide_section("alerts", "Who gets told, and about what", (
        '<p>There are two separate lists, and they add up rather than '
        'replacing each other.</p>'
        '<p><b>The company list</b> lives on <b>Account &rarr; Company '
        'details</b> and is set by the owner. Everyone on it hears about '
        'every router in the company.</p>'
        '<p><b>Your own switch</b> lives on <b>Account &rarr; Alert '
        'emails</b>, and each person sets it for themselves. What you then '
        'receive is decided by what you are allowed to see — an owner hears '
        'about every router, a member only about the ones allocated to them. '
        'So somebody looking after three branches can be told when one of '
        'those three drops without being told about every other site in the '
        'company.</p>'
        '<p>You are emailed when a router or one of its internet lines goes '
        'down, <b>and again when it comes back</b>. You are also emailed if a '
        'new login appears on one of your routers — if you did not create it, '
        'treat that as a compromise: someone with access has given themselves '
        'a way back in that survives a password change.</p>'
        '<p>When a main line drops there are two more: the <b>possible '
        'cause</b> once the AI monitor has looked online (it can be switched '
        'off under Account → Alert notifications), and a <b>still on the '
        'backup line</b> reminder every two hours (or as often as you choose '
        'there) until the line is back. Safe mode also emails if it ever has '
        'to put a router back to its previous settings after a change.</p>'
        '<p class="muted">Turning your switch on affects nobody else, and '
        'turning it off does not stop anyone else being told.</p>'
        '<p><b>Telegram</b> carries the same events: a site going offline, '
        'coming back online, and a WAN switch (failover or failback). On '
        '<b>Account &rarr; Company details</b> the owner connects it with '
        'the platform bot &mdash; open the link, tap <b>Start</b> in '
        'Telegram, then <b>Check connection</b> &mdash; or paste one or more '
        'chat ids. Alerts stay off until <b>Enabled</b> is ticked. You do '
        'not create your own bot; if the platform has not set one up yet, '
        'the page says so. <b>Send test message</b> confirms the chat '
        'without ever showing the bot token.</p>'))

    linemon = _guide_section("linemon", "When a line drops: the AI monitor", (
        '<p>When a site loses its main internet line and moves to its '
        'backup, the dashboard works out why straight away, from three '
        'places:</p>'
        '<ul><li><b>What the router saw.</b> If the port the line plugs '
        'into has no link at all, it is the cable, the ISP\'s box (ONT or '
        'modem) or its power, so a power cut or load-shedding at the box '
        'looks like this. If the port is up but nothing passes, it is the '
        'ISP\'s side; the PPPoE session, the DHCP from the ISP\'s box and '
        'the router\'s own log narrow it down.</li>'
        '<li><b>The rest of the fleet.</b> Other monitored sites on the same '
        'ISP, or in the same area, dropping within twenty minutes make it '
        'an outage, not a fault on site. A configuration change sent '
        'minutes before is named first, because that one you can undo.</li>'
        '<li><b>A search online</b>, when it is switched on (Platform admin '
        '→ AI monitor): outages and maintenance that ISP or its fibre '
        'network has reported for the site\'s area, and load-shedding or '
        'power cuts there, with the sources it found. Either the news '
        'headlines of the last two days, quoted as they are (free, no AI), '
        'or an AI that searches and explains what it found.</li></ul>'
        '<p>The first two go into the alert email itself. The online search '
        'follows a minute later as a "possible cause" email, and is repeated '
        'every couple of hours while the outage lasts in case the ISP has '
        'said more. The router\'s page shows all of it in a <b>What '
        'happened</b> box, with how long the site has been on its backup '
        'line and how much data the backup has carried.</p>'
        '<p>Give each router a <b>Location</b> (suburb and city) on the '
        'Devices page: it is where the search looks. Without one the '
        'company\'s address is used, which is wrong for every branch.</p>'
        '<p><b>It keeps reminding you.</b> While a site runs on its backup '
        'line, the alert recipients are reminded every two hours (change it '
        'under Account → Alert notifications), and the dashboard shows an '
        '<b>On backup</b> card at the top until the main line is back. A '
        'backup line is slower, often metered, and has nothing behind it if '
        'it fails too, which is why this does not go quiet after one '
        'email.</p>'
        '<p><b>It learns what normal looks like.</b> For each hour of the '
        'week it learns how many devices are usually connected and how busy '
        'each line usually is, over several days, and says when something '
        'is far outside that: unusually many devices, unusually few (an '
        'access point or switch off), or a line that is up but carrying '
        'almost nothing (users with no working internet while every light is '
        'green). A new level that lasts for three days is taken as the new '
        'normal, so a site that grew stops being flagged by itself.</p>'))

    twofa = _guide_section("twofa", "Two-factor sign-in", (
        '<p>Two-factor sign-in asks for a 6-digit code from an app on your '
        'phone (Google Authenticator, Microsoft Authenticator, Authy, '
        '1Password, Bitwarden ...) after your password. Somebody who learns '
        'or guesses your password still cannot get in without your phone. '
        'The code changes every 30 seconds and each one works once.</p>'
        '<p><b>Turning it on:</b> <a href="/account#twofa">My account</a> '
        '&rarr; Two-factor sign-in &rarr; Set up. Scan the square with the '
        'app, type the code it shows, and save the ten recovery codes you '
        'are given. Each recovery code signs you in once if the phone is '
        'lost. They are shown once only.</p>'
        '<p><b>Making it compulsory:</b> a company owner can tick '
        '<i>Require two-factor sign-in for everyone</i> on My account. '
        'Anyone in the company without it is taken to the set-up page the '
        'next time they open a page. Platform admins always have to use '
        'it.</p>'
        '<p><b>Lost the phone and the recovery codes:</b> a company owner '
        'resets it for their team on the <a href="/admin">Team</a> page, and '
        'the platform admin can reset anyone\'s. The person is emailed that '
        'it happened (when the server can send email).</p>'))

    tips = _guide_section("tips", "The tips that appear once", (
        '<p>The first time you open a tab, a short panel explains what that '
        'tab is for and the first few things to do on it. It appears once per '
        'tab and never again.</p>'
        '<p><b>Got it</b> dismisses that one. <b>Stop showing me these</b> '
        'turns off all of them, including tabs added later. Both are '
        'remembered against your login rather than your browser, so signing '
        'in from another machine will not start teaching you again.</p>'
        '<p>Everything they say is on this page too, in more detail — the '
        '<b>?</b> on the right of any tab bar jumps straight to that '
        'tab&rsquo;s section here.</p>'))

    glossary_terms = [
        ("WAN", "The internet-facing side of a router — the line(s) that "
                "go out to your ISP. A router can have more than one "
                "(e.g. a fibre line and a backup LTE/PPPoE line)."),
        ("LAN", "The local network side — the devices, computers and "
                "Wi-Fi clients behind the router, on its own private "
                "network."),
        ("Gateway", "The next device a packet is sent to on its way "
                "somewhere else — usually your ISP's equipment for WAN "
                "traffic. \"Setting a gateway\" means telling the router "
                "who to hand off traffic to."),
        ("Subnet / CIDR", "A block of IP addresses written like "
                "192.168.1.0/24 — the network a device lives on. Two "
                "sites being linked over VPN must use different, "
                "non-overlapping subnets, or devices on each side "
                "would have clashing addresses."),
        ("DHCP", "The way most internet lines (and most home/office "
                "networks) hand out an IP address and gateway "
                "automatically, with nothing to type in by hand."),
        ("PPPoE / “dial-up”", "A connection type common on "
                "fibre and DSL lines, where the router \"dials\" the "
                "ISP with a username/password to get online (similar in "
                "spirit to old dial-up internet, hence the nickname) "
                "instead of just receiving an address over DHCP."),
        ("NAT", "Network Address Translation — lets many devices on a "
                "LAN share one public WAN IP address to reach the "
                "internet."),
        ("CGNAT", "Carrier-Grade NAT — your ISP sharing one public IP "
                "across many customers. If your WAN address looks like "
                "100.64.x.x–100.127.x.x, that's CGNAT, not a real public "
                "IP — it's why routers behind it can't normally be "
                "reached directly from the internet, and why this "
                "dashboard's WireGuard hub (see the VPN section) is used "
                "to reach them instead."),
        ("VPN", "Virtual Private Network — an encrypted tunnel that "
                "makes two networks (or a device and a network) behave "
                "as if they were directly connected, wherever they "
                "actually are."),
        ("WireGuard", "The specific, modern VPN technology this "
                "dashboard uses for its hub-and-spoke tunnel to every "
                "router."),
        ("Firewall", "Rules on the router that decide what traffic is "
                "allowed in, out, or through it."),
        ("QoS", "Quality of Service — capping or prioritizing how much "
                "bandwidth a device or network is allowed to use, so one "
                "user or app can't saturate the whole line."),
        ("Failover", "Automatically switching to a backup internet line "
                "if the primary one goes down, then switching back once "
                "it recovers."),
        ("Device Mode", "A MikroTik security feature — see the "
                "dedicated section above."),
        ("Safe mode", "This dashboard's own auto-revert safety net for "
                "risky changes — see the section above."),
        ("Hub", "This dashboard's own WireGuard server that every "
                "router dials home to."),
    ]
    if user.get("is_superadmin"):
        # Platform-internal concept — only relevant (and only ever visible)
        # to whoever manages the server itself, not every company's users.
        glossary_terms.append(
            ("Superadmin", "The platform-level account (not tied to any "
                    "one company) that manages billing, backups and "
                    "server-wide settings for every company on this "
                    "install."))
    glossary_rows = "".join(
        f'<tr><td style="white-space:nowrap;vertical-align:top"><b>{esc(term)}</b></td>'
        f'<td>{esc(defn)}</td></tr>'
        for term, defn in glossary_terms)
    glossary = _guide_section("glossary", "Glossary — what do these words mean?", (
        '<p class="muted" style="margin-top:0">Not sure what a term on one '
        'of the tabs means? Look it up here, or search for it online — '
        'these are all standard networking terms, not anything specific '
        'to this dashboard, so there\'s plenty written about each one.</p>'
        f'<table><tr><th>Term</th><th>Meaning</th></tr>{glossary_rows}</table>'))

    inner = (f'<div class="wrap"><h1>Guide</h1>'
             f'<p class="muted" style="margin-top:-8px">A plain-language '
             f'walkthrough of what everything on this dashboard does, and a '
             f'glossary of the networking terms it uses.</p>'
             f'{toc}{overview}{dashboard}{devices}{provision}{tabs}{vpn}'
             f'{safety}{devicemode}{billing}{activity}{linemon}{alerts}'
             f'{twofa}{tips}'
             f'{glossary}</div>')
    return _page("Guide", _header(user, "/guide") + inner)


def _sa_tile(value, label: str, color: str) -> str:
    return (f'<div style="background:var(--surface);border-radius:10px;padding:12px 16px;'
            f'box-shadow:var(--shadow);border-top:3px solid {color}">'
            f'<div style="font-size:26px;font-weight:700;color:{color}">{value}</div>'
            f'<div style="font-size:11px;color:var(--text-faint);text-transform:uppercase;'
            f'letter-spacing:.04em;margin-top:4px">{label}</div>'
            f'</div>')
