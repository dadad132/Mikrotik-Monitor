"""Forgotten-password reset: a link is emailed, used once, then gone.

The form always gives the same answer whether the address is on an account
or not. The raw token is only in the email (the store keeps a hash). Tests
replace the send function, so no real mail is ever sent.

Run:  .venv/bin/python tests/forgot_password_test.py
"""
from __future__ import annotations

import http.cookiejar
import json
import os
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import auth as A
from mikromon import totp
from mikromon import web
from mikromon.auth import AuthError, AuthStore
from mikromon.config import DEFAULT_THRESHOLDS, SmtpConfig
from mikromon.metrics import MetricsStore

FAILS = []


def check(name, ok):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILS.append(name)


tmp = tempfile.mkdtemp()

print("The store")

st = AuthStore(os.path.join(tmp, "store.db"))
st.signup("owner@acme.test", "secret123", "Acme")
T = 1_800_000_000.0

token, user = st.start_password_reset("owner@acme.test", now=T)
check("a known address gets a long token and the user",
      token is not None and user is not None
      and user["email"] == "owner@acme.test" and len(token) >= 32)

row = st.db.execute(
    "SELECT token_hash, email FROM password_reset_tokens").fetchone()
check("the raw token is kept only as a hash, and is not in the table",
      row is not None and token not in row[0] and token not in row[1]
      and row[0] == st._reset_token_hash(token))

none_tok, none_user = st.start_password_reset("nobody@missing.test", now=T)
check("an unknown address returns nothing (the page will still say the same)",
      none_tok is None and none_user is None)
check("...and no token is stored for it",
      st.db.execute("SELECT COUNT(*) FROM password_reset_tokens").fetchone()[0]
      == 1)

user_tok, user_as = st.start_password_reset("owner", now=T)
check("a legacy username is not accepted as the email",
      user_tok is None and user_as is None)

# A second request replaces the first token for the same account.
token2, _ = st.start_password_reset("owner@acme.test", now=T + 10)
check("a new request replaces the earlier token",
      st.pending_password_reset(token, now=T + 10) is None
      and st.pending_password_reset(token2, now=T + 10) is not None)

try:
    st.reset_password_with_token(token2, "newpass", now=T + 10 + A.RESET_TTL + 1)
    expired = False
except AuthError as exc:
    expired = "expired" in str(exc).lower()
check("a token expires after 60 minutes", expired
      and st.verify("owner@acme.test", "secret123") is not None)

token3, _ = st.start_password_reset("owner@acme.test", now=T + 20)
try:
    st.reset_password_with_token(token3, "abc", now=T + 21)
    short_ok = True
except AuthError as exc:
    short_ok = False
    short_msg = str(exc)
check("a password shorter than 6 characters is refused",
      not short_ok and "6" in short_msg)
check("...and the token is still usable after that typo",
      st.pending_password_reset(token3, now=T + 21) is not None)

ident = st.reset_password_with_token(token3, "newpass", now=T + 22)
check("the right token sets the new password",
      ident == "owner@acme.test"
      and st.verify("owner@acme.test", "newpass") is not None)
check("...the old password no longer works",
      st.verify("owner@acme.test", "secret123") is None)
check("...and the token cannot be used again",
      st.pending_password_reset(token3, now=T + 23) is None)
try:
    st.reset_password_with_token(token3, "another", now=T + 23)
    reused = True
except AuthError:
    reused = False
check("...including through reset_password_with_token", not reused)

try:
    st.reset_password_with_token("not-a-real-token", "newpass", now=T + 24)
    garbage = True
except AuthError as exc:
    garbage = False
    garbage_msg = str(exc)
check("a garbage token is refused without saying whether the account exists",
      not garbage and "expired" in garbage_msg.lower()
      and "account" not in garbage_msg.lower())

# Rate limit: 5 mails an hour to one address (the first two already sent
# at T and T+10; token3 was a third at T+20). Need two more, then a sixth.
T3 = T + 4000
st.set_password("owner@acme.test", "secret123")
sent_here = 0
for i in range(A.RESET_MAX_SENDS_PER_HOUR + 2):
    tok, _ = st.start_password_reset("owner@acme.test", now=T3 + i)
    if tok:
        sent_here += 1
check(f"one address gets at most {A.RESET_MAX_SENDS_PER_HOUR} reset mails "
      f"an hour", sent_here == A.RESET_MAX_SENDS_PER_HOUR)
later, _ = st.start_password_reset("owner@acme.test", now=T3 + 3700)
check("...and an hour later it may send again", later is not None)
st.close()

print("\nThe pages")

mdb, sfile, adb = (os.path.join(tmp, x) for x in ("m.db", "s.json", "a.db"))
MetricsStore(mdb).close()
with open(sfile, "w") as fh:
    json.dump({"devices": {}}, fh)
bdb = os.path.join(tmp, "b.db")
prep = AuthStore(adb)
prep.signup("own@beta.test", "secret123", "Beta")
prep.close()

sent = []
send_fails = []


def fake_send(smtp, to, reset_url):
    if send_fails:
        raise OSError("relay down")
    sent.append({"to": to, "url": reset_url})


web._send_password_reset = fake_send
smtp = SmtpConfig(host="smtp.test", from_addr="noreply@platform.test")
sessions = web.SessionManager()
srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
    mdb, sfile, AuthStore(adb), sessions, secure_cookies=False,
    defaults=dict(DEFAULT_THRESHOLDS), billing_cfg={"db": bdb},
    smtp_cfg=smtp))
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def opener(follow=True):
    jar = urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
    return (urllib.request.build_opener(jar) if follow
            else urllib.request.build_opener(jar, _NoRedirect))


def req(op, path, data=None):
    body = urllib.parse.urlencode(data).encode() if data else None
    try:
        r = op.open(urllib.request.Request(BASE + path, data=body), timeout=15)
        return (getattr(r, "status", r.code), r.read().decode("utf-8", "replace"),
                r.geturl(), r.headers)
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location", "")
        return (e.code, e.read().decode("utf-8", "replace"), loc, e.headers)


KNOWN = "If an account exists for that address"

try:
    _, login_page, _, _ = req(opener(), "/login")
    check("the sign-in page has a Forgot password? link to /forgot",
          'href="/forgot"' in login_page and "Forgot password?" in login_page)

    _, form_page, _, _ = req(opener(), "/forgot")
    check("GET /forgot shows a form asking for the email",
          'action="/forgot"' in form_page and 'name="email"' in form_page
          and "Back to sign in" in form_page)

    n = len(sent)
    _, unknown_page, _, _ = req(opener(), "/forgot",
                                {"email": "nobody@missing.test"})
    check("an unknown address gets the generic confirmation and no mail",
          KNOWN in unknown_page and len(sent) == n
          and "no such" not in unknown_page.lower()
          and "not found" not in unknown_page.lower())

    _, known_page, _, _ = req(opener(), "/forgot",
                              {"email": "own@beta.test"})
    check("a known address gets the same wording and one mail",
          KNOWN in known_page and unknown_page == known_page
          and len(sent) == n + 1 and sent[-1]["to"] == "own@beta.test")
    check("...the mail has a reset link containing the token",
          "/forgot/reset?t=" in sent[-1]["url"])
    token = urllib.parse.parse_qs(
        urllib.parse.urlparse(sent[-1]["url"]).query)["t"][0]
    check("...and the token itself is not on the confirmation page",
          token not in known_page)

    store = AuthStore(adb)
    rows = store.db.execute(
        "SELECT token_hash FROM password_reset_tokens").fetchall()
    check("the raw token is not stored in the database",
          rows and token not in rows[0][0] and "secret123" not in rows[0][0])
    store.close()

    _, reset_page, _, hdrs = req(opener(), f"/forgot/reset?t={token}")
    check("the reset page asks for a new password and a confirmation",
          "Set a new password" in reset_page and 'name="password"' in reset_page
          and 'name="confirm"' in reset_page)
    check("...and is kept out of caches and other sites' Referer",
          hdrs.get("Referrer-Policy") == "no-referrer"
          and hdrs.get("Cache-Control") == "no-store")

    _, page, url, _ = req(opener(), "/forgot/reset",
                          {"t": token, "password": "newpass",
                           "confirm": "mismatch"})
    check("mismatched passwords stay on the form and say so",
          "do not match" in page and "Set a new password" in page)
    store = AuthStore(adb)
    check("...and the token is still valid",
          store.pending_password_reset(token) is not None)
    store.close()

    _, page, url, _ = req(opener(), "/forgot/reset",
                          {"t": token, "password": "abc", "confirm": "abc"})
    check("a short password is refused and the token remains",
          "6" in page)
    store = AuthStore(adb)
    check("...still usable after the short password",
          store.pending_password_reset(token) is not None)
    store.close()

    # Sign in first so we can see the session is dropped after the reset.
    o_sess = opener()
    _, page, url, _ = req(o_sess, "/login",
                          {"email": "own@beta.test", "password": "secret123"})
    check("signing in with the old password works before the reset",
          url.endswith("/dashboard") or "Dashboard" in page or "Sign out" in page
          or "/dashboard" in url)

    _, page, url, _ = req(opener(follow=False), "/forgot/reset",
                          {"t": token, "password": "newpass",
                           "confirm": "newpass"})
    loc = url if url else ""
    check("a valid reset redirects to sign in with a success notice",
          "/login?reset=1" in loc or "/login?reset=1" in page)
    _, signed, _, _ = req(opener(), "/login?reset=1")
    check("...the sign-in page says the password was updated",
          "updated" in signed.lower() or "new one" in signed.lower())

    store = AuthStore(adb)
    check("the new password works, the old one does not",
          store.verify("own@beta.test", "newpass") is not None
          and store.verify("own@beta.test", "secret123") is None)
    check("...and the used token is gone",
          store.pending_password_reset(token) is None)
    store.close()

    _, dash, dash_url, _ = req(o_sess, "/dashboard")
    check("existing sessions are signed out after the reset",
          "Sign in" in dash or dash_url.endswith("/login")
          or "/login" in dash_url)

    _, page, url, _ = req(opener(), "/forgot/reset",
                          {"t": token, "password": "thirdpw",
                           "confirm": "thirdpw"})
    check("the used token cannot set a second password",
          "expired" in page.lower() or "not valid" in page.lower()
          or "Ask for a new" in page)
    store = AuthStore(adb)
    check("...the password is still the one just set",
          store.verify("own@beta.test", "newpass") is not None
          and store.verify("own@beta.test", "thirdpw") is None)
    store.close()

    _, page, _, _ = req(opener(), "/forgot/reset?t=nonsense")
    check("a garbage link shows the expired page, not whether an account exists",
          "expired" in page.lower() or "Ask for a new" in page
          or "not valid" in page.lower())
    check("...without naming any account",
          "own@beta.test" not in page and "no such" not in page.lower())

    # Expiry over HTTP: issue a token and age it in the store.
    n = len(sent)
    req(opener(), "/forgot", {"email": "own@beta.test"})
    exp_token = urllib.parse.parse_qs(
        urllib.parse.urlparse(sent[-1]["url"]).query)["t"][0]
    store = AuthStore(adb)
    store.db.execute(
        "UPDATE password_reset_tokens SET expires=expires-?",
        (A.RESET_TTL + 60,))
    store.db.commit()
    store.close()
    _, page, _, _ = req(opener(), f"/forgot/reset?t={exp_token}")
    check("an expired link is refused on the page",
          "expired" in page.lower() or "Ask for a new" in page
          or "not valid" in page.lower())

    # Rate limit through the form: six requests in an hour, only five mails.
    # The account already received some in this test; use a fresh address.
    store = AuthStore(adb)
    store.signup("rate@beta.test", "secret123", "Rate")
    store.close()
    start = len(sent)
    pages = []
    for i in range(A.RESET_MAX_SENDS_PER_HOUR + 2):
        _, page, _, _ = req(opener(), "/forgot", {"email": "rate@beta.test"})
        pages.append(page)
    check(f"a sixth reset mail to the same address in an hour is not sent",
          len(sent) == start + A.RESET_MAX_SENDS_PER_HOUR)
    check("...and every request still gets the generic confirmation",
          all(KNOWN in p for p in pages))

    # Two-factor stays on after a reset: the next login asks for the code.
    store = AuthStore(adb)
    store.signup("2fa@beta.test", "secret123", "TwoFa")
    secret = store.totp_begin("2fa@beta.test")
    code = totp.code_at(secret, int(time.time() // totp.PERIOD))
    codes = store.totp_confirm("2fa@beta.test", code)
    check("two-factor can be turned on for the reset test account",
          bool(codes) and store.get_user("2fa@beta.test")["totp_on"])
    store.close()
    req(opener(), "/forgot", {"email": "2fa@beta.test"})
    t2 = urllib.parse.parse_qs(
        urllib.parse.urlparse(sent[-1]["url"]).query)["t"][0]
    req(opener(), "/forgot/reset",
        {"t": t2, "password": "newerpw", "confirm": "newerpw"})
    o2 = opener(follow=False)
    code_st, page, url, hdrs = req(o2, "/login",
                                   {"email": "2fa@beta.test",
                                    "password": "newerpw"})
    # 200 with the 2FA form, no session jump to the dashboard.
    check("after a reset, a 2FA account still has to enter the phone code",
          "Enter your code" in page or "6-digit" in page
          or 'action="/login/2fa"' in page)
    check("...and is not signed in past two-factor",
          ('action="/login/2fa"' in page or "Enter your code" in page)
          and "/dashboard" not in (url or ""))

    send_fails.append(1)
    n = len(sent)
    store = AuthStore(adb)
    store.signup("fail@beta.test", "secret123", "Fail")
    store.close()
    _, page, _, _ = req(opener(), "/forgot", {"email": "fail@beta.test"})
    store = AuthStore(adb)
    waiting = store.db.execute(
        "SELECT COUNT(*) FROM password_reset_tokens").fetchone()[0]
    # There may be leftover expired/other tokens; none should be for fail@.
    fail_waiting = store.db.execute(
        "SELECT COUNT(*) FROM password_reset_tokens WHERE email=?",
        ("fail@beta.test",)).fetchone()[0]
    store.close()
    check("if the mail cannot be sent, the form says so and no token is left",
          "could not send email" in page.lower() or "try again later" in page.lower())
    check("...and no mail was recorded, and the token was dropped",
          len(sent) == n and fail_waiting == 0)
    send_fails.clear()
finally:
    srv.shutdown()
    srv.server_close()

# No mail server: reset is paused, without revealing accounts.
srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
    mdb, sfile, AuthStore(adb), web.SessionManager(), secure_cookies=False,
    defaults=dict(DEFAULT_THRESHOLDS), billing_cfg={"db": bdb}))
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    n = len(sent)
    _, page, _, _ = req(opener(), "/forgot", {"email": "own@beta.test"})
    check("with no mail server, reset is paused rather than claiming a mail "
          "was sent",
          "paused" in page.lower() or "cannot send" in page.lower())
    check("...and no mail goes out", len(sent) == n)
finally:
    srv.shutdown()
    srv.server_close()

subject, text, html = web._password_reset_email(
    "https://example.test/forgot/reset?t=abc")
check("the email's subject names a password reset, for a phone notification",
      "reset" in subject.lower() and "password" in subject.lower())
check("...and the email says what to do if it was not you",
      "ignore this email" in text.lower() and "stays the same" in text
      and "abc" in html and "abc" in text)

print()
if FAILS:
    print(f"FAILED: {len(FAILS)}: {', '.join(FAILS)}")
    sys.exit(1)
print("ALL FORGOT-PASSWORD TESTS PASSED")
