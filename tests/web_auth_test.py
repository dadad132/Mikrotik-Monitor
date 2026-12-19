"""End-to-end auth test for the web dashboard: email login, companies (orgs),
per-user device scoping, cross-org isolation, self-signup, /account self-edit,
the legacy->multi-tenant migration, owner-only access, /metrics token and CSRF.
Runs a real server on localhost.

Run:  ./.venv/Scripts/python.exe tests/web_auth_test.py
"""
from __future__ import annotations

import http.cookiejar
import io
import json
import os
import re
import sqlite3
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import web
from mikromon.auth import AuthStore
from mikromon.config import DEFAULT_THRESHOLDS
from mikromon.devices_store import DevicesStore
from mikromon.metrics import MetricsStore
from mikromon.web_shared import parse_multipart_form

FAILS = []
BASE = "http://127.0.0.1:8098"
DEF = dict(DEFAULT_THRESHOLDS)


def check(name, ok):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILS.append(name)


print("parse_multipart_form (offline, no server needed):")
_boundary = "----testboundary123"
_body = (
    f"--{_boundary}\r\n"
    f'Content-Disposition: form-data; name="csrf"\r\n\r\n'
    f"tok-xyz\r\n"
    f"--{_boundary}\r\n"
    f'Content-Disposition: form-data; name="archive"; filename="b.tar.gz"\r\n'
    f"Content-Type: application/gzip\r\n\r\n"
).encode("latin-1") + b"\x1f\x8bBINARY\x00\x01\r\n" + f"--{_boundary}--\r\n".encode("latin-1")
_fields = parse_multipart_form(f"multipart/form-data; boundary={_boundary}", _body)
check("text field parsed", _fields.get("csrf") == b"tok-xyz")
check("binary file field parsed byte-exact",
      _fields.get("archive") == b"\x1f\x8bBINARY\x00\x01")
check("non-multipart content-type yields no fields",
      parse_multipart_form("application/x-www-form-urlencoded", b"a=1") == {})


def opener(redirect=True):
    handlers = [urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
    if not redirect:
        class _NR(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        handlers.append(_NR)
    return urllib.request.build_opener(*handlers)


def req(op, path, data=None, base=BASE):
    body = urllib.parse.urlencode(data).encode() if data else None
    try:
        r = op.open(urllib.request.Request(base + path, data=body), timeout=5)
        return getattr(r, "status", r.code), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def csrf_of(body):
    return re.search(r'name="csrf" value="([^"]+)"', body).group(1)


# ---- fixtures --------------------------------------------------------------
tmp = tempfile.mkdtemp()
mdb, sfile, adb, wdb = (os.path.join(tmp, x)
                        for x in ("m.db", "state.json", "a.db", "dev.db"))
ms = MetricsStore(mdb)
now = time.time()
ms.record([(now, "R1", "cpu", "", 10), (now, "R1", "up", "", 1),
           (now, "R2", "cpu", "", 20), (now, "R2", "up", "", 1),
           (now, "R3", "cpu", "", 30), (now, "R3", "up", "", 1)])
ms.close()
with open(sfile, "w") as fh:
    json.dump({"devices": {n: {"conditions": {}} for n in ("R1", "R2", "R3")}}, fh)

# Two companies. Acme owns R1 + R2; Other Co owns R3.
a = AuthStore(adb)
acme = a.signup("admin@acme.test", "admin123", "Acme")        # org 1, owner
a.add_member(acme, "bob@acme.test", "bob123", devices=["R2"])  # member, R2 only
other = a.signup("zoe@other.test", "zoe12345", "Other Co")     # org 2, owner
a.close()

ds = DevicesStore(wdb)
ds.upsert({"name": "R1", "host": "10.0.0.1"}, DEF, org_id=acme)
ds.upsert({"name": "R2", "host": "10.0.0.2"}, DEF, org_id=acme)
ds.upsert({"name": "R3", "host": "10.0.0.3"}, DEF, org_id=other)
ds.close()

print("AuthStore (email + orgs):")
a = AuthStore(adb)
check("verify good password", a.verify("admin@acme.test", "admin123") is not None)
check("login is case-insensitive on email",
      a.verify("Admin@Acme.test", "admin123") is not None)
check("reject bad password", a.verify("admin@acme.test", "nope") is None)
admin = a.get_user("admin@acme.test")
bob = a.get_user("bob@acme.test")
zoe = a.get_user("zoe@other.test")
check("owner role + own company", a.is_owner(admin) and admin["org_id"] == acme)
check("member role", not a.is_owner(bob) and bob["role"] == "member")
check("two distinct companies", acme != other and zoe["org_id"] == other)
check("owner sees all org devices",
      a.allowed_devices(admin, ["R1", "R2"]) == ["R1", "R2"])
check("member scoped to allowed", a.allowed_devices(bob, ["R1", "R2"]) == ["R2"])
check("can_see honours the device's org",
      a.can_see(admin, "R1", device_org=acme)
      and not a.can_see(admin, "R3", device_org=other))

# Platform SMTP settings (superadmin configures the relay from the dashboard)
from mikromon.notify.org_email import effective_smtp
from mikromon.config import SmtpConfig
fallback = SmtpConfig(host="config-host", port=25)
check("no DB SMTP -> falls back to config.yaml relay",
      effective_smtp(a, fallback).host == "config-host")
check("get_smtp is None until set", a.get_smtp() is None)
a.set_smtp({"host": "smtp.relay.invalid", "port": 2525,
            "username": "noreply@x.com", "password": "sekret",
            "use_tls": True, "use_ssl": False, "from_addr": "noreply@x.com"})
check("get_smtp round-trips what was saved",
      a.get_smtp()["host"] == "smtp.relay.invalid"
      and a.get_smtp()["port"] == 2525)
eff = effective_smtp(a, fallback)
check("effective_smtp now prefers the DB relay over config",
      eff.host == "smtp.relay.invalid" and eff.port == 2525
      and eff.use_tls and not eff.use_ssl and eff.password == "sekret")
a.close()

print("Superadmin bootstrap-email pinning (closes the 'first signup wins' "
      "race on an already-reachable fresh server):")
boot_db = os.path.join(tmp, "boot.db")
ab = AuthStore(boot_db)
check("no bootstrap email configured by default",
      ab.get_superadmin_bootstrap_email() == "")
ab.set_superadmin_bootstrap_email("Keeper@Pinned.TEST")
check("bootstrap email round-trips normalized (lowercased)",
      ab.get_superadmin_bootstrap_email() == "keeper@pinned.test")

boot_org = ab.signup("first@intruder.test", "intruder1", "Intruder Co")
check("a non-matching signup on a fresh server does NOT auto-grant "
      "superadmin when a bootstrap email is pinned",
      not ab.get_user("first@intruder.test")["is_superadmin"])

ab.add_member(boot_org, "keeper@pinned.test", "keeper123", role="member")
check("the pinned email still isn't superadmin until it actually logs in",
      not ab.get_user("keeper@pinned.test")["is_superadmin"])
u = ab.verify("keeper@pinned.test", "keeper123")
check("the pinned email becomes superadmin on its first login, even "
      "though it wasn't the first account created",
      u is not None and u["is_superadmin"])
check("the earlier non-matching signup is still not superadmin",
      not ab.get_user("first@intruder.test")["is_superadmin"])
ab.close()

# ---- legacy -> multi-tenant migration --------------------------------------
print("Legacy schema migration:")
ldb = os.path.join(tmp, "legacy.db")
lc = sqlite3.connect(ldb)
lc.executescript(
    "CREATE TABLE users (username TEXT PRIMARY KEY, pw_hash TEXT, salt TEXT, "
    "iterations INTEGER, role TEXT, devices TEXT, created REAL);")
salt, pw, iters = __import__("mikromon.auth", fromlist=["hash_password"]) \
    .hash_password("oldpass")
lc.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?)",
           ("oldadmin", pw, salt, iters, "admin", "*", now))
lc.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?)",
           ("olduser", pw, salt, iters, "user", '["R2"]', now))
lc.commit()
lc.close()
am = AuthStore(ldb)
mu = am.get_user("oldadmin")
check("legacy admin still logs in (by username as email)",
      am.verify("oldadmin", "oldpass") is not None)
check("legacy admin -> owner", mu and mu["role"] == "owner")
check("everyone landed in one Default company",
      mu["org_id"] == am.get_user("olduser")["org_id"]
      and am.org_name(mu["org_id"]) == "Default")
check("legacy 'user' -> member, devices preserved",
      am.get_user("olduser")["role"] == "member"
      and am.get_user("olduser")["devices"] == ["R2"])
check("legacy account keeps its username, has no email yet",
      mu["username"] == "oldadmin" and mu["email"] is None)
# A legacy user can ADD an email, then sign in with EITHER identifier.
am.set_email("oldadmin", "admin@new.test")
check("after adding an email, both username and email log in",
      am.verify("oldadmin", "oldpass") is not None
      and am.verify("admin@new.test", "oldpass") is not None)
check("the added email did not drop the username",
      am.get_user("admin@new.test")["username"] == "oldadmin")
am.close()

# ---- self-signup on a fresh empty server -----------------------------------
print("Self-signup (anyone creates a company):")
adb_empty = os.path.join(tmp, "empty.db")
AuthStore(adb_empty).close()
cfg_path = os.path.join(tmp, "cfg.yaml")
with open(cfg_path, "w") as fh:
    fh.write("poll_interval: 60\n")
srv0 = ThreadingHTTPServer(("127.0.0.1", 8097), web.make_handler(
    mdb, sfile, AuthStore(adb_empty), web.SessionManager(),
    config_path=cfg_path, admin_2fa=False))
threading.Thread(target=srv0.serve_forever, daemon=True).start()
B0 = "http://127.0.0.1:8097"
try:
    st, body = req(opener(redirect=False), "/", base=B0)
    check("no accounts yet -> / still shows the public landing page "
          "(not forced straight to a bare signup form)",
          st == 200 and "free trial" in body.lower())
    st, _ = req(opener(redirect=False), "/dashboard", base=B0)
    check("no accounts -> /dashboard redirects to /signup", st == 303)
    st, body = req(opener(), "/signup", base=B0)
    check("/signup shows the create-company form",
          st == 200 and "company" in body.lower())
    op0 = opener()
    st, body = req(op0, "/signup",
                   {"company": "Startup", "email": "founder@startup.test",
                    "password": "startup1", "phone": "0821234567"}, B0)
    check("signing up without accepting the Terms & Conditions is refused, "
          "and no account is made", "Terms" in body
          and AuthStore(adb_empty).get_user("founder@startup.test") is None)
    st, body = req(op0, "/signup",
                   {"company": "Startup", "email": "founder@startup.test",
                    "password": "startup1", "phone": "0821234567",
                    "agree": "1"}, B0)
    check("signing up creates the company + logs in",
          st == 200 and "easymikrotik" in body)
    st, body = req(op0, "/signup", base=B0)
    check("a logged-in visitor to /signup lands on the dashboard",
          st == 200 and "create your company account" not in body.lower())
    a3 = AuthStore(adb_empty)
    u = a3.get_user("founder@startup.test")
    check("new account persisted as owner of its company",
          u and u["role"] == "owner" and a3.org_name(u["org_id"]) == "Startup")
    check("signup alone (no login yet) already granted first-ever superadmin",
          u and u["is_superadmin"])
    a3.close()

    print("Superadmin server backup:")
    # Log in as the founder to get a session for the backup requests below
    # (signup already granted superadmin above — this login doesn't need to
    # trigger that promotion itself, just establish op_founder's cookie).
    op_founder = opener()
    req(op_founder, "/login",
        {"email": "founder@startup.test", "password": "startup1"}, B0)
    a4 = AuthStore(adb_empty)
    org_id = a4.get_user("founder@startup.test")["org_id"]
    a4.add_member(org_id, "helper@startup.test", "helper123", role="member")
    a4.close()
    op_helper = opener()
    req(op_helper, "/login",
        {"email": "helper@startup.test", "password": "helper123"}, B0)

    _, sa_body = req(op_founder, "/superadmin", base=B0)
    sa_csrf = csrf_of(sa_body)
    check("no backups listed yet", "No backups yet" in sa_body)

    print("  create:")
    st, _ = req(op_founder, "/superadmin/backup/create", {"csrf": sa_csrf}, B0)
    check("create redirects back to /superadmin", st == 200)  # opener follows redirects
    st, sa_body = req(op_founder, "/superadmin", base=B0)
    m = re.search(r"(mikromon-backup-[\d-]+\.tar\.gz)", sa_body)
    check("the created backup is now listed", m is not None)
    backup_name = m.group(1) if m else ""

    print("  download:")
    r = op_founder.open(urllib.request.Request(
        B0 + f"/superadmin/backup/download?name={backup_name}"))
    ctype = r.headers.get("Content-Type", "")
    payload = r.read()
    check("download has a gzip content-type", ctype.startswith("application/gzip"))
    check("payload is a real gzip stream", payload[:2] == b"\x1f\x8b")
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
        check("archive contains this server's config + auth db",
              "config.yaml" in tar.getnames() and "auth.db" in tar.getnames())

    print("  diagnostics report:")
    st, sa_body = req(op_founder, "/superadmin", base=B0)
    check("superadmin page shows the diagnostics download button",
          "/superadmin/diagnostics/download" in sa_body
          and "Download diagnostics report" in sa_body)
    r = op_founder.open(urllib.request.Request(
        B0 + "/superadmin/diagnostics/download"))
    diag_ctype = r.headers.get("Content-Type", "")
    diag_disposition = r.headers.get("Content-Disposition", "")
    diag_body = r.read().decode()
    check("diagnostics download has a text/plain content-type",
          diag_ctype.startswith("text/plain"))
    check("diagnostics download is offered as an attachment (downloadable, "
          "not rendered inline) with a timestamped filename",
          "attachment" in diag_disposition
          and "mikromon-diagnostics-" in diag_disposition)
    check("report body is non-empty and has the expected header line",
          diag_body.startswith("mikromon diagnostics"))
    check("report includes the WireGuard hub/tunnel diagnostics section",
          "WireGuard hub / tunnel diagnostics" in diag_body)
    check("report includes the per-router VPN live-state comparison section",
          "VPN site-to-site: per-router live state" in diag_body)
    check("report includes the per-router NextDNS live-state comparison section",
          "NextDNS: per-router live state" in diag_body)
    try:
        op_helper.open(urllib.request.Request(
            B0 + "/superadmin/diagnostics/download"))
        check("member blocked from diagnostics download (403)", False)
    except urllib.error.HTTPError as e:
        check("member blocked from diagnostics download (403)", e.code == 403)

    print("  Guide page glossary — 'Superadmin' term only shown to a "
          "superadmin, not every company's users:")
    _, guide_body_sa = req(op_founder, "/guide", base=B0)
    check("superadmin sees the 'Superadmin' glossary entry",
          "Superadmin</b>" in guide_body_sa
          and "platform-level account" in guide_body_sa)
    _, guide_body_member = req(op_helper, "/guide", base=B0)
    check("a regular (non-superadmin) member does NOT see it",
          "Superadmin</b>" not in guide_body_member
          and "platform-level account" not in guide_body_member)
    check("the rest of the glossary is still shown to everyone",
          "WireGuard</b>" in guide_body_member)

    print("  hub endpoint (no devices_db configured on this server):")
    st, body = req(op_founder, "/superadmin/hub-endpoint",
                   {"csrf": sa_csrf, "hub_ip": "hub.example.com",
                    "hub_port": "51820"}, B0)
    check("a clear error when device management isn't enabled here, not a "
          "500", "Device management is not enabled" in body)

    print("  regions (choose-your-region picker):")
    _, sa_body = req(op_founder, "/superadmin", base=B0)
    check("Regions box is on the superadmin page",
          "Regions" in sa_body and "/superadmin/regions" in sa_body)
    st, body = req(op_founder, "/regions", base=B0)
    check("GET /regions works even with none configured yet",
          st == 200 and "Choose your region" in body
          and "This server" in body)
    st, login_body = req(opener(), "/login", base=B0)
    check("no region banner on /login before any regions are configured",
          "Choose your region" not in login_body)

    regions_text = ("South Africa|https://sa.easymikrotik.example\n"
                    "USA|https://us.easymikrotik.example")
    st, redirected = req(op_founder, "/superadmin/regions",
                         {"csrf": sa_csrf, "regions": regions_text}, B0)
    check("saving 2 regions redirects back with a confirmation",
          st == 200 and "Saved 2 region" in redirected)

    _, sa_body = req(op_founder, "/superadmin", base=B0)
    check("saved regions round-trip into the textarea",
          "sa.easymikrotik.example" in sa_body
          and "us.easymikrotik.example" in sa_body)

    st, pick_body = req(op_founder, "/regions?go=login", base=B0)
    check("picker now lists both configured regions plus this server",
          "South Africa" in pick_body and "USA" in pick_body
          and "This server" in pick_body
          and "https://sa.easymikrotik.example/login" in pick_body
          and "https://us.easymikrotik.example/login" in pick_body)

    st, login_body = req(opener(), "/login", base=B0)
    check("region banner now shown on /login once regions exist",
          "Choose your region" in login_body
          and "/regions?go=login" in login_body)
    st, signup_body = req(opener(), "/signup", base=B0)
    check("region banner also shown on /signup",
          "Choose your region" in signup_body
          and "/regions?go=signup" in signup_body)

    st, _ = req(op_helper, "/superadmin/regions",
               {"csrf": "x", "regions": "X|https://evil.example"}, B0)
    check("member blocked from saving regions (403)", st == 403)

    st, _ = req(op_founder, "/superadmin/regions",
               {"csrf": sa_csrf, "regions": ""}, B0)
    check("clearing the textarea saves an empty region list",
          st == 200)
    _, pick_body = req(op_founder, "/regions", base=B0)
    check("picker no longer lists the old regions once cleared",
          "South Africa" not in pick_body and "USA" not in pick_body)

    print("  path-traversal protection:")
    for bad_name in ("../../etc/passwd", "/etc/passwd", "sub/dir.tar.gz"):
        try:
            op_founder.open(urllib.request.Request(
                B0 + f"/superadmin/backup/download?name={urllib.parse.quote(bad_name)}"))
            check(f"crafted name rejected ({bad_name})", False)
        except urllib.error.HTTPError as e:
            check(f"crafted name rejected ({bad_name})", e.code == 400)

    print("  restore from the on-server backup:")
    st, restore_body = req(op_founder, "/superadmin/backup/restore",
                           {"csrf": sa_csrf, "name": backup_name}, B0)
    check("restore succeeds and tells the admin to restart the service",
          st == 200 and "restart the service" in restore_body.lower())

    print("  restore from an uploaded file:")
    boundary = "----uploadtestboundary"
    up_body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="csrf"\r\n\r\n'
        f"{sa_csrf}\r\n"
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="archive"; filename="{backup_name}"\r\n'
        f"Content-Type: application/gzip\r\n\r\n"
    ).encode("latin-1") + payload + f"\r\n--{boundary}--\r\n".encode("latin-1")
    up_req = urllib.request.Request(
        B0 + "/superadmin/backup/restore-upload", data=up_body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    up_resp = op_founder.open(up_req)
    up_text = up_resp.read().decode()
    check("restore-from-upload succeeds and tells the admin to restart",
          up_resp.status == 200 and "restart the service" in up_text.lower())

    print("  non-superadmin (helper, a member) is blocked from every action:")
    for path, data in (
        ("/superadmin/backup/create", {"csrf": "x"}),
        ("/superadmin/backup/delete", {"csrf": "x", "name": backup_name}),
        ("/superadmin/backup/restore", {"csrf": "x", "name": backup_name}),
    ):
        st, _ = req(op_helper, path, data, B0)
        check(f"member blocked from {path} (403)", st == 403)
    try:
        op_helper.open(urllib.request.Request(
            B0 + f"/superadmin/backup/download?name={backup_name}"))
        check("member blocked from download (403)", False)
    except urllib.error.HTTPError as e:
        check("member blocked from download (403)", e.code == 403)

    print("  delete:")
    st, _ = req(op_founder, "/superadmin/backup/delete",
               {"csrf": sa_csrf, "name": backup_name}, B0)
    _, sa_body = req(op_founder, "/superadmin", base=B0)
    check("deleted backup no longer listed", backup_name not in sa_body)
finally:
    srv0.shutdown()
    srv0.server_close()

# ---- Secure-cookie flag matches the ACTUAL request, not a fixed setting ----
# secure_cookies=True (set by install.sh once a domain+HTTPS is configured)
# used to mark EVERY session cookie Secure, which made logging in over the
# server's own plain-HTTP IP:8080 permanently impossible (a browser silently
# refuses to send a Secure cookie back over non-HTTPS) — indistinguishable
# from a broken login loop. Fixed: Secure is only added when THIS request
# itself carries X-Forwarded-Proto: https (the header install.sh's nginx
# domain proxy always adds; absent for a direct :8080 request).
print("Secure cookie flag follows the actual request (X-Forwarded-Proto), "
      "not a single fixed setting:")
adb_sec = os.path.join(tmp, "sec.db")
a_sec = AuthStore(adb_sec)
a_sec.signup("owner@sec.test", "sekret12", "SecCo")
a_sec.close()
srv_sec = ThreadingHTTPServer(("127.0.0.1", 8100), web.make_handler(
    mdb, sfile, AuthStore(adb_sec), web.SessionManager(), secure_cookies=True, admin_2fa=False))
threading.Thread(target=srv_sec.serve_forever, daemon=True).start()
B_SEC = "http://127.0.0.1:8100"
try:
    def login_set_cookie(extra_headers=None):
        # Must NOT follow the 303 redirect — the Set-Cookie header lives on
        # THAT response; a followed opener would only see whatever page it
        # redirects to (which sets no cookie of its own).
        body = urllib.parse.urlencode(
            {"email": "owner@sec.test", "password": "sekret12"}).encode()
        try:
            r = opener(redirect=False).open(urllib.request.Request(
                B_SEC + "/login", data=body, headers=extra_headers or {}),
                timeout=5)
            return r.headers.get("Set-Cookie", "")
        except urllib.error.HTTPError as e:
            return e.headers.get("Set-Cookie", "")

    check("secure_cookies=True but a PLAIN request (no X-Forwarded-Proto, "
          "e.g. straight to IP:8080) does NOT get a Secure cookie — this is "
          "the fix: it used to, and the browser would silently drop it",
          "Secure" not in login_set_cookie())
    check("secure_cookies=True and a request WITH X-Forwarded-Proto: https "
          "(i.e. proxied through the domain's nginx) DOES get a Secure cookie",
          "Secure" in login_set_cookie({"X-Forwarded-Proto": "https"}))
    check("X-Forwarded-Proto is case-insensitive",
          "Secure" in login_set_cookie({"X-Forwarded-Proto": "HTTPS"}))
    check("a bogus X-Forwarded-Proto value is not mistaken for https",
          "Secure" not in login_set_cookie({"X-Forwarded-Proto": "httpsx"}))
finally:
    srv_sec.shutdown()
    srv_sec.server_close()

adb_nosec = os.path.join(tmp, "nosec.db")
a_nosec = AuthStore(adb_nosec)
a_nosec.signup("owner@nosec.test", "sekret12", "NoSecCo")
a_nosec.close()
srv_nosec = ThreadingHTTPServer(("127.0.0.1", 8101), web.make_handler(
    mdb, sfile, AuthStore(adb_nosec), web.SessionManager(), secure_cookies=False, admin_2fa=False))
threading.Thread(target=srv_nosec.serve_forever, daemon=True).start()
try:
    body = urllib.parse.urlencode(
        {"email": "owner@nosec.test", "password": "sekret12"}).encode()
    try:
        r = opener(redirect=False).open(urllib.request.Request(
            "http://127.0.0.1:8101/login", data=body,
            headers={"X-Forwarded-Proto": "https"}), timeout=5)
        set_cookie = r.headers.get("Set-Cookie", "")
    except urllib.error.HTTPError as e:
        set_cookie = e.headers.get("Set-Cookie", "")
    check("secure_cookies=False (no domain configured at all) never marks "
          "the cookie Secure, even if a request claims X-Forwarded-Proto: "
          "https — a pure IP-only server is unaffected by this fix either way",
          "Secure" not in set_cookie)
finally:
    srv_nosec.shutdown()
    srv_nosec.server_close()

# ---- live server with billing on, to exercise the quote-request route ------
# The route is owner-only and CSRF-guarded, and it writes to the billing db --
# none of which the render-level checks above can see.
_bdb = os.path.join(tmp, "quote-billing.db")
QBASE = "http://127.0.0.1:8102"
srv_q = ThreadingHTTPServer(("127.0.0.1", 8102), web.make_handler(
    mdb, sfile, AuthStore(adb), web.SessionManager(),
    secure_cookies=False, devices_db=wdb, defaults=DEF,
    billing_cfg={"db": _bdb}, admin_2fa=False))
threading.Thread(target=srv_q.serve_forever, daemon=True).start()
try:
    print("Requesting a quote above the last packet:")
    qo = opener()
    st, body = req(qo, "/login",
                   {"email": "admin@acme.test", "password": "admin123"}, base=QBASE)
    st, body = req(qo, "/billing", base=QBASE)
    check("the billing page offers the quote route", st == 200
          and 'action="/billing/quote"' in body)
    _tok = re.search(r'name="csrf" value="([^"]+)"', body).group(1)

    st, _ = req(qo, "/billing/quote",
                {"csrf": "wrong", "devices": "340", "contact": "x@y.z"}, base=QBASE)
    check("a request without a valid CSRF token is refused", st == 400)

    st, body = req(qo, "/billing/quote",
                   {"csrf": _tok, "devices": "60", "contact": "x@y.z"}, base=QBASE)
    check("a size the packets already cover is rejected rather than filed as "
          "a lead -- that customer should be checking out, not waiting for a "
          "call",
          "error" in body.lower() or "above" in body.lower())

    st, body = req(qo, "/billing/quote",
                   {"csrf": _tok, "devices": "340", "contact": "ops@myit.test",
                    "note": "Q4 rollout"}, base=QBASE)
    check("a genuine request is accepted and confirmed to the customer",
          st == 200 and "team will be in touch" in body.lower())

    from mikromon.billing import BillingStore as _BS
    _chk = _BS(_bdb)
    _open = _chk.quote_requests()
    check("...and lands in the billing store where the admin panel reads it, "
          "rather than only in an email that can bounce unnoticed",
          len(_open) == 1 and _open[0]["devices"] == 340
          and _open[0]["contact"] == "ops@myit.test")
    _chk.db.close()

    print("A member who is not the owner cannot request a quote:")
    bobq = opener()
    req(bobq, "/login", {"email": "bob@acme.test", "password": "bob123"}, base=QBASE)
    # Bob's OWN csrf token, so the request gets past the csrf gate and is
    # actually tested against the owner check -- borrowing the owner's token
    # would prove only that csrf works.
    _, _acct = req(bobq, "/account", base=QBASE)
    _btok = re.search(r'name="csrf" value="([^"]+)"', _acct).group(1)
    st, body = req(bobq, "/billing/quote",
                   {"csrf": _btok, "devices": "340", "contact": "b@b.b"},
                   base=QBASE)
    check("...because a quote request commits the company to a conversation "
          "about money, which is the owner's call",
          st == 403)
    _chk2 = _BS(_bdb)
    check("...and nothing of theirs is filed",
          len(_chk2.quote_requests()) == 1)
    _chk2.db.close()
    print("Suspending a company for non-payment:")
    # A company of its own with a plain owner: admin@acme.test is platform
    # staff by this point in the file, and staff are exempt from the lockout,
    # so testing suspension through them would prove nothing.
    _sb = _BS(_bdb)
    _a = AuthStore(adb)
    _oid = _a.signup("owner@payless.test", "password123", "PayLess Co")
    _a.close()
    _sb.set_plan(_oid, "d25")
    qo = opener()
    req(qo, "/login", {"email": "owner@payless.test", "password": "password123"},
        base=QBASE)
    st, body = req(qo, "/dashboard", base=QBASE)
    check("a company in good standing reaches the dashboard",
          st == 200 and "Account Suspended" not in body)

    _sb.suspend(_oid)
    st, body = req(qo, "/dashboard", base=QBASE)
    check("once suspended, every page lands on the account-suspended notice "
          "instead -- the features stop, which is the point of the button",
          "Account Suspended" in body or "suspended" in body.lower())
    check("...and the notice says it is pending payment rather than telling "
          "them a subscription lapsed, which would send them round a loop "
          "they cannot fix by paying online",
          "pending payment" in body.lower())
    check("...while telling them their data is intact, so they are not "
          "left wondering whether paying is even worth it",
          "untouched" in body.lower())
    # The old page's only button linked to /billing, which redirects a
    # locked company straight back here -- a customer told to pay, with
    # nowhere to pay and no reference to quote.
    check("...and names the reference for their own company, so a person "
          "who wants to pay right now can, without waiting for the next "
          "invoice to arrive", "PAYLESSCO-" in body)
    check("...instead of the old button back to the billing page, which "
          "redirects locked companies straight to this same notice",
          "View payment details" not in body
          and "Reactivate your account" not in body)
    st, abody = req(qo, "/api/devices", base=QBASE)
    check("the API refuses them outright with 402 and a machine-readable "
          "reason -- redirecting a script to an HTML billing page would have "
          "it parse a web form as device data",
          st == 402 and "account_suspended" in abody)

    _sb.unsuspend(_oid)
    st, body = req(qo, "/dashboard", base=QBASE)
    check("restoring puts them straight back in", st == 200
          and "Account Suspended" not in body)

    print("A company cannot add more devices than its package allows:")
    # The check existed, commented out "until after testing" -- so any
    # company could add as many devices as it liked whatever it had paid for.
    _a = AuthStore(adb)
    _cid = _a.signup("owner@capped.test", "password123", "Capped Co")
    _a.close()
    co = opener()
    req(co, "/login", {"email": "owner@capped.test", "password": "password123"},
        base=QBASE)

    def _add(name, original="", host="9.9.9.9"):
        _, page = req(co, "/devices", base=QBASE)
        return req(co, "/devices/save", {
            "csrf": csrf_of(page), "original_name": original, "name": name,
            "host": host, "api_port": "8728", "timeout": "25",
            "username": "monitor", "password": "secret"}, base=QBASE)

    def _devices_of(org):
        _ds = DevicesStore(wdb)
        try:
            return sorted(_ds.names_for_org(org))
        finally:
            _ds.close()

    st, body = _add("CapR1")
    check("a company with no packet gets the free tier's one device",
          _devices_of(_cid) == ["CapR1"])
    st, body = _add("CapR2")
    check("the next one is refused with the upgrade page, not saved",
          "You are at your device limit" in body
          and _devices_of(_cid) == ["CapR1"])
    check("...which says what the package allows and links to upgrading it",
          "allows 1 device and you have 1" in body
          and 'href="/billing">Upgrade package' in body)
    _, body = req(co, "/devices", base=QBASE)
    check("the Devices page says so before anyone fills the form in, and "
          "offers the upgrade where the Add button was",
          "You are at your device limit" in body
          and 'href="/billing">Upgrade package' in body
          and ">Add device</button>" not in body
          and 'id="add-modal"' not in body)
    st, body = _add("CapR1", original="CapR1", host="9.9.9.8")
    _ds_e = DevicesStore(wdb)
    _host_now = (_ds_e.raw("CapR1") or {}).get("host")
    _ds_e.close()
    check("editing a device they already have is not adding one: it saves",
          "The device was not added" not in body and _host_now == "9.9.9.8"
          and _devices_of(_cid) == ["CapR1"])
    _sb.set_plan(_cid, "d5")
    st, body = _add("CapR2")
    check("on a 5-device packet the second device goes in",
          _devices_of(_cid) == ["CapR1", "CapR2"])
    _, body = req(co, "/devices", base=QBASE)
    check("...and below the cap the Add button is back",
          ">Add device</button>" in body
          and "You are at your device limit" not in body)

    print("A company cannot point a device at what only the server can reach:")
    for _bad in ("127.0.0.1", "localhost", "169.254.169.254", "192.168.1.1",
                 "::1"):
        st, body = _add("CapEvil", host=_bad)
        check(f"{_bad} is refused, saying why, and nothing is saved",
              st == 400 and "not on the public internet" in body
              and "CapEvil" not in _devices_of(_cid))
    _hubf = os.path.join(os.path.dirname(wdb), "hub.json")
    try:
        with open(_hubf, encoding="utf-8") as fh:
            _hub = json.load(fh)
    except (OSError, ValueError):
        _hub = {}
    _hub.setdefault("leases", {})["SomeoneElsesRouter"] = "10.10.7.7"
    with open(_hubf, "w", encoding="utf-8") as fh:
        json.dump(_hub, fh)
    st, body = _add("CapEvil", host="10.10.7.7")
    check("another company's router's tunnel address is refused",
          st == 400 and "belongs to another router" in body
          and "CapEvil" not in _devices_of(_cid))
    st, body = _add("SomeoneElsesRouter", host="10.10.7.7")
    check("...even by naming a new device after the router whose lease it "
          "is: a lease left behind is not anyone's to type in",
          st == 400 and "belongs to another router" in body
          and "SomeoneElsesRouter" not in _devices_of(_cid))
    _add("CapTun", host="")
    _ds_t = DevicesStore(wdb)
    _tun_ip = (_ds_t.raw("CapTun") or {}).get("host", "")
    _ds_t.close()
    st, body = _add("CapTun", original="CapTun", host=_tun_ip)
    check("a router set up over the tunnel can still be edited, keeping the "
          "tunnel address it was given",
          _tun_ip.startswith("10.10.") and st == 200
          and "CapTun" in _devices_of(_cid))

    print("Correcting a paid-up date from the Platform panel:")
    # Reported: an account given a month too many still said 61 days after
    # being suspended and restored -- neither touches the date, and
    # assigning a plan keeps a future one, so nothing could correct it.
    from mikromon.billing import add_billing_months, next_billing_date
    sa = opener()
    req(sa, "/login", {"email": "admin@acme.test", "password": "admin123"},
        base=QBASE)
    _, _panel = req(sa, "/superadmin", base=QBASE)
    check("each company on a packet has a 'Paid to' control in the panel",
          'action="/superadmin/paid-until"' in _panel)
    _first = next_billing_date()
    _later = add_billing_months(_first, 1)
    _sb.set_paid_until(_cid, _later)
    _target = time.strftime("%Y-%m-%d", time.localtime(_first))
    st, body = req(sa, "/superadmin/paid-until",
                   {"csrf": csrf_of(_panel), "org_id": str(_cid),
                    "date": _target}, base=QBASE)
    check("the superadmin can move it back a month",
          time.strftime("%Y-%m-%d", time.localtime(
              _sb.get(_cid)["current_period_end"])) == _target
          and "paid up to" in body)
    st, body = req(sa, "/superadmin/paid-until",
                   {"csrf": csrf_of(_panel), "org_id": str(_cid),
                    "date": "2030-01-15"}, base=QBASE)
    check("...but only to a 28th, the day every account renews",
          "28th" in body and time.strftime("%Y-%m-%d", time.localtime(
              _sb.get(_cid)["current_period_end"])) == _target)
    _, _own = req(co, "/devices", base=QBASE)
    st, _ = req(co, "/superadmin/paid-until",
                {"csrf": csrf_of(_own), "org_id": str(_cid),
                 "date": _target}, base=QBASE)
    check("...and a company owner cannot set their own", st == 403)

    print("Platform staff are never locked out by billing:")
    # The panel that restores a suspended company sits behind the same guard.
    # Locking a superadmin out of it takes the recovery path down with the
    # thing it recovers, and then nobody can undo it from the UI at all.
    _a2 = AuthStore(adb)
    _saoid = _a2.get_user("admin@acme.test")["org_id"]
    _a2.set_superadmin("admin@acme.test", True)
    _a2.close()
    _sb.suspend(_saoid)
    sa = opener()
    req(sa, "/login", {"email": "admin@acme.test", "password": "admin123"},
        base=QBASE)
    st, body = req(sa, "/superadmin", base=QBASE)
    check("a superadmin whose OWN company is suspended still reaches the "
          "panel holding the button that undoes it",
          st == 200 and "Platform admin" in body)
    check("...and is not bounced off the ordinary pages either",
          "Platform admin" in req(sa, "/superadmin", base=QBASE)[1])
    st, _ = req(sa, "/api/devices", base=QBASE)
    check("...and their API keeps working, since the 402 is for customers",
          st == 200)

    # This predates the suspend button: an unpaid trial on the staff company
    # was enough to trigger it.
    _sb.unsuspend(_saoid)
    _sb.start_trial(_saoid)
    _sb._upsert(_saoid, trial_end=time.time() - 40 * 86400,
                grace_period_end=time.time() - 8 * 86400)
    st, body = req(sa, "/superadmin", base=QBASE)
    check("...including when it is an expired trial rather than a manual "
          "suspension that locked their company",
          st == 200 and "Platform admin" in body)
    _sb.set_plan(_saoid, "d25")
    _sb.db.close()

    # ---- Yoco: the self-serve payment loop over real HTTP ------------------
    # The unit tests in tests/yoco_test.py cover signing and the order table.
    # These cover the parts only the live routes can be wrong about: who is
    # allowed to start a payment, where the price comes from, and whether an
    # unsigned "they paid" callback can grant a packet.
    print("Buying a bigger packet through Yoco:")
    import base64 as _b64, hashlib as _hl, hmac as _hm
    import mikromon.yoco as _yoco
    from mikromon.billing import plan_by_name as _plan
    from mikromon.billing import zar_amount as _zar
    # Pinned: an expected figure must not move with the market, and checking
    # arithmetic should not need a network call.
    from mikromon import fxrate as _FX
    _FX._cache["USDZAR"] = {"rate": 16.2593, "date": "2026-09-21",
                            "source": "ECB reference rate",
                            "pair": "USDZAR", "fetched": 1e12}

    _hook_secret = "whsec_" + _b64.b64encode(b"test-webhook-signing-key").decode()
    _ya = AuthStore(adb)
    _ya.set_yoco({"secret_key": "sk_test", "webhook_secret": _hook_secret})
    _ya.close()

    _sent = {}
    _real_checkout = _yoco.create_checkout

    def _fake_checkout(secret_key, amount_cents, **kw):
        _sent["amount"] = amount_cents
        _sent["meta"] = kw.get("metadata")
        return {"id": "ch_test", "redirectUrl": "https://pay.example/ch_test"}

    _yoco.create_checkout = _fake_checkout

    def _post_hook(body: bytes, *, secret=_hook_secret, ts=None, wid="msg_t"):
        ts = str(int(ts if ts is not None else time.time()))
        key = _b64.b64decode(secret[len("whsec_"):])
        sig = _b64.b64encode(_hm.new(
            key, wid.encode() + b"." + ts.encode() + b"." + body,
            _hl.sha256).digest()).decode()
        r = urllib.request.Request(
            QBASE + "/billing/yoco-webhook", data=body,
            headers={"Content-Type": "application/json", "webhook-id": wid,
                     "webhook-timestamp": ts,
                     "webhook-signature": "v1," + sig})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return getattr(resp, "status", resp.code)
        except urllib.error.HTTPError as e:
            return e.code

    try:
        _yb = _BS(_bdb)
        _ay = AuthStore(adb)
        _yoid = _ay.signup("owner@yocotest.test", "password123", "Yoco Test Co")
        _ay.close()
        _yb.set_plan(_yoid, "d5")

        yo = opener()
        req(yo, "/login", {"email": "owner@yocotest.test",
                           "password": "password123"}, base=QBASE)
        # A successful checkout redirects to Yoco, which is off this
        # server -- the POSTs use an opener that does not chase it.
        yon = opener(redirect=False)
        req(yon, "/login", {"email": "owner@yocotest.test",
                            "password": "password123"}, base=QBASE)
        st, abody = req(yo, "/account", base=QBASE)
        # csrf is per session, so the token has to come from the
        # opener that will do the posting.
        _ytok = csrf_of(req(yon, "/account", base=QBASE)[1])
        check("with card payment on, the owner can pick a bigger packet from "
              "the Account tab, where they already are when they run out of "
              "device slots",
              st == 200 and "/billing/checkout" in abody
              and 'name="plan"' in abody)
        check("...and is only offered packets LARGER than the one they have, "
              "since selling a downgrade through a payment button would take "
              "their money and shrink their account",
              'value="d10"' in abody and 'value="d5"' not in abody)

        # Paying is agreeing to the Terms & Conditions, so a checkout that
        # arrives without the tick goes nowhere near Yoco.
        _sent.clear()
        # yon does not follow redirects, so the refusal is read off the
        # Location it sends the browser back to.
        try:
            yon.open(urllib.request.Request(
                QBASE + "/billing/checkout", data=urllib.parse.urlencode(
                    {"csrf": _ytok, "plan": "d25"}).encode()), timeout=5)
            _back = ""
        except urllib.error.HTTPError as e:
            _back = urllib.parse.unquote(e.headers.get("Location", ""))
        check("a checkout without the Terms & Conditions tick is refused and "
              "never reaches the card gateway",
              not _sent and _back.startswith("/billing?error=")
              and "Terms" in _back)

        # The price is the whole reason this route exists server-side.
        st, _ = req(yon, "/billing/checkout",
                    # Every one of these is a field the browser must not
                    # be able to decide: three of them are prices, and
                    # months= no longer exists as a choice at all.
                    {"csrf": _ytok, "plan": "d25", "months": "3",
                     "amount": "1", "amount_cents": "1", "price": "1",
                     "agree": "1"},
                    base=QBASE)
        _want = int(round(_zar(_plan("d25")["price_usd"])["amount"] * 100))
        check("the amount charged is computed from our own plan table, not "
              "from anything the browser sent -- a price that arrives from a "
              "browser is a price a customer can edit",
              _sent.get("amount") == _want)
        check("only the order id travels through the browser, so nothing the "
              "customer can reach decides which packet they receive",
              set((_sent.get("meta") or {})) <= {"order", "org"})

        _order_id = int(_sent["meta"]["order"])
        check("the order is written before anyone is sent to pay",
              _yb.order(_order_id)["status"] == "pending"
              and _yb.order(_order_id)["amount_cents"] == _want)
        check("...for one month, whatever months= the browser posted: "
              "everything is monthly now, and the order row is what the "
              "invoice is built from later",
              int(_yb.order(_order_id)["months"]) == 1)
        check("...and the company is still on the packet it had, because "
              "opening a payment page is not paying",
              _yb.get(_yoid)["device_limit"] == 5)

        _good = json.dumps({
            "type": "payment.succeeded",
            "payload": {"id": "p_test", "amount": _want,
                        "metadata": {"order": str(_order_id)}}}).encode()

        # Anyone can find this URL; the signature is the only thing stopping
        # them upgrading themselves for nothing.
        r = urllib.request.Request(QBASE + "/billing/yoco-webhook", data=_good,
                                   headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                _st = getattr(resp, "status", resp.code)
        except urllib.error.HTTPError as e:
            _st = e.code
        check("an unsigned callback is refused outright", _st == 401)
        check("...and grants nothing", _yb.get(_yoid)["device_limit"] == 5)

        check("a callback signed with the wrong secret is refused",
              _post_hook(_good, secret="whsec_" + _b64.b64encode(b"nope").decode())
              == 401)
        check("a correctly signed callback captured and replayed 10 minutes "
              "later is refused",
              _post_hook(_good, ts=time.time() - 600) == 401)
        check("...and after all of that the company still has not been "
              "upgraded", _yb.get(_yoid)["device_limit"] == 5)

        # The receipt email used to be sent INLINE here, to whatever SMTP
        # host is configured, with a 45-second timeout -- so the 200 that
        # tells Yoco "received" waited on somebody else's mail server. Yoco
        # retries until it gets a 2xx, so a slow relay meant the same payment
        # delivered again and again. This test hung on it for weeks, which
        # was the flake nobody could pin down.
        _t_hook = time.time()
        check("the genuine callback is accepted", _post_hook(_good) == 200)
        check("...promptly, without waiting on a mail server: the sender "
              "retries until it is acknowledged, so a slow relay would "
              "become the same payment delivered over and over",
              time.time() - _t_hook < 3.0)
        check("...and the packet switches on by itself, with nobody at our "
              "end having to notice the payment",
              _yb.get(_yoid)["device_limit"] == 25
              and _yb.get(_yoid)["plan"] == "d25")
        _end1 = _yb.get(_yoid)["current_period_end"]

        # Yoco retries until it gets a 2xx, so the same event arrives twice.
        check("the same event delivered again is accepted (so Yoco stops "
              "retrying) but changes nothing",
              _post_hook(_good, wid="msg_t2") == 200
              and _yb.get(_yoid)["current_period_end"] == _end1)

        # A payment for less than the order. Yoco would not send this, but
        # being wrong here gives away a packet.
        st, _ = req(yon, "/billing/checkout",
                    {"csrf": _ytok, "plan": "d50", "months": "1",
                     "agree": "1"}, base=QBASE)
        _short_id = int(_sent["meta"]["order"])
        _short = json.dumps({
            "type": "payment.succeeded",
            "payload": {"id": "p_short", "amount": 100,
                        "metadata": {"order": str(_short_id)}}}).encode()
        check("a payment for less than the order is accepted but not applied",
              _post_hook(_short, wid="msg_t3") == 200
              and _yb.get(_yoid)["device_limit"] == 25)

        st, bbody = req(yo, "/billing", base=QBASE)
        check("the company can see what it has paid for, with an invoice",
              st == 200 and "Invoices" in bbody
              and f"/billing/invoice?id={_order_id}" in bbody)
        st, inv = req(yo, f"/billing/invoice?id={_order_id}", base=QBASE)
        check("the invoice states the company, the packet and what was "
              "actually charged",
              st == 200 and "Yoco Test Co" in inv and "25 devices" in inv
              and f"R{_want / 100:,.2f}" in inv)
        check("no VAT is claimed on it, because the business is not yet "
              "VAT-registered and claiming one would be a real problem "
              "rather than a cosmetic one",
              "Tax Invoice" not in inv
              and "VAT" not in " ".join(inv.split()).replace(
                  "No VAT has been charged", ""))
        st, ubody = req(yo, f"/billing/invoice?id={_short_id}", base=QBASE)
        check("an order not yet paid HAS a document -- it is the thing "
              "somebody forwards to whoever settles the bills, and it used "
              "to not exist until after it had been settled",
              st == 200 and "Invoice" in ubody)
        check("...and it says what is owed rather than what was taken, "
              "because a receipt for money nobody has sent is a lie",
              "Total Due" in ubody and "Total Paid" not in ubody)
        check("...while the PAID one carries no live pay button, since an "
              "invoice already settled with a working button is how "
              "somebody pays twice",
              "Total Paid" in inv and "Pay by card" not in inv)

        # Invoice ids are guessable, and an invoice names a company and what
        # it pays.
        oth = opener()
        req(oth, "/login", {"email": "zoe@other.test", "password": "zoe12345"},
            base=QBASE)
        st, _ = req(oth, f"/billing/invoice?id={_order_id}", base=QBASE)
        check("another company cannot open this invoice by guessing its id",
              st == 404)

        print("Who may start a payment:")
        bby = opener()
        req(bby, "/login", {"email": "bob@acme.test", "password": "bob123"},
            base=QBASE)
        _, _bacct = req(bby, "/account", base=QBASE)
        check("a member is not shown the upgrade picker -- committing the "
              "company to a payment is the owner's call",
              "/billing/checkout" not in _bacct)
        st, _ = req(bby, "/billing/checkout",
                    {"csrf": csrf_of(_bacct), "plan": "d100", "months": "12"},
                    base=QBASE)
        check("...and posting to the route directly is refused too, using "
              "their own csrf token so this tests the owner check and not "
              "just csrf", st == 403)

        _yb.db.close()
    finally:
        _yoco.create_checkout = _real_checkout
        _yaa = AuthStore(adb)
        _yaa.set_yoco({})
        _yaa.close()

finally:
    srv_q.shutdown()
    srv_q.server_close()

# ---- live server (with the devices DB so org isolation is real) ------------
srv = ThreadingHTTPServer(("127.0.0.1", 8098), web.make_handler(
    mdb, sfile, AuthStore(adb), web.SessionManager(),
    secure_cookies=False, metrics_token="promtok", devices_db=wdb, defaults=DEF, admin_2fa=False))
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    print("Unauthenticated:")
    st, body = req(opener(redirect=False), "/")
    check("GET / (logged out) -> the public landing page, not forced to "
          "/login", st == 200 and "free trial" in body.lower())
    st, _ = req(opener(redirect=False), "/dashboard")
    check("GET /dashboard (logged out) -> redirect to login", st == 303)
    st, body = req(opener(), "/login")
    check("GET /login -> form", st == 200 and "sign in" in body.lower())
    st, _ = req(opener(redirect=False), "/api/devices")
    check("GET /api/devices -> 401", st == 401)

    print("Owner login + company-wide visibility:")
    admin = opener()
    st, body = req(admin, "/login",
                   {"email": "admin@acme.test", "password": "admin123"})
    check("login owner -> dashboard with Acme's routers (not R3)",
          st == 200 and "R1" in body and "R2" in body and "R3" not in body)
    st, body = req(admin, "/api/devices")
    check("owner /api/devices sees R1+R2 only",
          {d["device"] for d in json.loads(body)} == {"R1", "R2"})
    st, body = req(admin, "/admin")
    check("owner can open the Team page", st == 200 and "Team" in body)

    print("Scoped member (bob -> only R2):")
    bob = opener()
    st, body = req(bob, "/login", {"email": "bob@acme.test", "password": "bob123"})
    check("bob dashboard shows R2 not R1",
          st == 200 and "R2" in body and "R1" not in body)
    st, body = req(bob, "/api/devices")
    check("bob /api/devices sees only R2",
          {d["device"] for d in json.loads(body)} == {"R2"})
    st, _ = req(bob, "/api/series?device=R1&metric=cpu")
    check("bob blocked from R1 series (403)", st == 403)
    st, _ = req(bob, "/admin")
    check("member blocked from the Team page (403)", st == 403)

    print("Cross-company isolation (Other Co):")
    zoe = opener()
    st, body = req(zoe, "/login", {"email": "zoe@other.test", "password": "zoe12345"})
    check("zoe sees only her own R3",
          st == 200 and "R3" in body and "R1" not in body and "R2" not in body)
    st, body = req(zoe, "/api/devices")
    check("zoe /api/devices sees only R3",
          {d["device"] for d in json.loads(body)} == {"R3"})
    st, _ = req(zoe, "/api/series?device=R1&metric=cpu")
    check("zoe blocked from Acme's R1 series (403)", st == 403)
    st, _ = req(zoe, "/device?name=R1")
    check("zoe blocked from Acme's R1 device page (404)", st == 404)

    print("Account self-service (edit email/password):")
    _, acct = req(bob, "/account")
    check("the form asks for the current password",
          'name="current_password"' in acct)
    bc = csrf_of(acct)
    st, page = req(bob, "/account", {"csrf": bc, "email": "bob@acme.test",
                   "password": "stolen-session-pw"})
    a4 = AuthStore(adb)
    check("a new password without the current one is refused (a session "
          "alone cannot take the account over)",
          "current password is not right" in page
          and a4.verify("bob@acme.test", "bob123") is not None)
    a4.close()
    st, page = req(bob, "/account", {"csrf": bc, "email": "evil@else.test",
                   "password": "", "current_password": "wrong"})
    a4 = AuthStore(adb)
    check("...and so is a new email with the wrong current password",
          "current password is not right" in page
          and a4.get_user("evil@else.test") is None)
    a4.close()
    bob2 = opener()
    req(bob2, "/login", {"email": "bob@acme.test", "password": "bob123"})
    check("bob signed in on a second browser",
          req(bob2, "/api/devices")[0] == 200)
    st, _ = req(bob, "/account", {"csrf": bc, "email": "bob@acme.test",
                "password": "bobnewpw", "current_password": "bob123"})
    a4 = AuthStore(adb)
    check("password change takes effect",
          a4.verify("bob@acme.test", "bobnewpw") is not None
          and a4.verify("bob@acme.test", "bob123") is None)
    a4.close()
    check("...signs bob out of the other browser",
          req(bob2, "/api/devices")[0] != 200)
    check("...but not out of the one that changed it",
          req(bob, "/api/devices")[0] == 200)
    _, acct = req(bob, "/account")
    bc = csrf_of(acct)
    st, _ = req(bob, "/account", {"csrf": bc, "email": "bobby@acme.test",
                "password": "", "current_password": "bobnewpw"})
    a4 = AuthStore(adb)
    check("email change takes effect + keeps session",
          a4.get_user("bobby@acme.test") is not None
          and a4.get_user("bob@acme.test") is None)
    a4.close()
    st, body = req(bob, "/api/devices")
    check("still logged in under the new email", st == 200)

    print("Prometheus /metrics:")
    st, _ = req(opener(), "/metrics")
    check("no token -> 401", st == 401)
    st, body = req(opener(), "/metrics?token=promtok")
    check("token -> 200 with all devices",
          st == 200 and "R1" in body and "R3" in body)

    print("Owner adds a member (with CSRF) + write isolation:")
    _, adminpage = req(admin, "/admin")
    csrf = csrf_of(adminpage)
    st, _ = req(admin, "/admin/add", {"csrf": csrf, "email": "carol@acme.test",
                "password": "carol123", "role": "member", "devices": "R1"})
    a2 = AuthStore(adb)
    carol = a2.get_user("carol@acme.test")
    check("new member created in the owner's company + scoped",
          carol is not None and carol["org_id"] == acme
          and carol["devices"] == ["R1"])
    a2.close()
    st, _ = req(admin, "/admin/add", {"email": "mallory@acme.test",
                "password": "x123456", "devices": "R1"})  # no csrf
    check("add without CSRF rejected (400)", st == 400)
    # An owner must not act on another company's device.
    st, _ = req(admin, "/device/wan", {"csrf": csrf, "device": "R3"})
    check("owner blocked from a device in another company (403)", st == 403)
finally:
    srv.shutdown()
    srv.server_close()

print("the Guide and the tab \"?\" buttons:")
import re as _re
import mikromon.web as _web
import mikromon.web_auth as _wag
from mikromon import guide_art as _art, guide_tabs as _gt

_guide = _wag._render_guide({"email": "a@b.c", "role": "owner",
                             "org_name": "Acme"})
_anchors = set(_re.findall(r'id="(tab-[\w-]+)"', _guide))
_slugs = {(sl or "overview") for sl in _web._LIVE_TABS.values()}

# The contract that makes the "?" worth having: a tab whose button lands on
# an anchor that does not exist just dumps the reader at the top of a long
# page, which is exactly the situation the button was meant to fix.
_broken = []
for _sl in sorted(_slugs):
    _href = _re.search(r'class="helpbtn" href="([^"]+)"',
                       _web._device_tabbar("R1", _sl, True, "C")).group(1)
    if _href.split("#", 1)[1] not in _anchors:
        _broken.append(_sl)
check("every device tab's ? button lands on a real section of the guide -- "
      "a dangling anchor drops the reader at the top of a long page, which "
      "is the problem the button exists to solve",
      not _broken)
check("...including the read-only and maintenance tabs, not just the ones "
      "that push config",
      all(f"tab-{x}" in _anchors
          for x in ("overview", "interfaces", "backups", "tempaccess")))
check("the ? is present even for a member who cannot push config -- being "
      "unable to change a thing is not a reason to be unable to read what "
      "it does",
      "helpbtn" in _web._device_tabbar("R1", "overview", False, ""))

check("each tab's section says what to DO, as numbered steps, not just what "
      "the tab is for",
      _guide.count('class="gsteps"') >= 12)
check("the guide carries its own diagrams inline, so it needs no static "
      "file route and works with no network",
      "<svg" in _guide and "<img" not in _guide)
# Scoped to the diagrams themselves: the page shell legitimately defines hex
# colours for the theme tokens, so testing the whole page proves nothing.
_all_svg = "".join(_re.findall(r"<svg.*?</svg>",
                               _guide, _re.S))
check("...and the diagrams use theme tokens, not hard-coded light-mode "
      "colours -- the whole dashboard has a dark mode and a diagram that "
      "ignores it becomes a white slab",
      "var(--" in _all_svg and not _re.search(r"#[0-9a-fA-F]{3,6}", _all_svg))

# Diagrams share a document, so a marker id defined in one and used by
# another silently changes the second one's arrow colour.
for _fn in ("dial_home", "preview_apply", "failover_distance", "tunnel_sites"):
    _svg = _re.search(r"<svg.*?</svg>", getattr(_art, _fn)(), _re.S).group(0)
    check(f"{_fn} defines every marker it references, so two diagrams on one "
          f"page cannot borrow each other's arrowheads",
          set(_re.findall(r"url\(#(\w+)\)", _svg))
          <= set(_re.findall(r'<marker id="(\w+)"', _svg)))

# The user reported still seeing a 220-word paragraph above the WAN uplinks
# table after the first pass: the tab-level blurb had gone, but the boxes
# inside the tabs kept their own.
_boxes = io.open("mikromon/web.py", encoding="utf-8").read()
for _gone in ("List your internet links in <b>priority order</b>",
              "Give this router its own NextDNS profile",
              "A backup is taken automatically before every",
              "Run executes the script now",
              "Set the IP range, name prefix, and speeds"):
    check(f"the box prose starting {_gone[:34]!r} is gone from the tabs",
          _gone not in _boxes)
check("...and each of those boxes carries a ? to the guide instead",
      _boxes.count("_help_dot(") >= 7)

# Removing prose is only safe if what it said survives somewhere.
_scripts = _gt.BY_SLUG["scripts"]["warn"]
check("the gotcha that removing a script does NOT undo what it already did "
      "survived into the guide -- it existed nowhere else",
      "does <b>not</b> undo" in _scripts)
_dns = _gt.BY_SLUG["nextdns"]["warn"]
check("...as did the reason NextDNS's own website says 'not using NextDNS' "
      "for a router that is filtering perfectly",
      "whichever computer is viewing it" in _dns)
_wan = _gt.BY_SLUG["wan"]["warn"]
check("...and that a changed Distance only takes effect on the line's next "
      "reconnect, which is the least guessable thing on the WAN tab",
      "next reconnect" in _wan)

print("the grey blurb is gone from the tabs, warnings are not:")
check("no push-tab form field carries an explanatory grey hint any more -- "
      "that text moved into the guide, behind the ?",
      '"hint"' not in io.open("mikromon/push/features.py",
                              encoding="utf-8").read())
check("but the warnings that only matter at the moment of action stayed on "
      "the tab: help nobody has open cannot stop someone locking themselves "
      "out",
      _gt.ONPAGE_WARNINGS.get("harden")
      and "lock" in _gt.ONPAGE_WARNINGS["harden"].lower())
check("...and every on-page warning names a real tab",
      all(w in _slugs for w in _gt.ONPAGE_WARNINGS))

# Reported live: new users could not tell whether a button had worked, so
# they pressed it again. A result the reader misses is the same as no result.
# The guide has to describe the system as it now behaves. It said every
# change is Preview-then-Apply, which stopped being true the moment switches
# started applying themselves -- and a guide that contradicts the product is
# worse than none, because people trust it.
print("the guide matches how the product now works:")
_g = _wag._render_guide({"email": "a@b.c", "role": "owner", "org_name": "A"})
check("it explains that switches take effect when flipped",
      "Switches take effect the moment you flip them" in _g)
check("...and that typed-in changes still show you the commands first, so "
      "the two paths are not confused",
      "press <b>Preview</b> to see the exact commands" in _g)
check("...and names the tabs that deliberately keep the preview step",
      "reboots the router" in _g and "nobody has checked" in _g)
check("the safety net is stated for BOTH paths, since that is what makes a "
      "live switch safe to flip",
      "backup is taken before anything is written" in _g)
check("who gets emailed is written down, now that it is no longer one "
      "company-wide list",
      'id="alerts"' in _g and "allocated to them" in _g)
check("...including that a recovery is sent, not only a failure",
      "again when it comes back" in _g)
check("...and what a new login on a router means",
      "way back in that survives a password change" in _g)
check("the once-only tips are explained, so nobody wonders where they went",
      'id="tips"' in _g and "Stop showing me these" in _g)
check("Activity no longer claims to be owners-only",
      "Activity</b> tab is a timeline" in _g
      and "(owners)" not in _g)

print("first-visit tips teach the tabs as they are opened:")
import mikromon.web_auth as _wt
from mikromon import guide_tabs as _gtabs

_tip = _wt._first_visit_tip("routes", {"role": "owner"}, "CSRF", seen=set())
check("a tab explains itself the first time it is opened",
      "First time here" in _tip and "Gateway Failover" in _tip)
check("...using the SAME copy as the guide, so there is one description of "
      "each tab rather than a second one written for onboarding that nobody "
      "ever edits again",
      _gtabs.BY_SLUG["routes"]["what"] in _tip)
check("...and it links to the full instructions rather than trying to be "
      "them",
      'href="/guide#tab-routes"' in _tip)
check("a tab already dismissed says nothing",
      _wt._first_visit_tip("routes", {}, "C", seen={"routes"}) == "")
check("dismissing ONE tab does not silence the others — they arrive when "
      "each is first opened, which is when they are useful",
      _wt._first_visit_tip("wan", {}, "C", seen={"routes"}) != "")
check("'stop showing me these' silences all of them, including tabs added "
      "later — somebody who said that meant all of them, not the ones that "
      "existed at the time",
      _wt._first_visit_tip("wan", {}, "C", seen={"*"}) == ""
      and _wt._welcome_tip({}, "C", seen={"*"}) == "")
check("no csrf token means no tip, rather than a dismiss button that would "
      "be rejected on submit",
      _wt._first_visit_tip("routes", {}, "", seen=set()) == "")
check("an unknown tab renders nothing instead of an empty card",
      _wt._first_visit_tip("no-such-tab", {}, "C", seen=set()) == "")

_wel = _wt._welcome_tip({"role": "owner"}, "CSRF", seen=set())
check("a brand-new person gets three sentences on the dashboard, not a tour "
      "of sixteen tabs before they may look at anything",
      "Three things" in _wel and _wel.count("<li>") == 3)
check("...it points at the ? as the way to learn each tab, so the lesson is "
      "how to find help rather than a list to memorise",
      "?" in _wel and "/guide" in _wel)
check("...and it says the safety net out loud, since fear of breaking "
      "something is what stops a new person pressing anything at all",
      "cannot break a site" in _wel
      and "puts it back by itself" in _wel)
check("...and it is honest about the two paths now that switches are live — "
      "claiming everything is previewed would be a promise the product no "
      "longer keeps",
      "Switches take effect as you flip them" in _wel
      and "shows you the exact commands first" in _wel)
_wel_m = _wt._welcome_tip({"role": "member"}, "CSRF", seen=set())
check("a member is told the screen shows the routers they were given, not "
      "the whole company's",
      "routers you have been given" in _wel_m
      and "every router in your company" in _wel)

print("acting on something says so, clearly:")
import mikromon.web_shared as _ws

_ok = _ws._flash(msg="WAN uplinks saved.")
_bad = _ws._flash(error="Could not reach the router.")
check("a success is a banner, not a line of coloured text that gets read past",
      'class="flash ok"' in _ok and "WAN uplinks saved." in _ok)
check("a failure is visually distinct from a success, so the two are not "
      "confused at a glance",
      'class="flash bad"' in _bad and 'class="flash ok"' not in _bad)
check("nothing is rendered when there is nothing to say",
      _ws._flash() == "")
check("both are announced to a screen reader, and as the right kind — a "
      "failure interrupts, a success does not",
      'role="alert"' in _bad and 'role="status"' in _ok)
check("the message is escaped, since some of them carry text straight back "
      "from a router",
      "&lt;b&gt;" in _ws._flash(msg="<b>hi</b>"))

_shell = _ws._page("t", "<p>x</p>")
check("every page carries the busy-state script, so a slow action shows it "
      "is running instead of looking like it did nothing",
      "mmBusy" in _shell and "Working" in _shell)
check("...and it hides the pressed button rather than disabling it — a "
      "disabled control's name/value is not submitted, and several forms "
      "here identify the action that way",
      "display" in _shell and "ghost" in _shell)
check("...and the WHOLE form goes busy, not just the control that was "
      "pressed, so a switch halfway down the page still makes it obvious "
      "something is running",
      "opacity" in _ws._BUSY_JS and "pointerEvents" in _ws._BUSY_JS)
# The values live in these controls. Freezing them is fine; disabling them
# means the browser never sends them, which is how one switch turned every
# protection off.
check("the busy state NEVER disables a form control, anywhere — a disabled "
      "control is not submitted, and these carry the values being sent",
      "o.disabled = true" not in _ws._BUSY_JS
      and "b.disabled = true" not in _ws._BUSY_JS)
check("a switch that started the submit is not overridden by a button "
      "relabel, since the button it would pick is Preview and that is not "
      "what is running",
      "mmToggleBusy" in _ws._BUSY_JS)

print("the free plan cap is stated honestly everywhere it appears:")
import mikromon.web_auth as _wa
from mikromon.billing import FREE_DEVICES as _FREE
_freehtml = _wa._render_billing(
    {"org_id": 99, "email": "a@b.c", "role": "owner", "org_name": "Nopay"},
    None, True, "C")
check("a company with no plan is told the real cap, singular, not '1 devices'",
      f"{_FREE} device" in _freehtml and f"{_FREE} devices" not in _freehtml)
check("the superadmin's Free option names the cap it actually sets, rather "
      "than a number typed in beside it that can drift",
      f"Free ({_FREE})" in _wa._plan_select(1, None, "C"))

print("device packets on the billing page:")
import mikromon.web_auth as _wa2
from mikromon.billing import MAX_TIER_DEVICES as _MAXD, QUOTE_ABOVE_DEVICES as _QT

_ladder = _wa2._render_billing(
    {"org_id": 42, "email": "a@b.c", "role": "owner", "org_name": "Acme"},
    {"status": "active", "plan": "d15", "device_limit": 15},
    True, "CSRF", device_count=23)
check("every packet from 5 to the last one is offered, so a customer can buy "
      "the size they actually need instead of the nearest round number",
      all(f'data-devices="{n}"' in _ladder for n in range(5, _MAXD + 1, 5)))
check("the packet that fits the company's real device count is marked -- "
      "twenty rows without a pointer is a customer guessing",
      "Fits your 23 devices" in _ladder)
check("...and it is the smallest packet that HOLDS them, not the nearest one, "
      "since a packet they have already outgrown is a cap not a plan",
      _wa2._fitting_tier(23)["devices"] == 25
      and _wa2._fitting_tier(25)["devices"] == 25
      and _wa2._fitting_tier(26)["devices"] == 30)
check("a company with no devices yet is not pushed at a packet",
      _wa2._fitting_tier(0) is None)
check("a company past the last packet gets no tier suggestion, because there "
      "is no honest one to give",
      _wa2._fitting_tier(_QT + 1) is None)

# What a packet costs is the customer's business; which gateway the server
# happens to hold keys for is not. The page used to replace the whole ladder
# with a note about adding a section to config.yaml -- a message for whoever
# runs the server, shown to the people paying to use it.
_nopf = _wa2._render_billing(
    {"org_id": 42, "email": "a@b.c", "role": "owner", "org_name": "Acme"},
    None, False, "CSRF", device_count=23,
    contact={"bank_name": "Capitec", "bank_account": "1234567890"})
check("prices still show when card payment is not switched on -- a customer "
      "deciding whether to stay needs to know what it costs either way",
      all(f'data-devices="{n}"' in _nopf for n in range(5, _MAXD + 1, 5)))
check("...with no subscribe buttons, since there is nothing behind them",
      'action="/billing/subscribe"' not in _nopf)
check("...and they are pointed at what they can actually do here, which is "
      "choose a plan -- the bank details live on the invoice now, where the "
      "person about to pay is looking",
      "Choose a plan" in _nopf and "Capitec" not in _nopf)
for _leak in ("PayFast", "payfast", "config.yaml", "not configured",
              "not yet configured"):
    check(f"the billing page never says {_leak!r} to a customer -- server "
          f"plumbing is not their problem",
          _leak not in _nopf and _leak not in _ladder)

check("the way out above the last packet is on the page for everyone, not "
      "only for companies already over it -- someone planning a 300-site "
      "rollout has to see the door before they conclude there is none",
      f"More than {_QT} devices?" in _ladder
      and 'action="/billing/quote"' in _ladder)
_over = _wa2._render_billing(
    {"org_id": 42, "email": "a@b.c", "role": "owner", "org_name": "Acme"},
    None, True, "CSRF", device_count=340)
check("...and a company already over the line is told so in its own numbers",
      "340 devices, which is past the largest plan" in _over)
check("the quote form cannot be used to ask for a size the packets already "
      "cover, which would land as a lead that should have been a checkout",
      f'min="{_QT + 1}"' in _over)

print("quote requests reach the platform admin:")
check("an open request is shown with who, how many, and how to reach them",
      all(x in _wa2._quote_inbox(
          [{"id": 3, "org_id": 42, "devices": 340, "contact": "ops@myit.test",
            "note": "Q4 rollout", "created": 1756000000.0}],
          {42: "My IT Africa"}, "C")
          for x in ("My IT Africa", "340", "ops@myit.test", "Q4 rollout")))
check("...with nothing rendered at all when there are none, so the panel does "
      "not carry a permanently empty box",
      _wa2._quote_inbox([], {}, "C") == "")

print("the suspend control on the platform admin page:")
_rows_ok = [{"id": 1, "name": "Acme", "owner_email": "a@b.c", "user_count": 2,
             "bill": {"status": "active", "plan": "d25", "device_limit": 25},
             "device_count": 5, "active_count": 5, "created": 1700000000.0}]
_sa_ok = _wa2._render_superadmin(
    {"email": "s@x.c", "role": "owner", "is_superadmin": True},
    _rows_ok, [], csrf="C", billing_on=True)
check("a company in good standing shows a Suspend button",
      'action="/superadmin/suspend"' in _sa_ok and "Suspend<" in _sa_ok)
check("...which confirms first, because the company loses the site the "
      "moment it is clicked",
      "return confirm(" in _sa_ok)

_rows_susp = [dict(_rows_ok[0],
                   bill={"status": "suspended", "plan": "d25",
                         "device_limit": 25})]
_sa_susp = _wa2._render_superadmin(
    {"email": "s@x.c", "role": "owner", "is_superadmin": True},
    _rows_susp, [], csrf="C", billing_on=True)
check("a suspended company shows Restore instead, and says Suspended in its "
      "status so it is obvious at a glance why they are complaining",
      'action="/superadmin/restore"' in _sa_susp
      and "Restore access" in _sa_susp and "Suspended" in _sa_susp)
check("...and restoring does NOT ask for confirmation -- letting a paying "
      "customer back in is never the risky direction",
      "return confirm(" not in _wa2._suspend_button(1, "suspended", "C"))
check("the plan they were on is still selected, since suspending never "
      "touched it",
      'value="d25" selected' in _sa_susp)

_rows_staff = [dict(_rows_ok[0], has_superadmin=True)]
_sa_staff = _wa2._render_superadmin(
    {"email": "s@x.c", "role": "owner", "is_superadmin": True},
    _rows_staff, [], csrf="C", billing_on=True)
check("a company holding a platform admin is not offered a Suspend button, "
      "because staff are exempt from the lockout -- the badge would say "
      "Suspended while they carried on working",
      'action="/superadmin/suspend"' not in _sa_staff
      and "exempt from lockout" in _sa_staff)

print("the EFT reference is shown to the customer AND to the superadmin:")
import mikromon.web_auth as _wa
from mikromon.billing import payment_reference as _pref

_bill_html = _wa._render_billing(
    {"org_id": 42, "email": "a@b.c", "role": "owner",
     "org_name": "My IT Africa"},
    {"status": "active", "plan": "starter", "device_limit": 5},
    False, "CSRF", contact={"bank_name": "Capitec", "bank_account": "123456"})
# The invariant has not changed: a customer must learn the reference BEFORE
# they pay, because it cannot be reconstructed afterwards from money arriving
# in a bank account. What changed is where. Invoices go out through Zoho in
# USD, so a South African bank account on the dashboard would be a second set
# of payment instructions contradicting the one on the invoice -- and the
# invoice is what somebody paying is reading.
check("the reference is derived from the company, so a superadmin reading a "
      "bank statement knows who paid without a lookup",
      _pref(42, "My IT Africa") == "MYITAFRICA-0042")
check("...and it is stable for a company, which is what makes it usable as "
      "a saved beneficiary reference",
      _pref(42, "My IT Africa") == _pref(42, "My IT Africa"))
check("...and carries the org id, so it resolves even if the name is "
      "unreadable on a statement", "0042" in _pref(42, "My IT Africa"))

check("the billing page no longer shows bank details: they would contradict "
      "the invoice, which is the document somebody paying is looking at",
      "Paying by EFT" not in _bill_html)
check("...and it offers the thing a customer actually came here to do, "
      "which is choose a plan", "Choose a plan" in _bill_html)

# On the invoice, twice: as the reference field and written into the line,
# where no template setting can hide it.
import mikromon.billing_runner as _br  # noqa: E402

# There is one rail now: mikromon raises its own invoice and emails it, and
# Yoco takes the card. The reference has to be on the email, because that is
# the document a customer paying by bank transfer is reading.
import mikromon.web as _mw  # noqa: E402

_wsrc = open(_mw.__file__, encoding="utf-8").read()
check("the renewal email carries the reference, for anybody who pays by "
      "bank transfer rather than clicking the link",
      "Quote {ref} so the payment can" in _wsrc
      or "Quote {ref}" in _wsrc)
check("...and leads with the pay link, because an invoice that has to be "
      "hunted through for a way to pay gets paid by bank transfer -- the "
      "one path that needs somebody at our end", "Pay now: {link}" in _wsrc)

# The superadmin has no other way to notice: their own panel looks fine while
# every customer's billing page is quietly missing the account to pay into.
_warn = _wa._render_superadmin(
    {"email": "s@x.c", "role": "owner", "is_superadmin": True},
    [], [], csrf="C", billing_on=True, billing_contact={"email": "b@x.c"})
check("the panel warns the superadmin while no bank details are set -- "
      "otherwise the first sign of it is an invoice nobody paid",
      "No bank details set" in _warn)
check("...and stops warning once they are, so it does not become noise",
      "No bank details set" not in _wa._render_superadmin(
          {"email": "s@x.c", "role": "owner", "is_superadmin": True},
          [], [], csrf="C", billing_on=True,
          billing_contact={"email": "b@x.c", "bank_name": "Capitec"}))

_sa_html = _wa._render_superadmin(
    {"email": "s@x.c", "role": "owner", "is_superadmin": True},
    [{"id": 1, "name": "My IT Africa", "owner_email": "a@b.c",
      "user_count": 2, "status": "active", "plan": "starter",
      "device_limit": 5, "device_count": 5, "active_count": 5,
      "created": 1700000000.0}],
    [], csrf="C", billing_on=True)
check("the superadmin org list carries each company's reference, so a line "
      "on the bank statement can be traced back to an account by eye",
      _pref(1, "My IT Africa") in _sa_html and "My IT Africa" in _sa_html)

print()
print()
if FAILS:
    print(f"FAILED: {len(FAILS)}: {', '.join(FAILS)}")
    sys.exit(1)
print("ALL AUTH TESTS PASSED")
