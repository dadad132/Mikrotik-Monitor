"""Platform email settings: own mail server, IMAP fields, sealed passwords,
super-admin-only access, live send without SMTP2GO, and config.yaml fallback.

Run:  python3 tests/email_settings_test.py
"""
from __future__ import annotations

import http.cookiejar
import os
import re
import smtplib
import sys
import tempfile
import threading
import types
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import web  # noqa: E402
from mikromon.auth import AuthStore  # noqa: E402
from mikromon.config import DEFAULT_THRESHOLDS, SmtpConfig  # noqa: E402
from mikromon.email_settings import (  # noqa: E402
    friendly_smtp_error, parse_form, public_settings)
from mikromon.metrics import MetricsStore  # noqa: E402
from mikromon.notify import build_notifiers  # noqa: E402
from mikromon.notify.email_smtp import EmailNotifier  # noqa: E402
from mikromon.notify.org_email import (  # noqa: E402
    OrgEmailNotifier, _smtp_send, effective_smtp, send_test_email)

failures = []


def check(name, ok):
    print(("PASS: " if ok else "FAIL: ") + name)
    if not ok:
        failures.append(name)


# ----- unit: parse, public view, password preserve -------------------------
print("Parse / public view / password preservation")

saved = parse_form({
    "host": "mail.company.test", "port": "465", "encryption": "ssl",
    "username": "noreply@company.test", "password": "smtp-secret",
    "from_addr": "noreply@company.test", "from_name": "Company Mail",
    "reply_to": "support@company.test", "subject_prefix": "[Co]",
    "imap_host": "imap.company.test", "imap_port": "993",
    "imap_username": "noreply@company.test", "imap_password": "imap-secret",
    "imap_ssl": "1",
}, None)
check("SMTP STARTTLS/SSL flags follow the encryption choice",
      saved["use_ssl"] is True and saved["use_tls"] is False
      and saved["port"] == 465)
check("IMAP details are stored with the email settings",
      saved["imap"]["host"] == "imap.company.test"
      and saved["imap"]["port"] == 993
      and saved["imap"]["username"] == "noreply@company.test"
      and saved["imap"]["password"] == "imap-secret"
      and saved["imap"]["use_ssl"] is True)

blank = parse_form({
    "host": "mail.company.test", "port": "587", "encryption": "starttls",
    "username": "noreply@company.test", "password": "",
    "from_addr": "noreply@company.test",
    "imap_host": "imap.company.test", "imap_port": "993",
    "imap_username": "noreply@company.test", "imap_password": "",
    "imap_ssl": "1",
}, saved)
check("blank SMTP password keeps the saved one",
      blank["password"] == "smtp-secret")
check("blank IMAP password keeps the saved one",
      blank["imap"]["password"] == "imap-secret")
check("STARTTLS choice clears SSL",
      blank["use_tls"] is True and blank["use_ssl"] is False)

shown = public_settings(saved)
check("public settings never include the SMTP or IMAP password",
      "password" not in shown and "password" not in shown["imap"]
      and shown["password_saved"] and shown["imap"]["password_saved"]
      and "smtp-secret" not in str(shown) and "imap-secret" not in str(shown))

fallback_view = public_settings(None, SmtpConfig(
    host="smtp.from-yaml.test", port=25, username="yaml@test",
    password="yaml-secret", use_tls=False, use_ssl=False,
    from_addr="yaml@test"))
check("with nothing in Platform, the form is prefilled from config.yaml "
      "without the password",
      fallback_view["host"] == "smtp.from-yaml.test"
      and fallback_view["source"] == "config"
      and "yaml-secret" not in str(fallback_view)
      and not fallback_view["password_saved"])

err = friendly_smtp_error(
    smtplib.SMTPAuthenticationError(535, b"bad smtp-secret"),
    password="smtp-secret")
check("auth failures are explained without leaking the password",
      "username or password" in err and "smtp-secret" not in err)


# ----- auth.db round trip, sealed at rest ----------------------------------
print("auth.db storage")
tmp = tempfile.mkdtemp()
adb = os.path.join(tmp, "auth.db")
auth = AuthStore(adb)
auth.set_smtp(saved)
loaded = auth.get_smtp()
check("SMTP and IMAP round-trip through auth.db",
      loaded["host"] == "mail.company.test" and loaded["port"] == 465
      and loaded["password"] == "smtp-secret"
      and loaded["imap"]["password"] == "imap-secret")
raw = auth.db.execute(
    "SELECT value FROM platform_settings WHERE key='smtp'").fetchone()[0]
check("passwords are sealed in auth.db, not stored in plaintext",
      "smtp-secret" not in raw and "imap-secret" not in raw)

fallback = SmtpConfig(host="config-host.test", port=25, use_tls=False)
check("no Platform SMTP falls back to config.yaml",
      effective_smtp(AuthStore(os.path.join(tmp, "empty.db")), fallback).host
      == "config-host.test")
eff = effective_smtp(auth, fallback)
check("Platform SMTP wins over config.yaml on the next read",
      eff.host == "mail.company.test" and eff.port == 465
      and eff.use_ssl and not eff.use_tls
      and eff.from_name == "Company Mail"
      and eff.reply_to == "support@company.test")
auth.close()


# ----- STARTTLS and SSL transports, custom host ----------------------------
print("SMTP transport")


class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=45, context=None):
        self.host = host
        self.port = port
        self.context = context
        self.started_tls = False
        self.logged_in = None
        self.sent = []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        self.started_tls = True

    def login(self, user, password):
        self.logged_in = (user, password)

    def send_message(self, msg):
        self.sent.append(msg)


class FakeSMTP_SSL(FakeSMTP):
    pass


real_smtp, real_ssl = smtplib.SMTP, smtplib.SMTP_SSL
smtplib.SMTP = FakeSMTP
smtplib.SMTP_SSL = FakeSMTP_SSL
try:
    FakeSMTP.instances = []
    msg = EmailMessage()
    msg["Subject"] = "starttls"
    msg["From"] = "noreply@company.test"
    msg["To"] = "jp@company.test"
    msg.set_content("hello")
    starttls_cfg = SmtpConfig(
        host="mail.company.test", port=587, username="noreply@company.test",
        password="smtp-secret", use_tls=True, use_ssl=False,
        from_addr="noreply@company.test", from_name="Company Mail",
        reply_to="support@company.test")
    _smtp_send(starttls_cfg, msg)
    c = FakeSMTP.instances[-1]
    check("STARTTLS send uses SMTP (not SMTP_SSL) on the custom host",
          type(c) is FakeSMTP and c.host == "mail.company.test"
          and c.port == 587 and c.started_tls
          and c.logged_in == ("noreply@company.test", "smtp-secret"))
    check("From name and Reply-To are applied",
          "Company Mail" in str(c.sent[0]["From"])
          and c.sent[0]["Reply-To"] == "support@company.test")

    FakeSMTP.instances = []
    ssl_cfg = SmtpConfig(
        host="mail.company.test", port=465, username="noreply@company.test",
        password="smtp-secret", use_tls=False, use_ssl=True,
        from_addr="noreply@company.test")
    msg2 = EmailMessage()
    msg2["Subject"] = "ssl"
    msg2["From"] = ssl_cfg.from_addr
    msg2["To"] = "jp@company.test"
    msg2.set_content("hello")
    _smtp_send(ssl_cfg, msg2)
    c = FakeSMTP.instances[-1]
    check("SSL/465 send uses SMTP_SSL on the custom host",
          type(c) is FakeSMTP_SSL and c.host == "mail.company.test"
          and c.port == 465 and not c.started_tls
          and c.logged_in == ("noreply@company.test", "smtp-secret"))
finally:
    smtplib.SMTP = real_smtp
    smtplib.SMTP_SSL = real_ssl


# ----- notifiers start without a yaml smtp block ---------------------------
print("Notifier wiring")
built = build_notifiers(types.SimpleNamespace(
    smtp=None, outbox_dir=None, telegram=None,
    auth_db=adb, devices_db=os.path.join(tmp, "devices.db"),
    alert_log_db=None, billing=None))
check("email notifiers are created from auth.db even with no smtp: in YAML",
      any(isinstance(n, EmailNotifier) for n in built)
      and any(isinstance(n, OrgEmailNotifier) for n in built))


# ----- HTTP: UI, access, save, test, live send -----------------------------
print("Platform UI and permissions")
site = tempfile.mkdtemp()
P = {k: os.path.join(site, v) for k, v in (
    ("auth", "auth.db"), ("metrics", "metrics.db"), ("state", "state.json"),
    ("devices", "devices.db"))}
MetricsStore(P["metrics"]).close()
with open(P["state"], "w") as fh:
    fh.write("{}")
store = AuthStore(P["auth"])
store.signup("boss@platform.test", "secret123", "Platform")
store.set_superadmin("boss@platform.test", True)
store.signup("owner@company.test", "secret123", "Company")

yaml_smtp = SmtpConfig(host="yaml.smtp.test", port=25, username="yaml",
                       password="yaml-pass", use_tls=False, use_ssl=False,
                       from_addr="yaml@platform.test")
srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
    P["metrics"], P["state"], store, web.SessionManager(),
    secure_cookies=False, devices_db=P["devices"],
    defaults=dict(DEFAULT_THRESHOLDS), admin_2fa=False, smtp_cfg=yaml_smtp))
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()


def client():
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def req(op, path, data=None):
    body = urllib.parse.urlencode(data).encode() if data else None
    try:
        r = op.open(urllib.request.Request(BASE + path, data=body), timeout=15)
        return r.status, r.read().decode("utf-8", "replace"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), ""


boss = client()
owner = client()
sent = []
real_send = __import__("mikromon.notify.org_email", fromlist=["_smtp_send"])._smtp_send


def capture(cfg, msg):
    sent.append((cfg, msg))


import mikromon.notify.org_email as org_email  # noqa: E402
org_email._smtp_send = capture

try:
    req(boss, "/login", {"email": "boss@platform.test", "password": "secret123"})
    req(owner, "/login", {"email": "owner@company.test", "password": "secret123"})

    code, page, _ = req(boss, "/superadmin")
    check("super admin sees Email settings, IMAP, and Send test email",
          code == 200 and "Email settings" in page
          and "Outgoing mail (SMTP)" in page
          and "IMAP details" in page
          and "Outgoing emails are sent over SMTP" in page
          and 'action="/superadmin/smtp-test"' in page
          and "Send test email" in page)
    check("the form is for any own mail server, with no SMTP2GO host",
          "smtp2go" not in page.lower()
          and "mail.yourdomain.com" in page)
    check("YAML fallback is shown until Platform settings are saved",
          "yaml.smtp.test" in page and "yaml-pass" not in page)

    code, _, _ = req(owner, "/superadmin")
    check("a company owner cannot open Platform admin", code == 403)
    csrf_owner = "x"
    code, _, _ = req(owner, "/superadmin/smtp", {
        "csrf": csrf_owner, "host": "evil.test", "password": "stolen"})
    check("a company owner cannot save Platform email settings",
          code == 403 and store.get_smtp() is None)
    code, _, _ = req(owner, "/superadmin/smtp-test", {
        "csrf": csrf_owner, "test_to": "owner@company.test"})
    check("a company owner cannot send a Platform test email", code == 403)

    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    code, _, url = req(boss, "/superadmin/smtp", {
        "csrf": csrf, "host": "mail.company.test", "port": "587",
        "encryption": "starttls", "username": "noreply@company.test",
        "password": "live-secret", "from_addr": "noreply@company.test",
        "from_name": "Company Mail", "reply_to": "support@company.test",
        "subject_prefix": "[Co]",
        "imap_host": "imap.company.test", "imap_port": "993",
        "imap_username": "noreply@company.test",
        "imap_password": "imap-live", "imap_ssl": "1"})
    saved_http = store.get_smtp()
    check("saving Platform email settings stores SMTP and IMAP",
          saved_http["host"] == "mail.company.test"
          and saved_http["password"] == "live-secret"
          and saved_http["imap"]["host"] == "imap.company.test"
          and saved_http["imap"]["password"] == "imap-live")
    raw = store.db.execute(
        "SELECT value FROM platform_settings WHERE key='smtp'").fetchone()[0]
    check("HTTP-saved passwords are sealed",
          "live-secret" not in raw and "imap-live" not in raw)

    _, page, _ = req(boss, "/superadmin")
    check("saved passwords are not rendered back in HTML",
          "live-secret" not in page and "imap-live" not in page
          and "(saved)" in page
          and 'value="mail.company.test"' in page
          and 'value="imap.company.test"' in page)

    req(boss, "/superadmin/smtp", {
        "csrf": csrf, "host": "mail.company.test", "port": "465",
        "encryption": "ssl", "username": "noreply@company.test",
        "password": "", "from_addr": "noreply@company.test",
        "from_name": "Company Mail",
        "imap_host": "imap.company.test", "imap_port": "993",
        "imap_username": "noreply@company.test", "imap_password": "",
        "imap_ssl": "1"})
    kept = store.get_smtp()
    check("re-save with blank passwords keeps SMTP and IMAP secrets",
          kept["password"] == "live-secret"
          and kept["imap"]["password"] == "imap-live"
          and kept["port"] == 465 and kept["use_ssl"] is True)

    # Live settings take effect without restart: fallback yaml host is ignored.
    live = effective_smtp(store, yaml_smtp)
    check("after save, senders read the Platform host rather than config.yaml",
          live.host == "mail.company.test" and live.port == 465)

    sent.clear()
    _, page, url = req(boss, "/superadmin/smtp-test", {
        "csrf": csrf, "test_to": "jp@company.test"})
    check("Send test email uses the live Platform mail server",
          sent and sent[0][0].host == "mail.company.test"
          and sent[0][0].port == 465 and sent[0][0].use_ssl
          and "jp@company.test" in str(sent[0][1]["To"])
          and "Test email sent" in page)

    def boom(cfg, msg):
        raise smtplib.SMTPAuthenticationError(535, b"nope live-secret")

    org_email._smtp_send = boom
    _, page, _ = req(boss, "/superadmin/smtp-test", {
        "csrf": csrf, "test_to": "jp@company.test"})
    check("a failed test shows a clear error and does not leak the password",
          "username or password" in page and "live-secret" not in page)
    org_email._smtp_send = capture

    # Other senders pick up the same live settings.
    sent.clear()
    send_test_email(effective_smtp(store, yaml_smtp),
                    ["alerts@company.test"], "Company", "[Co]")
    check("org test mail uses Platform SMTP",
          sent[-1][0].host == "mail.company.test")

    sent.clear()
    web._send_password_reset(effective_smtp(store, yaml_smtp),
                             "owner@company.test",
                             "https://example.test/reset")
    check("password-reset mail uses Platform SMTP",
          sent[-1][0].host == "mail.company.test"
          and sent[-1][0].password == "live-secret")

    sent.clear()
    web._send_signup_code(effective_smtp(store, yaml_smtp),
                          "new@company.test", "123456", "Company")
    check("sign-up mail uses Platform SMTP",
          sent[-1][0].host == "mail.company.test")

    sent.clear()
    web._email_renewal(store, yaml_smtp, store.get_user(
        "owner@company.test")["org_id"], 1,
        {"label": "Packet", "name": "d5"}, 10, "USD",
        0, 7, "https://pay.test/1")
    check("invoice mail uses Platform SMTP even if the caller passed YAML cfg",
          sent and sent[-1][0].host == "mail.company.test")

    # Fallback path: wipe Platform host so YAML is used again.
    store.set_smtp({"host": "", "port": 587})
    sent.clear()
    _, page, _ = req(boss, "/superadmin/smtp-test", {
        "csrf": csrf, "test_to": "jp@company.test"})
    check("with Platform host cleared, test mail falls back to config.yaml",
          sent and sent[-1][0].host == "yaml.smtp.test")
finally:
    org_email._smtp_send = real_send
    srv.shutdown()
    store.close()

sys.exit(1 if failures else 0)
