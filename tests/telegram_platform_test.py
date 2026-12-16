"""Platform admin: Telegram settings box, save (token masked), test button.
Also the public one-time script link used by the Provision tab.

Run:  ./.venv/bin/python tests/telegram_platform_test.py
"""
from __future__ import annotations

import http.cookiejar
import json
import os
import re
import sys
import tempfile
import threading
import types
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import provision_link, web  # noqa: E402
from mikromon.auth import AuthStore  # noqa: E402
from mikromon.config import DEFAULT_THRESHOLDS  # noqa: E402
from mikromon.metrics import MetricsStore  # noqa: E402
from mikromon.notify.telegram import TelegramConfig  # noqa: E402

failures = []


def check(name, ok):
    print(("PASS: " if ok else "FAIL: ") + name)
    if not ok:
        failures.append(name)


site = tempfile.mkdtemp()
P = {k: os.path.join(site, v) for k, v in (
    ("auth", "auth.db"), ("metrics", "metrics.db"), ("state", "state.json"),
    ("devices", "devices.db"))}
MetricsStore(P["metrics"]).close()
with open(P["state"], "w") as fh:
    fh.write("{}")
auth = AuthStore(P["auth"])
auth.signup("boss@platform.test", "secret123", "Platform")
boss_org = auth.get_user("boss@platform.test")["org_id"]

srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(
    P["metrics"], P["state"], auth, web.SessionManager(), secure_cookies=False,
    devices_db=P["devices"], defaults=dict(DEFAULT_THRESHOLDS), admin_2fa=False,
    telegram_cfg=None))
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()
op = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def req(path, data=None):
    body = urllib.parse.urlencode(data).encode() if data else None
    try:
        r = op.open(urllib.request.Request(BASE + path, data=body), timeout=15)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


sent = []
real_urlopen = urllib.request.urlopen


def fake_urlopen(r, timeout=10):
    sent.append((r.full_url, json.loads(r.data)))
    return types.SimpleNamespace(read=lambda: b'{"ok": true}')


try:
    req("/login", {"email": "boss@platform.test", "password": "secret123"})
    _, page = req("/superadmin")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    check("Platform page has the Telegram box and test button",
          "Telegram alerts" in page and 'action="/superadmin/telegram"' in page
          and 'action="/superadmin/telegram-test"' in page)
    check("the page names the super admin's company, not every router",
          "cover <b>Platform</b>" in page and "belong to Platform" in page
          and "another company" in page and "see every router" not in page)

    _, page = req("/superadmin/telegram-test", {"csrf": csrf})
    check("test before setup says it is not set up", "not set up" in page)

    _, page = req("/superadmin/telegram", {
        "csrf": csrf, "bot_token": "111:SECRETTOKEN", "chat_ids": "42, 43",
        "min_severity": "critical", "enabled": "1"})
    s = auth.get_setting("telegram")
    check("settings saved with parsed chat ids and severity",
          s == {"bot_token": "111:SECRETTOKEN", "chat_ids": ["42", "43"],
                "min_severity": "CRITICAL", "enabled": True, "frequency": 0,
                "org_id": boss_org})
    raw = auth.db.execute("SELECT value FROM platform_settings "
                          "WHERE key='telegram'").fetchone()[0]
    check("token is sealed in the database", "SECRETTOKEN" not in raw)
    check("page after save does not contain the token",
          "SECRETTOKEN" not in page)
    _, page = req("/superadmin")
    check("the token stays masked on later visits",
          "SECRETTOKEN" not in page and "(saved)" in page
          and 'value="42, 43"' in page)

    req("/superadmin/telegram", {"csrf": csrf, "bot_token": "", "chat_ids": "42",
                                 "min_severity": "bogus"})
    s = auth.get_setting("telegram")
    check("blank token keeps the old one, bad severity -> WARNING, "
          "unticked Enabled -> off",
          s["bot_token"] == "111:SECRETTOKEN" and s["min_severity"] == "WARNING"
          and s["enabled"] is False)
    _, page = req("/superadmin/telegram-test", {"csrf": csrf})
    check("disabled -> test says it is not set up", "not set up" in page)
    req("/superadmin/telegram", {"csrf": csrf, "chat_ids": "42, 43", "enabled": "1"})

    urllib.request.urlopen = fake_urlopen
    try:
        _, page = req("/superadmin/telegram-test", {"csrf": csrf})
    finally:
        urllib.request.urlopen = real_urlopen
    check("test button sends to every chat",
          [b["chat_id"] for _u, b in sent] == ["42", "43"]
          and "test message sent" in page)

    def boom(r, timeout=10):
        raise ValueError("bad " + r.full_url)
    urllib.request.urlopen = boom
    try:
        _, page = req("/superadmin/telegram-test", {"csrf": csrf})
    finally:
        urllib.request.urlopen = real_urlopen
    check("a failed test shows the error without the token",
          "Telegram test failed" in page and "SECRETTOKEN" not in page)

    code, _ = req("/superadmin/telegram", {"csrf": "wrong", "bot_token": "evil"})
    check("a bad csrf token is refused and changes nothing",
          code == 400 and auth.get_setting("telegram")["bot_token"] == "111:SECRETTOKEN")

    req("/superadmin/telegram", {"csrf": csrf, "clear": "1"})
    check("Clear removes the settings", auth.get_telegram_or_none() is None
          if hasattr(auth, "get_telegram_or_none") else not auth.get_setting("telegram"))

    # ---- one-time provisioning script link
    hub_file = web._hub_path(P["devices"])
    hub = web._hub_load(hub_file)
    tok = provision_link.new_token(hub, "r1", "# THE SCRIPT")
    web._hub_save(hub_file, hub)
    code, body = req(f"/provision/s/{tok}.rsc")
    check("script link works without a session once",
          code == 200 and body == "# THE SCRIPT")
    code, _ = req(f"/provision/s/{tok}.rsc")
    check("...and not a second time", code == 404)
    code, _ = req("/provision/s/nope.rsc")
    check("unknown token is 404", code == 404)
    hub = web._hub_load(hub_file)
    tok = provision_link.new_token(hub, "r1", "S", now=1.0)
    web._hub_save(hub_file, hub)
    code, _ = req(f"/provision/s/{tok}.rsc")
    check("expired token is 404", code == 404)
finally:
    srv.shutdown()

# the config.yaml block alone (no Platform settings) is what source() reports
from mikromon import web_telegram  # noqa: E402
check("source() says config when only config.yaml has it",
      web_telegram.source(AuthStore(os.path.join(site, "a2.db")),
                          TelegramConfig("t", ["1"])) == "config")

sys.exit(1 if failures else 0)
