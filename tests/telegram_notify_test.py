"""Telegram alert notifier: what is sent, what is dropped, and that the bot
token never reaches a log line.

Run:  ./.venv/bin/python tests/telegram_notify_test.py
"""
from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon.alert import Alert, Severity  # noqa: E402
from mikromon.auth import AuthStore  # noqa: E402
from mikromon.config import load_config  # noqa: E402
from mikromon.notify import build_notifiers  # noqa: E402
from mikromon.notify.telegram import (TelegramConfig, TelegramNotifier,  # noqa: E402
                                      effective_telegram, format_message,
                                      parse_telegram)

failures = []


def check(name, ok):
    print(("PASS: " if ok else "FAIL: ") + name)
    if not ok:
        failures.append(name)


class FakeOpener:
    def __init__(self, fail_for=()):
        self.fail_for, self.calls = set(fail_for), []

    def __call__(self, req, timeout=10):
        body = json.loads(req.data)
        if body["chat_id"] in self.fail_for:
            raise RuntimeError("boom")
        self.calls.append((req.full_url, body))
        return types.SimpleNamespace(read=lambda: b'{"ok": true}')


def alert(sev=Severity.CRITICAL, **kw):
    return Alert(device="r1", key="wan_down", severity=sev,
                 title="Primary WAN down", cause="no ping", **kw)


def settings(ids, sev=Severity.WARNING):
    return {"bot_token": "111:TOKEN", "chat_ids": ids, "min_severity": sev}


class Grab(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.msgs = []

    def emit(self, record):
        self.msgs.append(record.getMessage())


grab = Grab()
logging.getLogger("mikromon").addHandler(grab)
logging.getLogger("mikromon").setLevel(logging.DEBUG)

# 1 a critical alert is posted to sendMessage
f = FakeOpener()
TelegramNotifier(settings=settings(["42"]), opener=f).send([alert()])
url, body = f.calls[0] if f.calls else ("", {})
check("one request to /bot<token>/sendMessage",
      len(f.calls) == 1 and url.endswith("/bot111:TOKEN/sendMessage"))
check("body has the chat id and the alert text",
      body.get("chat_id") == "42" and "Primary WAN down" in body.get("text", "")
      and "no ping" in body.get("text", ""))

# 2 below the minimum severity -> nothing sent
f = FakeOpener()
TelegramNotifier(settings=settings(["42"]), opener=f).send([alert(Severity.INFO)])
check("INFO alert is dropped at min WARNING", f.calls == [])

# 3 recovery
f = FakeOpener()
TelegramNotifier(settings=settings(["42"]), opener=f).send([alert(recovery=True)])
check("recovery says RESOLVED", f.calls and "RESOLVED" in f.calls[0][1]["text"])

# 4 one bad chat does not stop the other, send() never raises, send_test() does
f = FakeOpener(fail_for={"1"})
n = TelegramNotifier(settings=settings(["1", "2"]), opener=f)
try:
    n.send([alert()])
    raised = False
except Exception:  # noqa: BLE001
    raised = True
check("send() does not raise on a failing chat", not raised)
check("the other chat still got the message",
      [b["chat_id"] for _u, b in f.calls] == ["2"])
try:
    n.send_test()
    raised = False
except RuntimeError:
    raised = True
check("send_test() raises so the button can show the error", raised)

# 5 the token is never logged
check("a failure was logged", any("failed" in m for m in grab.msgs))
check("the token never appears in a log line",
      not any("TOKEN" in m for m in grab.msgs))

# 6 nothing configured
f = FakeOpener()
n = TelegramNotifier(settings={}, opener=f)
n.send([alert()])
check("no settings -> no request", f.calls == [])
try:
    n.send_test()
    raised = False
except RuntimeError:
    raised = True
check("no settings -> send_test raises", raised)

# 7 effective_telegram: DB wins, config is the fallback, disabled switches off


class FakeAuth:
    def __init__(self, d):
        self.d = d

    def get_setting(self, key):
        return self.d


fb = TelegramConfig("fbtoken", ["9"])
r = effective_telegram(FakeAuth({"bot_token": "t", "chat_ids": "1, 2",
                                 "min_severity": "CRITICAL"}), fb)
check("DB settings win over config", r["bot_token"] == "t")
check("chat ids split on commas", r["chat_ids"] == ["1", "2"])
check("severity parsed", r["min_severity"] == Severity.CRITICAL)
check("config is the fallback", effective_telegram(FakeAuth(None), fb)["bot_token"] == "fbtoken")
check("disabled in Platform admin -> off",
      effective_telegram(FakeAuth({"bot_token": "t", "chat_ids": ["1"],
                                   "enabled": False}), fb) is None)
check("nothing anywhere -> None", effective_telegram(None, None) is None)

# 8 long messages are cut
m = format_message([Alert(device="r1", key="k", severity=Severity.CRITICAL,
                          title="A" * 5000)])
check("message is capped at 4000 chars", len(m) <= 4000 and m.endswith("…"))

# 9 the YAML block
check("chat_id number becomes a list of str",
      parse_telegram({"bot_token": "x", "chat_id": 123}).chat_ids == ["123"])
check("no chat id -> off", parse_telegram({"bot_token": "x"}) is None)
check("no block -> off", parse_telegram(None) is None)

# 10 wiring: build_notifiers and the sealed DB round trip
cfg = types.SimpleNamespace(smtp=None, outbox_dir=None, telegram=None, auth_db=None)
check("not configured -> no Telegram notifier",
      not any(isinstance(x, TelegramNotifier) for x in build_notifiers(cfg)))
cfg.telegram = fb
check("configured -> Telegram notifier added",
      any(isinstance(x, TelegramNotifier) for x in build_notifiers(cfg)))

d = tempfile.mkdtemp()
a = AuthStore(os.path.join(d, "auth.db"))
a.set_setting("telegram", {"bot_token": "111:SEALME", "chat_ids": ["1"]})
raw = a.db.execute("SELECT value FROM platform_settings WHERE key='telegram'").fetchone()[0]
check("token is sealed at rest", "SEALME" not in raw)
check("token round-trips", a.get_setting("telegram")["bot_token"] == "111:SEALME")
a.close()

yml = os.path.join(d, "c.yaml")
with open(yml, "w") as fh:
    fh.write("devices:\n  - name: r1\n    host: 10.0.0.1\n    username: a\n"
             "    password: b\ntelegram:\n  bot_token: \"9:X\"\n  chat_id: 55\n")
c = load_config(yml)
check("load_config reads the telegram block",
      c.telegram is not None and c.telegram.chat_ids == ["55"])

sys.exit(1 if failures else 0)
