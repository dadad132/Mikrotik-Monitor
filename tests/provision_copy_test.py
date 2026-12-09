"""Provision tab: the one-line command, and the single-use script link.

Run:  ./.venv/bin/python tests/provision_copy_test.py
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mikromon import provision_link as p  # noqa: E402
from mikromon.web import _render_device_provision  # noqa: E402

failures = []


def check(name, ok):
    print(("PASS: " if ok else "FAIL: ") + name)
    if not ok:
        failures.append(name)


check("link lives 30 minutes", p.TTL == 1800)
hub = {}
t = p.new_token(hub, "r1", "SCRIPT", now=1000)
check("tokens are long and do not name the device", len(t) >= 24 and "r1" not in t)
check("script comes back once", p.take_script(hub, t, now=1001) == "SCRIPT")
check("...and only once", p.take_script(hub, t, now=1002) is None)
t = p.new_token(hub, "r1", "S", now=1000)
check("expired after 30 minutes -> None", p.take_script(hub, t, now=1000 + 1801) is None)
check("...and the entry is gone", t not in hub["prov_scripts"])
t_old = p.new_token(hub, "r1", "S", now=1000)
t_new = p.new_token(hub, "r2", "S", now=1000 + 5000)
check("old entries are pruned on the next token",
      t_old not in hub["prov_scripts"] and t_new in hub["prov_scripts"])
check("two tokens differ", p.new_token({}, "a", "s") != p.new_token({}, "a", "s"))

check("token from a good path", p.token_from_path("/provision/s/abc_D-9.rsc") == "abc_D-9")
check("path traversal refused", p.token_from_path("/provision/s/../x.rsc") is None)
check("empty token refused", p.token_from_path("/provision/s/.rsc") is None)
check("other paths refused", p.token_from_path("/other") is None)
check("wrong extension refused", p.token_from_path("/provision/s/abc.txt") is None)

url = p.fetch_url("https://srv.example/", "T")
check("fetch url", url == "https://srv.example/provision/s/T.rsc")
one = p.one_liner(url)
check("one-liner fetches then imports",
      one.startswith('/tool fetch url="https://srv.example/provision/s/T.rsc"')
      and "/import file-name=mkm.rsc" in one)
check("certificate checking is on by default", "check-certificate=no" not in one)
check("...and off only when asked", "check-certificate=no" in p.one_liner(url, True))

html = p.copy_block(url, "<pre>FULL</pre>")
check("block has the command box and a Copy button",
      'id="mkm-cmd"' in html and "mkmCopy(this)" in html and ">Copy<" in html)
check("full script is inside a closed <details>",
      "<details>" in html and html.index("<pre>FULL</pre>") > html.index("<details>")
      and "<details open" not in html)
check("quotes in the command are escaped", "&quot;" in html)

page = _render_device_provision(
    "r1", {"username": "a", "role": "owner", "is_superadmin": True}, {"host": "10.0.0.1"}, "csrf",
    script="SECRET-SCRIPT", creds={"user": "u", "pwd": "p"},
    fetch_url=url, fetch_insecure=False)
check("provision page shows the one-liner",
      "/tool fetch url=" in page and "mkmCopy" in page)
check("the script is only inside the toggle",
      "SECRET-SCRIPT" in page and page.index("SECRET-SCRIPT") > page.index("<details>"))
page2 = _render_device_provision(
    "r1", {"username": "a", "role": "owner", "is_superadmin": True}, {"host": "10.0.0.1"}, "csrf",
    script="SECRET-SCRIPT", creds={"user": "u", "pwd": "p"},
    fetch_url=url, fetch_insecure=True)
check("insecure flag reaches the command", "check-certificate=no" in page2)
page3 = _render_device_provision(
    "r1", {"username": "a", "role": "owner", "is_superadmin": True}, {"host": "10.0.0.1"}, "csrf",
    script="SECRET-SCRIPT", creds={"user": "u", "pwd": "p"})
check("without a link the old layout stays", "<pre" in page3 and "mkm-cmd" not in page3)

node = shutil.which("node")
if node:
    js = p.COPY_JS.replace("<script>", "").replace("</script>", "")
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
        fh.write(js)
    rc = subprocess.run([node, "--check", fh.name]).returncode
    check("copy JS parses", rc == 0)
else:
    print("note: node not installed, JS syntax check skipped")

sys.exit(1 if failures else 0)
