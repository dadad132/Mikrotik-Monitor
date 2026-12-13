"""Security / 'strange activity' monitoring.

Sources, all read-only:
  * /log           — failed logins, successful logins, user add/remove.
  * /user/active   — currently logged-in sessions (detect NEW admin sessions).
  * /system/history— configuration changes (the RouterOS undo buffer).

De-duplication: every interesting item gets a stable signature stored in state,
so the same log line is never alerted twice — even across restarts. On the very
first poll of a device we *seed* the signatures silently, so you are not flooded
with the entire pre-existing log buffer when the monitor starts. A later poll
whose buffer does not continue from those remembered lines (the ring rotated
past them, or the remembered list was lost) is seeded the same way: only lines
that show up after one we have already handled are new.

The monitor's own API logins are not events. Each poll, and each config push,
opens a RouterOS API session from the hub (often 10.10.0.1, which is outside
the site's LAN) and RouterOS writes a fresh /log line for it. Those lines are
the accounts in `username` and `push_username` logging in via api. They are
remembered and never alerted. A different user, or the same user over Winbox,
SSH, or WebFig, still is.
"""
from __future__ import annotations

import re

from ..alert import Severity
from ..util import ip_in_subnets, short_hash
from .base import Check

_SEEN_CAP = 800  # max remembered signatures per stream
_USER_RE = re.compile(r"\buser\s+(\S+)", re.I)
_VIA_RE = re.compile(r"\bvia\s+(\S+)", re.I)


def _remember(mem: dict, stream: str, sig: str) -> bool:
    """Return True if `sig` is new for `stream`, recording it. Bounded."""
    seen = mem.setdefault(stream, [])
    if sig in seen:
        return False
    seen.append(sig)
    if len(seen) > _SEEN_CAP:
        del seen[: len(seen) - _SEEN_CAP]
    return True


def _source_ip(message: str) -> str:
    m = re.search(r"from\s+([0-9a-fA-F:.]+)", message)
    return m.group(1) if m else ""


def _log_user(message: str) -> str:
    m = _USER_RE.search(message or "")
    return m.group(1) if m else ""


def _via_name(text: str) -> str:
    m = _VIA_RE.search(text or "")
    return m.group(1).lower().rstrip(".,;") if m else ""


def _is_api_via(via: str) -> bool:
    """RouterOS reports the API as 'api' and, on some versions, 'api-ssl'."""
    v = (via or "").strip().lower()
    return v == "api" or v.startswith("api-")


def _own_accounts(dev) -> set:
    names = set()
    for attr in ("username", "push_username"):
        name = str(getattr(dev, attr, "") or "").strip()
        if name:
            names.add(name)
    return names


def _own_api_login(dev, user: str, via: str) -> bool:
    """True when this is our own monitoring or push account over the API.

    Compared exactly: RouterOS usernames are case-sensitive, and a lookalike
    account is precisely the sort of login this check exists to report.
    """
    who = (user or "").strip()
    return bool(who) and who in _own_accounts(dev) and _is_api_via(via)


class SecurityCheck(Check):
    flags = ("security",)
    requires = ("log", "history", "active", "users")
    name = "security"

    def run(self, snap, dev, ctx) -> None:
        mem = ctx.memory("security")
        seeding = not mem.get("initialized")

        self._scan_log(snap, dev, ctx, mem, seeding)
        self._scan_users(snap, dev, ctx, mem, seeding)
        self._scan_sessions(snap, dev, ctx, mem, seeding)
        self._scan_history(snap, ctx, mem, seeding)

        mem["initialized"] = True

    # ----- /log -------------------------------------------------------------
    def _scan_log(self, snap, dev, ctx, mem, seeding):
        classified = []
        for row in snap.rows("log")[-300:]:
            topics = str(row.get("topics", "")).lower()
            message = str(row.get("message", ""))
            low = message.lower()
            sig = short_hash(row.get("time"), topics, message)

            sev = None
            title = None
            cause = ""
            own_api = False
            if "login failure" in low or ("login" in low and "failure" in low):
                sev = Severity.WARNING
                src = _source_ip(message)
                title = "Failed login attempt" + (f" from {src}" if src else "")
                cause = ("Someone tried to authenticate and failed. Repeated "
                         "failures may indicate a brute-force attempt.")
            elif "account" in topics and "logged in" in low:
                src = _source_ip(message)
                user = _log_user(message)
                via = _via_name(message)
                own_api = _own_api_login(dev, user, via)
                external = src and not ip_in_subnets(src, dev.lan_subnets)
                sev = Severity.WARNING if external else Severity.INFO
                title = "Admin login" + (f" from {src}" if src else "")
                cause = ("Login originated from outside the configured LAN "
                         "subnets." if external else "Administrative login.")
            elif ("user" in low and ("added" in low or "removed" in low)
                  and "account" in topics):
                sev = Severity.WARNING
                title = "User account changed"
                cause = "A RouterOS user account was added or removed."

            if sev is None:
                continue
            classified.append((sig, sev, title, cause, message, topics, own_api))

        # No remembered list yet (first poll, or the list was lost) means
        # every line in this buffer is pre-existing. So does a buffer that
        # shares nothing with the list we do have: those lines are not a
        # continuation of what we already handled, and announcing them would
        # re-send the router's old log.
        had_log = "log" in mem
        seen = mem.setdefault("log", [])
        known = set(seen)
        last_known = -1
        for i, item in enumerate(classified):
            if item[0] in known:
                last_known = i
        absorb = seeding or not had_log or (last_known < 0 and bool(known))

        for i, (sig, sev, title, cause, message, topics, own_api) in enumerate(
                classified):
            if not _remember(mem, "log", sig):
                continue
            # At or before a line we have already handled: still in the
            # buffer, but not new. Covers a signature that fell out of the
            # remembered list while the line itself had not yet rotated away.
            if absorb or i <= last_known:
                continue
            if own_api:
                continue
            ctx.event(sig_key(sig), sev, title, detail=message, cause=cause,
                      facts={"topics": topics})

    # ----- /user (the account list, not sessions) ---------------------------
    def _scan_users(self, snap, dev, ctx, mem, seeding):
        """A login appearing on the router that was not there last poll.

        Read from /user directly rather than inferred from log lines. The log
        was the only source before, which meant the detection depended on the
        router still holding the relevant entry -- /log is a small ring buffer
        that a busy router overwrites in minutes, and the wording varies
        between RouterOS versions. The account list is the fact itself.

        Removal of somebody else's account is deliberately not alerted:
        that is usually us or the operator tidying up, and pairing every add
        with a remove alert is how people learn to filter the whole lot.

        OUR OWN account is the exception, and it is not a small one. Losing
        it ends the monitoring and the ability to put it back, and it is the
        first thing an intruder with full access removes.
        """
        if "users" in snap.errors or "users" not in snap.data:
            return                      # not read this poll; say nothing
        current = {}
        for row in snap.rows("users"):
            nm = str(row.get("name", "")).strip()
            if nm:
                current[nm] = str(row.get("group", "") or "")

        if not current:
            # A router always has at least the login this poll read it with,
            # so an empty list is a read that went wrong, never every account
            # deleted at once. Storing it is what turned one bad read into
            # "New login" alerts for every long-standing account on the next
            # good one. Kept out of the stored list, and said once per run of
            # bad reads so it can be seen without flooding Recent activity.
            if not mem.get("users_unreadable"):
                mem["users_unreadable"] = True
                ctx.event(
                    "login_list_unreadable", Severity.INFO,
                    "Login list read back empty; ignored",
                    cause=("The router answered the request for its "
                           "accounts with no accounts at all, which cannot "
                           "be right: the dashboard was logged in with one "
                           "to ask. The list from the last good read was "
                           "kept, so nothing is reported as a new login "
                           "when the next read succeeds. The router's own "
                           "accounts are not affected. If this keeps "
                           "appearing, the link to this router is dropping "
                           "replies."),
                )
            return
        mem.pop("users_unreadable", None)

        known = set(mem.get("router_users", []))
        # No stored list to compare against -- never had a good read, or
        # one bad read was stored by an older version -- means nothing on
        # this read can be called new. Taken as the starting list instead.
        if not seeding and known:
            # Removals are otherwise ignored on purpose (see the docstring),
            # but OUR OWN account going is the single most consequential
            # change anyone can make to a router we manage: it ends both the
            # monitoring and the ability to put it back. Seen live, where it
            # was silent -- the router just began failing to authenticate,
            # which reads exactly like a password drifting out of step.
            ours = {str(getattr(dev, "username", "") or "").strip(),
                    str(getattr(dev, "push_username", "") or "").strip()}
            ours.discard("")
            for nm in sorted(ours & (known - set(current))):
                ctx.event(
                    f"router_user_gone:{nm}", Severity.CRITICAL,
                    f"The monitoring login '{nm}' was DELETED from this router",
                    cause=(f"'{nm}' is the account this dashboard uses to "
                           f"read and configure the router. It existed at "
                           f"the last check and is gone now, so monitoring "
                           f"and remote changes have both stopped. If nobody "
                           f"removed it deliberately, treat it as a "
                           f"compromise: whoever did it has full access and "
                           f"has just removed the thing that would notice. "
                           f"Re-run Provision from this device's page to "
                           f"recreate the login on the router and store the "
                           f"new password here in one step."),
                    facts={"user": nm},
                )
            for nm, group in sorted(current.items()):
                if nm in known:
                    continue
                grp = f" in group '{group}'" if group else ""
                ctx.event(
                    f"router_user:{nm}", Severity.WARNING,
                    f"New login '{nm}' created on the router",
                    cause=(f"A RouterOS account{grp} appeared that was not "
                           f"there at the last check. If you did not create "
                           f"it, treat this as a compromise: someone with "
                           f"access has given themselves a way back in that "
                           f"survives a password change."),
                    facts={"user": nm, "group": group},
                )
        mem["router_users"] = sorted(current)

    # ----- /user/active -----------------------------------------------------
    def _scan_sessions(self, snap, dev, ctx, mem, seeding):
        current = {}
        for row in snap.rows("active"):
            name = str(row.get("name", ""))
            address = str(row.get("address", ""))
            via = str(row.get("via", ""))
            sig = short_hash(name, address, via)
            current[sig] = (name, address, via)

        # No stored session list means this is the baseline, even when the
        # rest of the check has already been initialized: the sessions that
        # are open right now were not observed appearing.
        had_sessions = "sessions" in mem
        previous = set(mem.get("sessions", []))
        for sig, (name, address, via) in current.items():
            if sig in previous:
                continue
            if not seeding and had_sessions and not _own_api_login(dev, name, via):
                external = address and not ip_in_subnets(address, dev.lan_subnets)
                sev = Severity.WARNING if external else Severity.INFO
                where = f" from {address}" if address else ""
                how = f" via {via}" if via else ""
                ctx.event(
                    sig_key("sess", sig), sev,
                    f"New session: user '{name}'{where}{how}",
                    cause=("Session opened from outside the LAN." if external
                           else "A new management session was opened."),
                    facts={"user": name, "address": address, "via": via},
                )
        mem["sessions"] = list(current.keys())

    # ----- /system/history --------------------------------------------------
    def _scan_history(self, snap, ctx, mem, seeding):
        for row in snap.rows("history"):
            action = str(row.get("action", "")).strip()
            by = str(row.get("by", "")).strip()
            if not action:
                continue
            sig = short_hash(row.get(".id"), action, by, row.get("message"))
            if not _remember(mem, "history", sig):
                continue
            if seeding:
                continue
            desc = action + (f" by {by}" if by else "")
            ctx.event(
                sig_key("hist", sig), Severity.INFO,
                f"Configuration changed: {desc}",
                detail=str(row.get("message", "")),
                cause="A configuration change was recorded in the RouterOS "
                      "history (undo) buffer.",
            )


def sig_key(*parts) -> str:
    """A condition key that is unique per event (keeps alerts independent)."""
    return "security:" + ":".join(str(p) for p in parts)
