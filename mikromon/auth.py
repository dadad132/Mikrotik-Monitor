"""User accounts, companies (orgs) and per-user device authorization.

Stores companies and users in a small SQLite DB. Passwords are salted +
PBKDF2-hashed (stdlib, no dependencies). The model is multi-tenant:

  * An **organisation** (company) is the tenant boundary. Devices belong to
    exactly one org; nobody ever sees another org's devices or users.
  * A user belongs to one org and has a role:
      - "owner"  -> created/owns the company; manages its members and which
                    devices each may see; sees every device in the org.
      - "member" -> sees only the devices the owner allocated (a list, or "*"
                    meaning all of the org's devices).
  * **Login identifier:** new accounts sign in by **email** (self-signup
    creates a company with the new account as its owner). **Existing/legacy
    accounts keep their username** and may sign in with EITHER their username
    or an email they add later — so upgrading never locks anyone out. A user
    therefore has an optional `username` and an optional `email`; at least one
    is set and either one works as a login.

Data isolation is enforced at the web layer: every response is filtered to the
user's org and then to `allowed_devices(...)`, so tenants stay separated.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time

from . import vault

_ITERATIONS = 200_000

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_DIGITS_RE = re.compile(r"\d")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL,
    plan    TEXT NOT NULL DEFAULT 'free',
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY,
    username   TEXT UNIQUE,                       -- legacy login id; NULL for
                                                  -- new (email-only) accounts
    email      TEXT UNIQUE,                       -- login id for new accounts;
                                                  -- legacy accounts may add one
    phone      TEXT,                              -- collected at signup to deter abuse
    pw_hash    TEXT NOT NULL,
    salt       TEXT NOT NULL,
    iterations INTEGER NOT NULL,
    role       TEXT NOT NULL DEFAULT 'member',   -- 'owner' | 'member'
    org_id     INTEGER NOT NULL,
    devices    TEXT NOT NULL DEFAULT '[]',        -- JSON list, or the string "*"
    created    REAL NOT NULL
);
"""


REPORT_INTERVALS = {"weekly": 7 * 86400, "biweekly": 14 * 86400, "monthly": 30 * 86400}

# How often to repeat what is still offline. Twelve hours means a fault that
# starts overnight is on somebody's screen by morning, and one that starts in
# the morning is repeated before the end of the day -- without being frequent
# enough to become something people filter.
OUTAGE_REMINDER_SECONDS = 12 * 3600
# Signing up: the code emailed to the address, how long it lasts, how many
# wrong tries it takes, and how often one address can be sent one.
OTP_TTL = 15 * 60
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN = 60
OTP_MAX_SENDS_PER_HOUR = 5
# Codes sent to ANY address. A sign-up form is a way to make this server
# email whoever a bot names; sent to spam-trap addresses in bulk, those
# emails got the domain on Spamhaus's blocklist (Nov 2026). Real sign-ups
# are a handful a day, so these only ever stop a flood.
OTP_MAX_SENDS_ALL_PER_HOUR = 30
OTP_MAX_SENDS_ALL_PER_DAY = 150
# Resetting a forgotten password: a link emailed to the address, how long
# it lasts, and how often one address (or the whole site) can be sent one.
# Same numbers as the sign-up codes, on their own tables, so a flood of
# reset requests cannot starve sign-ups and the other way around.
RESET_TTL = 60 * 60
RESET_MAX_SENDS_PER_HOUR = 5
RESET_MAX_SENDS_ALL_PER_HOUR = 30
RESET_MAX_SENDS_ALL_PER_DAY = 150
# One machine asking for resets for many accounts.
RESET_IP_MAX = 30
RESET_IP_WINDOW = 900
# "Still on the backup line" reminders: the choices offered, and the default
# for a company that never picked one.
BACKUP_REMINDER_CHOICES = (0, 1, 2, 4, 8, 12)
BACKUP_REMINDER_DEFAULT_HOURS = 2
# The AI monitor's platform settings (Platform admin -> AI monitor). The key
# is stored like the SMTP password: this database is the server's secrets.
AI_DEFAULTS = {
    "enabled": False,
    # What looks online: "news" (Google News headlines; no AI, no key, no
    # cost), "gemini" (Google; cheap, with a free daily allowance of
    # searches) or "claude" (Anthropic).
    "provider": "news",
    "gemini_api_key": "",
    "gemini_model": "gemini-2.5-flash",
    "api_key": "",          # the Claude (Anthropic) key
    "web_search": True,
    "max_searches": 3,      # per check
    "daily_limit": 40,      # checks per day, across every company
    "country": "ZA",        # localises the search
    "timezone": "Africa/Johannesburg",
}


# Distinguishes "leave the pending connect code alone" from "clear it".
_UNSET = object()


def _org_id_value(value):
    """A company id, or None. True is not company 1."""
    if isinstance(value, bool) or value is None or value == "":
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def _next_report_due(schedule: str, from_ts: float | None = None) -> float | None:
    """Return the unix timestamp when the next scheduled report should fire."""
    secs = REPORT_INTERVALS.get(schedule)
    if secs is None:
        return None
    return (from_ts or time.time()) + secs


def hash_password(password: str, salt: bytes | None = None,
                  iterations: int = _ITERATIONS):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return salt.hex(), dk.hex(), iterations


def _verify(password: str, salt_hex: str, hash_hex: str, iterations: int) -> bool:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                             bytes.fromhex(salt_hex), iterations)
    return hmac.compare_digest(dk.hex(), hash_hex)


class AuthError(Exception):
    pass


def address_group(ip: str) -> str:
    """The unit an address is counted in for login limits: an IPv4 address
    itself, an IPv6 address's /64. One home or office gets a whole /64 and
    can use a fresh address from it for every try, so counting single IPv6
    addresses would let one machine dodge every per-address limit."""
    ip = (ip or "").strip()
    if ":" not in ip:
        return ip
    import ipaddress
    try:
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    except ValueError:
        return ip


class AuthStore:
    # Settings holding a password or a key: sealed at rest (vault.py).
    _SEALED_SETTINGS = frozenset({"smtp", "yoco", "ai", "nextdns",
                                  "paylink_secret", "offsite", "telegram"})

    def __init__(self, path: str):
        self.path = path
        self._dir = os.path.dirname(os.path.abspath(path))
        self._lock = threading.Lock()
        self._login_fails: dict = {}
        self._acct_fails: dict = {}      # login -> [failure times]
        self._ip_fails: dict = {}        # address -> [failure times]
        self.db = sqlite3.connect(path, check_same_thread=False)
        # WAL avoids "database is locked" when the engine thread reads while
        # the web thread writes.
        self.db.execute("PRAGMA journal_mode=WAL")
        self._ensure_schema()
        # Where each login has signed in from: a sign-in from an address it
        # has never used is emailed to its owner, and an address it has used
        # is never locked out by somebody else's guessing.
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS login_history ("
            "user_id INTEGER NOT NULL, ip TEXT NOT NULL, agent TEXT NOT NULL "
            "DEFAULT '', first REAL NOT NULL, last REAL NOT NULL, "
            "count INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (user_id, ip))")
        self.db.commit()

    # ----- schema / migration ----------------------------------------------
    def _columns(self, table: str) -> list:
        return [r[1] for r in
                self.db.execute(f"PRAGMA table_info({table})").fetchall()]

    def _ensure_schema(self) -> None:
        have = self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchone() is not None
        if have:
            cols = self._columns("users")
            if "email" not in cols:
                self._migrate_legacy()        # original single-tenant (username)
            elif "username" not in cols or "id" not in cols:
                self._migrate_intermediate()  # email-keyed multi-tenant build
        self.db.executescript(_SCHEMA)
        self.db.commit()
        # Additive column migrations — safe to run every startup.
        self._add_col_if_missing("users", "phone", "TEXT")
        # Which first-visit tips this person has already dismissed. Per user
        # rather than in the browser, so someone who signs in from the office
        # PC and then a laptop is not taught the same thing twice, and an
        # owner can put them back for a member who is struggling.
        self._add_col_if_missing("users", "seen_tips",
                                 "TEXT NOT NULL DEFAULT '[]'")
        # Opt-in per person, so a member allocated three branches can be told
        # when one of THOSE goes down without also being told about every
        # other site in the company.
        self._add_col_if_missing("users", "alert_optin",
                                 "INTEGER NOT NULL DEFAULT 0")
        self._add_col_if_missing("users", "is_superadmin",
                                 "INTEGER NOT NULL DEFAULT 0")
        # Which Terms & Conditions this person accepted, and when. Recorded
        # at signup; payments record their own acceptance on the order.
        self._add_col_if_missing("users", "terms_version", "TEXT")
        self._add_col_if_missing("users", "terms_accepted", "REAL")
        self._add_col_if_missing("orgs", "plan", "TEXT NOT NULL DEFAULT 'free'")
        self._add_col_if_missing("orgs", "contact", "TEXT")
        self._add_col_if_missing("orgs", "phone", "TEXT")
        self._add_col_if_missing("orgs", "address", "TEXT")
        self._add_col_if_missing("orgs", "vat_number", "TEXT")
        self._add_col_if_missing("orgs", "alert_emails", "TEXT NOT NULL DEFAULT '[]'")
        # Per-org Telegram alerts. The bot token is the platform one (sealed
        # under platform_settings "telegram"); only the org's own chat ids,
        # whether alerts are on, and a short-lived connect code live here.
        # Chat ids are not a secret the way a bot token is, but the connect
        # code is a one-time claim, so the whole blob is sealed at rest.
        self._add_col_if_missing("orgs", "telegram", "TEXT NOT NULL DEFAULT ''")
        self._add_col_if_missing("orgs", "report_schedule",
                                 "TEXT NOT NULL DEFAULT 'none'")
        self._add_col_if_missing("orgs", "report_next_due", "REAL")
        # When this org was last told what is still down. Separate from the
        # scheduled report because it answers a different question: the
        # report summarises a period, this one repeats a fault.
        self._add_col_if_missing("orgs", "outage_reminded", "REAL")
        # The AI monitor: how often to repeat "still on the backup line" while
        # a site runs on it (NULL = the default, 0 = never), and whether to
        # send the follow-up "possible cause" email once it has looked online.
        self._add_col_if_missing("orgs", "backup_reminder_hours", "INTEGER")
        self._add_col_if_missing("orgs", "cause_emails", "INTEGER")
        # Two-factor sign-in (totp.py). The secret is sealed at rest; the
        # last step used stops a code being replayed; recovery codes are
        # kept only as hashes.
        self._add_col_if_missing("users", "totp_secret", "TEXT")
        self._add_col_if_missing("users", "totp_on",
                                 "INTEGER NOT NULL DEFAULT 0")
        self._add_col_if_missing("users", "totp_step",
                                 "INTEGER NOT NULL DEFAULT 0")
        self._add_col_if_missing("users", "totp_recovery", "TEXT")
        self._add_col_if_missing("orgs", "require_2fa",
                                 "INTEGER NOT NULL DEFAULT 0")
        # Platform-wide key/value settings (e.g. the SMTP relay the superadmin
        # configures from the dashboard instead of editing config.yaml).
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS platform_settings ("
            "key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self._pending_tables()
        self._password_reset_tables()
        self._api_key_tables()
        self.db.commit()
        self._seal_settings()

    def _seal_settings(self) -> None:
        """Seal any secret setting still stored in plain text."""
        for key in self._SEALED_SETTINGS:
            row = self.db.execute(
                "SELECT value FROM platform_settings WHERE key = ?",
                (key,)).fetchone()
            if not row:
                continue
            try:
                stored = json.loads(row[0])
            except (ValueError, TypeError):
                continue
            if not vault.is_sealed(stored):
                self.set_setting(key, stored)

    def _add_col_if_missing(self, table: str, col: str, col_def: str) -> None:
        try:
            if col not in self._columns(table):
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")
                self.db.commit()
        except Exception as exc:
            import logging as _log
            _log.getLogger(__name__).warning(
                "Could not add column %s.%s: %s", table, col, exc)

    def _migrate_legacy(self) -> None:
        """Upgrade the original single-tenant schema (username-keyed, role
        admin/user, no orgs). Everyone moves into one "Default" company; old
        admins become owners, others members. Usernames are KEPT (email NULL),
        so legacy logins keep working and an email can be added later."""
        old = self.db.execute(
            "SELECT username, pw_hash, salt, iterations, role, devices, created "
            "FROM users").fetchall()
        self.db.execute("ALTER TABLE users RENAME TO users_legacy")
        self.db.executescript(_SCHEMA)
        now = time.time()
        self.db.execute("INSERT INTO orgs (id, name, created) VALUES (1, ?, ?)",
                        ("Default", now))
        for username, pw_hash, salt, iters, role, devices, created in old:
            self.db.execute(
                "INSERT INTO users (username, email, pw_hash, salt, iterations, "
                "role, org_id, devices, created) "
                "VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?)",
                (username, pw_hash, salt, iters,
                 "owner" if role == "admin" else "member", 1,
                 devices, created or now))
        self.db.execute("DROP TABLE users_legacy")
        self.db.commit()

    def _migrate_intermediate(self) -> None:
        """Upgrade the first multi-tenant build (email-keyed PK, no username/id
        columns) to the current schema (surrogate id + optional username). Orgs
        are preserved; each row keeps its email and becomes an email-only
        account (username NULL)."""
        old = self.db.execute(
            "SELECT email, pw_hash, salt, iterations, role, org_id, devices, "
            "created FROM users").fetchall()
        self.db.execute("ALTER TABLE users RENAME TO users_intermediate")
        self.db.executescript(_SCHEMA)        # orgs already exists (IF NOT EXISTS)
        for email, pw_hash, salt, iters, role, org_id, devices, created in old:
            self.db.execute(
                "INSERT INTO users (username, email, pw_hash, salt, iterations, "
                "role, org_id, devices, created) "
                "VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?)",
                (email, pw_hash, salt, iters, role, org_id, devices, created))
        self.db.execute("DROP TABLE users_intermediate")
        self.db.commit()

    # ----- mutations --------------------------------------------------------
    def signup(self, email: str, password: str, company: str,
               role: str = "owner", phone: str = "",
               hashed: tuple | None = None) -> int:
        """Self-service registration: create a new company + its owner.

        If no superadmin exists yet anywhere on this server (a fresh
        install), the new user becomes the platform superadmin immediately
        — the same "first one in" rule verify() applies on login, so a
        fresh server's very first signup reaches the Platform admin panel
        without needing a separate login step first. If a bootstrap email
        was pre-configured (get_superadmin_bootstrap_email), only a signup
        matching that exact email is eligible — everyone else just gets a
        normal company account, closing the "whoever signs up first wins
        superadmin" race on a server that's already publicly reachable.

        Returns the new org id.
        """
        email = _norm_email(email)
        company = (company or "").strip()
        if not company:
            raise AuthError("Company name cannot be empty.")
        # `hashed` is a password already hashed when the signup started
        # (start_signup): the plain one is never kept while a code is out.
        self._check_new_user(email, password, check_password=hashed is None)
        phone = _norm_phone(phone)
        salt, pw_hash, iters = hashed or hash_password(password)
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO orgs (name, plan, created) VALUES (?, 'free', ?)",
                (company, time.time()))
            assert cur.lastrowid is not None  # always set after a successful INSERT
            org_id = cur.lastrowid
            user_cur = self.db.execute(
                "INSERT INTO users (username, email, phone, pw_hash, salt, "
                "iterations, role, org_id, devices, created) "
                "VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (email, phone or None, pw_hash, salt, iters, _norm_role(role),
                 org_id, _dump_devices("*" if _norm_role(role) == "owner" else None),
                 time.time()))
            # Inlined (not _grant_first_superadmin(), which takes this same
            # lock and would deadlock re-entering it here).
            boot_email = self.get_setting("superadmin_bootstrap_email") or ""
            if (not boot_email or boot_email == email) and not self.db.execute(
                    "SELECT 1 FROM users WHERE is_superadmin = 1 LIMIT 1"
            ).fetchone():
                self.db.execute("UPDATE users SET is_superadmin = 1 WHERE id = ?",
                                (user_cur.lastrowid,))
            self.db.commit()
        return org_id

    def add_member(self, org_id: int, email: str, password: str,
                   role: str = "member", devices=None) -> None:
        """An owner adds a user to their own company. New members are
        email-only (no username)."""
        email = _norm_email(email)
        self._check_new_user(email, password)
        salt, pw_hash, iters = hash_password(password)
        with self._lock:
            self.db.execute(
                "INSERT INTO users (username, email, pw_hash, salt, iterations, "
                "role, org_id, devices, created) "
                "VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?)",
                (email, pw_hash, salt, iters, _norm_role(role), int(org_id),
                 _dump_devices(devices), time.time()))
            self.db.commit()

    def _check_new_user(self, email: str, password: str,
                        check_password: bool = True) -> None:
        if not email:
            raise AuthError("Email cannot be empty.")
        if not _EMAIL_RE.match(email):
            raise AuthError("Enter a valid email address.")
        if self.get_user(email):
            raise AuthError("An account with that email already exists.")
        if check_password and len(password) < 6:
            raise AuthError("Password must be at least 6 characters.")

    def set_password(self, identifier: str, password: str) -> None:
        if len(password) < 6:
            raise AuthError("Password must be at least 6 characters.")
        salt, pw_hash, iters = hash_password(password)
        self._update(self._require(identifier)["id"], pw_hash=pw_hash, salt=salt,
                     iterations=iters)

    def set_email(self, identifier: str, new_email: str) -> None:
        """Add or change an account's email (legacy username accounts use this
        to add one). The username, if any, is left untouched."""
        user = self._require(identifier)
        new_email = _norm_email(new_email)
        if not _EMAIL_RE.match(new_email):
            raise AuthError("Enter a valid email address.")
        clash = self.get_user(new_email)
        if clash and clash["id"] != user["id"]:
            raise AuthError("An account with that email already exists.")
        self._update(user["id"], email=new_email)

    def set_devices(self, identifier: str, devices) -> None:
        self._update(self._require(identifier)["id"],
                     devices=_dump_devices(devices))

    def set_role(self, identifier: str, role: str) -> None:
        self._update(self._require(identifier)["id"], role=_norm_role(role))

    def set_superadmin(self, identifier: str, value: bool) -> None:
        """Grant or revoke the platform superadmin flag directly — a manual
        override for when the normal "first one ever to sign up/log in"
        promotion didn't land on the account it should have (e.g. restoring
        a backup onto a server where a throwaway bootstrap account already
        holds it)."""
        self._update(self._require(identifier)["id"], is_superadmin=int(bool(value)))

    def delete_user(self, identifier: str) -> None:
        user = self.get_user(identifier)
        if not user:
            return
        with self._lock:
            self.db.execute("DELETE FROM users WHERE id = ?", (user["id"],))
            self.db.commit()

    def _require(self, identifier: str) -> dict:
        user = self.get_user(identifier)
        if not user:
            raise AuthError(f"No such user: {identifier!r}")
        return user

    def _update(self, user_id: int, **cols) -> None:
        sets = ", ".join(f"{k} = ?" for k in cols)
        with self._lock:
            self.db.execute(f"UPDATE users SET {sets} WHERE id = ?",
                            (*cols.values(), user_id))
            self.db.commit()

    # ----- queries ----------------------------------------------------------
    # ----- cross-company device shares ------------------------------------

    def _ensure_shares(self) -> None:
        """Create the shares table on first use.

        Added rather than shipped in the original schema, so an existing
        install takes the update without its database being rebuilt.
        """
        with self._lock:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS device_shares (
                    device     TEXT    NOT NULL,
                    email      TEXT    NOT NULL,
                    owner_org  INTEGER NOT NULL,
                    can_manage INTEGER NOT NULL DEFAULT 0,
                    created    REAL    NOT NULL,
                    created_by TEXT    NOT NULL,
                    PRIMARY KEY (device, email)
                );
                CREATE INDEX IF NOT EXISTS ix_shares_email
                    ON device_shares(email);
                CREATE INDEX IF NOT EXISTS ix_shares_org
                    ON device_shares(owner_org);
            """)
            self.db.commit()

    def share_device(self, device: str, email: str, owner_org: int,
                     can_manage: bool, created_by: str) -> None:
        """Give one person at another company access to one router.

        `owner_org` is the company that OWNS the router, recorded so a share
        can only ever be revoked by the company that granted it -- without
        it, anyone could withdraw anyone else's.
        """
        device = (device or "").strip()
        email = (email or "").strip().lower()
        if not device or not email:
            raise ValueError("a router and a person are both required")
        self._ensure_shares()
        with self._lock:
            self.db.execute(
                "INSERT INTO device_shares (device, email, owner_org, "
                "can_manage, created, created_by) VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(device, email) DO UPDATE SET "
                "can_manage=excluded.can_manage, owner_org=excluded.owner_org",
                (device, email, int(owner_org), 1 if can_manage else 0,
                 time.time(), str(created_by)))
            self.db.commit()

    def unshare_device(self, device: str, email: str, owner_org: int) -> bool:
        """Withdraw a share. Scoped to the granting company on purpose."""
        self._ensure_shares()
        with self._lock:
            cur = self.db.execute(
                "DELETE FROM device_shares WHERE device = ? AND email = ? "
                "AND owner_org = ?",
                ((device or "").strip(), (email or "").strip().lower(),
                 int(owner_org)))
            self.db.commit()
            return cur.rowcount > 0

    def shares_of_org(self, owner_org: int) -> list:
        """Every share this company has granted, so it can see and undo them.

        Access nobody can enumerate is access nobody revokes.
        """
        self._ensure_shares()
        rows = self.db.execute(
            "SELECT device, email, can_manage, created, created_by "
            "FROM device_shares WHERE owner_org = ? "
            "ORDER BY device, email", (int(owner_org),)).fetchall()
        return [{"device": r[0], "email": r[1], "can_manage": bool(r[2]),
                 "created": r[3], "created_by": r[4]} for r in rows]

    def shares_for_device(self, device: str) -> list:
        self._ensure_shares()
        rows = self.db.execute(
            "SELECT email, can_manage, created, created_by FROM device_shares "
            "WHERE device = ? ORDER BY email", ((device or "").strip(),)
        ).fetchall()
        return [{"email": r[0], "can_manage": bool(r[1]), "created": r[2],
                 "created_by": r[3]} for r in rows]

    def shares_for_user(self, email: str) -> dict:
        """{device: can_manage} for one person. {} when nothing is shared."""
        email = (email or "").strip().lower()
        if not email:
            return {}
        self._ensure_shares()
        rows = self.db.execute(
            "SELECT device, can_manage FROM device_shares WHERE email = ?",
            (email,)).fetchall()
        return {r[0]: bool(r[1]) for r in rows}

    # ----- two-factor sign-in --------------------------------------------------
    def _totp_row(self, identifier: str):
        user = self.get_user(identifier)
        if not user:
            raise AuthError(f"No such user: {identifier!r}")
        row = self.db.execute(
            "SELECT totp_secret, totp_on, totp_step, totp_recovery FROM users "
            "WHERE id = ?", (user["id"],)).fetchone()
        return user, row

    def totp_begin(self, identifier: str) -> str:
        """The secret to show for setting up two-factor: the one already
        waiting, or a new one. Two-factor stays off until a code from it
        is confirmed."""
        from . import totp
        user, row = self._totp_row(identifier)
        if row[1]:
            raise AuthError("Two-factor sign-in is already on.")
        secret = vault.unseal(row[0], self._dir) if row[0] else ""
        if not secret:
            secret = totp.new_secret()
            self._update(user["id"], totp_secret=vault.seal(secret, self._dir),
                         totp_step=0)
        return secret

    def totp_confirm(self, identifier: str, code: str,
                     now: float | None = None):
        """Turn two-factor on with a code from the waiting secret. Returns
        the recovery codes (shown once), or None if the code is wrong."""
        from . import totp
        user, row = self._totp_row(identifier)
        secret = vault.unseal(row[0], self._dir) if row[0] else ""
        step = totp.verify(secret, code, 0, now=now) if secret else 0
        if not step:
            return None
        codes = totp.recovery_codes()
        self._update(user["id"], totp_on=1, totp_step=step,
                     totp_recovery=json.dumps(
                         [totp.hash_code(c) for c in codes]))
        return codes

    def totp_check(self, identifier: str, code: str,
                   now: float | None = None) -> bool:
        """A code from the app, or one of the recovery codes (used up)."""
        from . import totp
        user, row = self._totp_row(identifier)
        if not row[1]:
            return False
        secret = vault.unseal(row[0], self._dir) if row[0] else ""
        step = totp.verify(secret, code, int(row[2] or 0), now=now)
        if step:
            self._update(user["id"], totp_step=step)
            return True
        hashes = json.loads(row[3] or "[]")
        h = totp.hash_code(code)
        if h in hashes:
            hashes.remove(h)
            self._update(user["id"], totp_recovery=json.dumps(hashes))
            return True
        return False

    def totp_new_recovery(self, identifier: str) -> list:
        from . import totp
        user, _row = self._totp_row(identifier)
        codes = totp.recovery_codes()
        self._update(user["id"], totp_recovery=json.dumps(
            [totp.hash_code(c) for c in codes]))
        return codes

    def totp_recovery_left(self, identifier: str) -> int:
        _user, row = self._totp_row(identifier)
        return len(json.loads(row[3] or "[]"))

    def totp_disable(self, identifier: str) -> None:
        user = self.get_user(identifier)
        if user:
            self._update(user["id"], totp_secret=None, totp_on=0,
                         totp_step=0, totp_recovery=None)

    def set_require_2fa(self, org_id: int, on: bool) -> None:
        with self._lock:
            self.db.execute("UPDATE orgs SET require_2fa = ? WHERE id = ?",
                            (int(bool(on)), int(org_id)))
            self.db.commit()

    def org_requires_2fa(self, org_id) -> bool:
        row = self.db.execute("SELECT require_2fa FROM orgs WHERE id = ?",
                              (int(org_id or 0),)).fetchone()
        return bool(row and row[0])

    # ----- transferring a router to another company -------------------------
    # An offer, not a move: the router lands in the other company's count
    # and on its bill, so its owner accepts it first. Until then it stays
    # where it is and keeps working.
    TRANSFER_TTL = 14 * 86400

    def _ensure_transfers(self) -> None:
        with self._lock:
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS device_transfers ("
                "device TEXT PRIMARY KEY, from_org INTEGER NOT NULL, "
                "to_org INTEGER NOT NULL, to_email TEXT NOT NULL, "
                "offered_by TEXT NOT NULL, created REAL NOT NULL, "
                "expires REAL NOT NULL)")
            self.db.commit()

    def offer_transfer(self, device: str, from_org: int, to_org: int,
                       to_email: str, offered_by: str,
                       now: float | None = None) -> None:
        self._ensure_transfers()
        now = now if now is not None else time.time()
        with self._lock:
            self.db.execute(
                "INSERT OR REPLACE INTO device_transfers VALUES (?,?,?,?,?,?,?)",
                (device, int(from_org), int(to_org), _norm_email(to_email),
                 offered_by, now, now + self.TRANSFER_TTL))
            self.db.commit()

    _TRANSFER_COLS = ("device", "from_org", "to_org", "to_email",
                      "offered_by", "created", "expires")

    def transfer_offer(self, device: str, now: float | None = None):
        """The open offer to transfer this router, or None."""
        self._ensure_transfers()
        now = now if now is not None else time.time()
        row = self.db.execute(
            "SELECT * FROM device_transfers WHERE device = ? AND expires > ?",
            (device, now)).fetchone()
        return dict(zip(self._TRANSFER_COLS, row)) if row else None

    def transfers_to(self, org_id: int, now: float | None = None) -> list:
        """Open offers of routers to this company, newest first."""
        self._ensure_transfers()
        now = now if now is not None else time.time()
        rows = self.db.execute(
            "SELECT * FROM device_transfers WHERE to_org = ? AND expires > ? "
            "ORDER BY created DESC", (int(org_id), now)).fetchall()
        return [dict(zip(self._TRANSFER_COLS, r)) for r in rows]

    def drop_transfer(self, device: str) -> None:
        self._ensure_transfers()
        with self._lock:
            self.db.execute("DELETE FROM device_transfers WHERE device = ?",
                            (device,))
            self.db.commit()

    def unallocate_device(self, org_id: int, device: str) -> None:
        """Take a router off the lists of the company's members it was
        allocated to -- it is not theirs to see once it has gone."""
        with self._lock:
            for uid, raw in self.db.execute(
                    "SELECT id, devices FROM users WHERE org_id = ?",
                    (int(org_id),)).fetchall():
                devs = _load_devices(raw)
                if isinstance(devs, list) and device in devs:
                    self.db.execute(
                        "UPDATE users SET devices = ? WHERE id = ?",
                        (_dump_devices([d for d in devs if d != device]), uid))
            self.db.commit()

    def delete_org(self, org_id: int) -> list:
        """Remove a company and every login in it, and any router shared
        with those logins. Returns the emails that were removed. Their
        sessions stop working at once: a session names a login, and the
        login is gone."""
        self._ensure_shares()
        org_id = int(org_id)
        with self._lock:
            emails = [r[0] for r in self.db.execute(
                "SELECT email FROM users WHERE org_id = ? AND email IS NOT NULL",
                (org_id,)).fetchall()]
            for e in emails:
                self.db.execute("DELETE FROM device_shares WHERE email = ?",
                                (e,))
            self.db.execute("DELETE FROM device_shares WHERE owner_org = ?",
                            (org_id,))
            self.db.execute("DELETE FROM users WHERE org_id = ?", (org_id,))
            self.db.execute("DELETE FROM orgs WHERE id = ?", (org_id,))
            self.db.commit()
        return emails

    def drop_shares_for_device(self, device: str) -> int:
        """Forget every share of a router. Called when it is deleted, so a
        name later reused by another company cannot inherit its guests."""
        self._ensure_shares()
        with self._lock:
            cur = self.db.execute(
                "DELETE FROM device_shares WHERE device = ?",
                ((device or "").strip(),))
            self.db.commit()
            return cur.rowcount

    def get_user(self, identifier: str) -> dict | None:
        """Look up by login identifier — matches EITHER email or username,
        case-insensitively."""
        ident = (identifier or "").strip().lower()
        if not ident:
            return None
        cur = self.db.execute(
            "SELECT id, username, email, pw_hash, salt, iterations, role, "
            "org_id, devices, created, is_superadmin, alert_optin, totp_on "
            "FROM users "
            "WHERE lower(email) = ? OR lower(username) = ? LIMIT 1",
            (ident, ident))
        row = cur.fetchone()
        if not row:
            return None
        # Carried on the user so can_see and allowed_devices stay pure
        # functions of what is in front of them. They are called from every
        # request path, including ones with no database handle to hand.
        try:
            shared = self.shares_for_user(row[2] or row[1])
        except Exception:  # noqa: BLE001 — never block a login over this
            import logging as _log
            _log.getLogger(__name__).exception(
                "could not read device shares for %s", row[2])
            shared = {}
        return {"id": row[0], "username": row[1], "email": row[2],
                "pw_hash": row[3], "salt": row[4], "iterations": row[5],
                "role": row[6], "org_id": row[7],
                "devices": _load_devices(row[8]), "created": row[9],
                "login": row[2] or row[1],
                "is_superadmin": bool(row[10]),
                "alert_optin": bool(row[11]),
                "totp_on": bool(row[12]),
                "shared": shared}

    def list_users(self, org_id: int | None = None) -> list:
        sql = ("SELECT id, username, email, role, org_id, devices, created, "
               "alert_optin, totp_on, is_superadmin FROM users")
        args: tuple = ()
        if org_id is not None:
            sql += " WHERE org_id = ?"
            args = (int(org_id),)
        sql += " ORDER BY COALESCE(email, username)"
        out = []
        for r in self.db.execute(sql, args).fetchall():
            d = {"id": r[0], "username": r[1], "email": r[2], "role": r[3],
                 "org_id": r[4], "devices": _load_devices(r[5]), "created": r[6],
                 "alert_optin": bool(r[7]), "totp_on": bool(r[8]),
                 "is_superadmin": bool(r[9])}
            d["login"] = d["email"] or d["username"]
            out.append(d)
        return out

    def superadmin_emails(self) -> list:
        """Where platform-level notices go."""
        return [r[0] for r in self.db.execute(
            "SELECT email FROM users WHERE is_superadmin = 1 "
            "AND email IS NOT NULL AND email != ''").fetchall()]

    def org_has_superadmin(self, org_id: int) -> bool:
        """Whether a company holds any platform-staff account.

        Used to keep such a company out of billing actions that assume a
        customer: staff are exempt from lockout, so marking their company
        suspended would show a status the system does not honour.
        """
        row = self.db.execute(
            "SELECT 1 FROM users WHERE org_id = ? AND is_superadmin = 1 "
            "LIMIT 1", (int(org_id),)).fetchone()
        return row is not None

    def platform_telegram_org(self, settings=None) -> int | None:
        """The company the Platform Telegram chats cover, or None.

        A super admin is a user with ``is_superadmin`` set. Signup creates
        that user's company and stores it on ``users.org_id``, so the
        company they were created on is the company they belong to.
        ``set_superadmin`` can grant the flag to accounts in different
        companies, and the platform Telegram row is one setting for the
        whole install, so "the" super admin's company is not always unique.

        The company recorded when a super admin saves those settings wins.
        If the row has no company (saved before this was recorded, or
        written straight into the database), use the super admin's company
        only when every super admin belongs to that same company. A
        recorded company that no longer exists, several super admins in
        different companies with nothing recorded, or no super admin and
        nothing recorded: None. Callers send nothing rather than every
        router.
        """
        if settings is None:
            settings = self.get_setting("telegram")
        if isinstance(settings, dict) and "org_id" in settings and (
                settings.get("org_id") not in (None, "")):
            org_id = _org_id_value(settings.get("org_id"))
            if org_id is None or self.org(org_id) is None:
                return None
            return org_id
        ids = []
        for (raw,) in self.db.execute(
                "SELECT DISTINCT org_id FROM users WHERE is_superadmin = 1"
        ).fetchall():
            org_id = _org_id_value(raw)
            if org_id is None or org_id in ids or self.org(org_id) is None:
                continue
            ids.append(org_id)
        if len(ids) == 1:
            return ids[0]
        return None

    def count_users(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    # ----- signing up with a code from the email address --------------------
    #
    # A signup creates nothing until the code sent to the address is typed
    # back: it waits here, with its password already hashed, and becomes a
    # company and an owner only on the right code. So an address somebody
    # does not own -- a typo, or someone else's -- never ends up with an
    # account, and a run of fake signups leaves no companies behind.
    def _pending_tables(self) -> None:
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS pending_signups ("
            "token TEXT PRIMARY KEY, email TEXT NOT NULL, data TEXT NOT NULL, "
            "code_hash TEXT NOT NULL, created REAL NOT NULL, "
            "expires REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, "
            "sends INTEGER NOT NULL DEFAULT 1, last_sent REAL NOT NULL)")
        # Every code sent, so one address cannot be sent a flood of them --
        # a signup form is otherwise a free way to mailbomb a stranger.
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS signup_codes_sent ("
            "email TEXT NOT NULL, ts REAL NOT NULL)")

    @staticmethod
    def _code_hash(token: str, code: str) -> str:
        return hmac.new(token.encode(), code.strip().encode(),
                        hashlib.sha256).hexdigest()

    def _sends_last_hour(self, email: str, now: float) -> int:
        return self.db.execute(
            "SELECT COUNT(*) FROM signup_codes_sent WHERE email=? AND ts>?",
            (email, now - 3600)).fetchone()[0]

    def _check_send_budget(self, now: float) -> None:
        """Refuse when the whole site has sent too many codes lately."""
        hour, day = self.db.execute(
            "SELECT SUM(ts > ?), COUNT(*) FROM signup_codes_sent WHERE ts > ?",
            (now - 3600, now - 86400)).fetchone()
        if (hour or 0) >= OTP_MAX_SENDS_ALL_PER_HOUR \
                or (day or 0) >= OTP_MAX_SENDS_ALL_PER_DAY:
            import logging as _log
            _log.getLogger(__name__).warning(
                        "signup: %s codes in the last hour, %s today -- "
                        "refusing more for now", hour or 0, day or 0)
            raise AuthError("Sign-ups are very busy just now. Please try "
                            "again in an hour.")

    def start_signup(self, email: str, password: str, company: str,
                     phone: str = "", extra: dict | None = None,
                     now: float | None = None) -> tuple:
        """Hold a signup until its email is confirmed. Returns (token,
        code): the token names the waiting signup (it goes in the verify
        page's address), the code goes ONLY in the email."""
        now = now if now is not None else time.time()
        email = _norm_email(email)
        company = (company or "").strip()
        if not company:
            raise AuthError("Company name cannot be empty.")
        self._check_new_user(email, password)
        if self._sends_last_hour(email, now) >= OTP_MAX_SENDS_PER_HOUR:
            raise AuthError("Too many codes have been sent to this address. "
                            "Please try again in an hour.")
        self._check_send_budget(now)
        salt, pw_hash, iters = hash_password(password)
        token = secrets.token_urlsafe(24)
        code = f"{secrets.randbelow(10 ** 6):06d}"
        data = {"company": company, "phone": _norm_phone(phone),
                "salt": salt, "pw_hash": pw_hash, "iterations": iters,
                **(extra or {})}
        with self._lock:
            self.db.execute("DELETE FROM pending_signups WHERE expires<?",
                            (now,))
            # A second try with the same address replaces the first.
            self.db.execute("DELETE FROM pending_signups WHERE email=?",
                            (email,))
            self.db.execute(
                "INSERT INTO pending_signups (token, email, data, code_hash, "
                "created, expires, attempts, sends, last_sent) "
                "VALUES (?,?,?,?,?,?,0,1,?)",
                (token, email, json.dumps(data), self._code_hash(token, code),
                 now, now + OTP_TTL, now))
            self.db.execute("INSERT INTO signup_codes_sent VALUES (?,?)",
                            (email, now))
            self.db.commit()
        return token, code

    def pending_signup(self, token: str, now: float | None = None):
        """The waiting signup for `token` ({"email", "company", ...}), or
        None when there is none or it has expired."""
        now = now if now is not None else time.time()
        row = self.db.execute(
            "SELECT email, data, expires, attempts, last_sent FROM "
            "pending_signups WHERE token=?", (token or "",)).fetchone()
        if not row or row[2] < now:
            return None
        data = json.loads(row[1])
        return {"email": row[0], "company": data.get("company", ""),
                "expires": row[2], "attempts": row[3], "last_sent": row[4],
                "tries_left": max(0, OTP_MAX_ATTEMPTS - row[3])}

    def drop_pending_signup(self, token: str) -> None:
        with self._lock:
            self.db.execute("DELETE FROM pending_signups WHERE token=?",
                            (token or "",))
            self.db.commit()

    def resend_signup_code(self, token: str, now: float | None = None) -> tuple:
        """A fresh code for a waiting signup: (email, code). Not more than
        once a minute, nor past the hourly cap for the address."""
        now = now if now is not None else time.time()
        p = self.pending_signup(token, now)
        if p is None:
            raise AuthError("That sign-up has expired. Please start again.")
        wait = int(OTP_RESEND_COOLDOWN - (now - p["last_sent"]))
        if wait > 0:
            raise AuthError(f"A code was sent moments ago. You can ask for "
                            f"another in {wait} seconds.")
        if self._sends_last_hour(p["email"], now) >= OTP_MAX_SENDS_PER_HOUR:
            raise AuthError("Too many codes have been sent to this address. "
                            "Please try again in an hour.")
        self._check_send_budget(now)
        code = f"{secrets.randbelow(10 ** 6):06d}"
        with self._lock:
            self.db.execute(
                "UPDATE pending_signups SET code_hash=?, attempts=0, "
                "sends=sends+1, last_sent=?, expires=? WHERE token=?",
                (self._code_hash(token, code), now, now + OTP_TTL, token))
            self.db.execute("INSERT INTO signup_codes_sent VALUES (?,?)",
                            (p["email"], now))
            self.db.commit()
        return p["email"], code

    def finish_signup(self, token: str, code: str,
                      now: float | None = None) -> tuple:
        """Check the code; on the right one create the company and its owner.
        Returns (org_id, email, extra-data dict). Raises AuthError saying
        how many tries are left, or that it is time to start again."""
        now = now if now is not None else time.time()
        row = self.db.execute(
            "SELECT email, data, code_hash, expires, attempts FROM "
            "pending_signups WHERE token=?", (token or "",)).fetchone()
        if not row or row[3] < now:
            raise AuthError("That code has expired. Please sign up again.")
        email, data, want, _exp, attempts = row
        if attempts >= OTP_MAX_ATTEMPTS:
            self.drop_pending_signup(token)
            raise AuthError("Too many wrong codes. Please sign up again.")
        got = self._code_hash(token, re.sub(r"\D", "", code or ""))
        if not hmac.compare_digest(got, want):
            left = OTP_MAX_ATTEMPTS - attempts - 1
            with self._lock:
                if left <= 0:
                    self.db.execute(
                        "DELETE FROM pending_signups WHERE token=?", (token,))
                else:
                    self.db.execute(
                        "UPDATE pending_signups SET attempts=attempts+1 "
                        "WHERE token=?", (token,))
                self.db.commit()
            if left <= 0:
                raise AuthError("Too many wrong codes. Please sign up again.")
            raise AuthError(f"That code is not right. {left} "
                            f"tr{'y' if left == 1 else 'ies'} left.")
        d = json.loads(data)
        org_id = self.signup(email, "", d["company"], phone=d.get("phone", ""),
                             hashed=(d["salt"], d["pw_hash"], d["iterations"]))
        self.drop_pending_signup(token)
        extra = {k: v for k, v in d.items()
                 if k not in ("company", "phone", "salt", "pw_hash",
                              "iterations")}
        return org_id, email, extra

    # ----- resetting a forgotten password ----------------------------------
    #
    # A link goes to the email on the account. The raw token is only in
    # that email; this table keeps a hash, and the token works once, for
    # an hour. The web page always gives the same answer whether the
    # address is on an account or not, so a stranger cannot probe for
    # who has signed up.
    def _password_reset_tables(self) -> None:
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS password_reset_tokens ("
            "token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, "
            "email TEXT NOT NULL, created REAL NOT NULL, "
            "expires REAL NOT NULL)")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS password_reset_sents ("
            "email TEXT NOT NULL, ip TEXT, ts REAL NOT NULL)")

    @staticmethod
    def _reset_token_hash(token: str) -> str:
        return hmac.new(b"password-reset", (token or "").encode(),
                        hashlib.sha256).hexdigest()

    def _reset_sends_last_hour(self, email: str, now: float) -> int:
        return self.db.execute(
            "SELECT COUNT(*) FROM password_reset_sents "
            "WHERE email=? AND ts>?",
            (email, now - 3600)).fetchone()[0]

    def _reset_ip_sends(self, ip: str, now: float) -> int:
        if not ip:
            return 0
        return self.db.execute(
            "SELECT COUNT(*) FROM password_reset_sents "
            "WHERE ip=? AND ts>?",
            (ip, now - RESET_IP_WINDOW)).fetchone()[0]

    def _reset_over_budget(self, email: str, now: float, ip: str = "") -> bool:
        if self._reset_sends_last_hour(email, now) >= RESET_MAX_SENDS_PER_HOUR:
            return True
        if ip and self._reset_ip_sends(ip, now) >= RESET_IP_MAX:
            return True
        hour, day = self.db.execute(
            "SELECT SUM(ts > ?), COUNT(*) FROM password_reset_sents "
            "WHERE ts > ?",
            (now - 3600, now - 86400)).fetchone()
        return ((hour or 0) >= RESET_MAX_SENDS_ALL_PER_HOUR
                or (day or 0) >= RESET_MAX_SENDS_ALL_PER_DAY)

    def _user_by_email(self, email: str):
        """The account whose email is `email`, or None. A legacy username
        is not accepted: a reset is emailed, and a username has nowhere
        to send one."""
        email = _norm_email(email)
        if not email or not _EMAIL_RE.match(email):
            return None
        row = self.db.execute(
            "SELECT id, username, email FROM users WHERE lower(email)=?",
            (email,)).fetchone()
        if not row:
            return None
        return {"id": row[0], "username": row[1], "email": row[2],
                "login": row[2] or row[1]}

    def start_password_reset(self, email: str, now: float | None = None,
                             ip: str = "") -> tuple:
        """Start a reset for `email` if an account has it. Returns
        (raw_token, user) when a mail should go out, or (None, None)
        otherwise — unknown address, over budget, or a bad address all
        look the same to the caller, so the web page cannot tell them
        apart. The raw token goes ONLY in the email."""
        now = now if now is not None else time.time()
        email = _norm_email(email)
        # Same work as hashing a password, so a miss is not faster than a hit.
        hash_password("timing")
        if not email or not _EMAIL_RE.match(email):
            return None, None
        if self._reset_over_budget(email, now, ip):
            import logging as _log
            _log.getLogger(__name__).warning(
                "password reset: too many requests for %s (ip %s)",
                email, ip or "-")
            return None, None
        user = self._user_by_email(email)
        if not user:
            return None, None
        token = secrets.token_urlsafe(32)
        token_hash = self._reset_token_hash(token)
        with self._lock:
            self.db.execute(
                "DELETE FROM password_reset_tokens WHERE expires<? OR user_id=?",
                (now, user["id"]))
            self.db.execute(
                "INSERT INTO password_reset_tokens "
                "(token_hash, user_id, email, created, expires) "
                "VALUES (?,?,?,?,?)",
                (token_hash, user["id"], email, now, now + RESET_TTL))
            self.db.execute(
                "INSERT INTO password_reset_sents (email, ip, ts) VALUES (?,?,?)",
                (email, ip or "", now))
            self.db.commit()
        return token, user

    def pending_password_reset(self, token: str, now: float | None = None):
        """The waiting reset for `token`, or None when there is none or
        it has expired."""
        now = now if now is not None else time.time()
        row = self.db.execute(
            "SELECT user_id, email, expires FROM "
            "password_reset_tokens WHERE token_hash=?",
            (self._reset_token_hash(token),)).fetchone()
        if not row or row[2] < now:
            return None
        return {"user_id": row[0], "email": row[1], "expires": row[2]}

    def drop_password_reset(self, token: str) -> None:
        with self._lock:
            self.db.execute(
                "DELETE FROM password_reset_tokens WHERE token_hash=?",
                (self._reset_token_hash(token),))
            self.db.commit()

    def reset_password_with_token(self, token: str, new_password: str,
                                  now: float | None = None) -> str:
        """Set a new password if `token` is still valid, then drop it.
        Returns the login identifier. Raises AuthError if the link is
        no good or the password is too short."""
        now = now if now is not None else time.time()
        pending = self.pending_password_reset(token, now)
        if pending is None:
            raise AuthError("That reset link has expired. Please ask "
                            "for a new one.")
        ident = pending["email"]
        # set_password raises if the password is too short; the token
        # is left in place so a typo is not a dead link.
        self.set_password(ident, new_password)
        with self._lock:
            self.db.execute(
                "DELETE FROM password_reset_tokens WHERE user_id=?",
                (pending["user_id"],))
            self.db.commit()
        return ident

    def org(self, org_id: int) -> dict | None:
        try:
            row = self.db.execute(
                "SELECT id, name, plan, created, contact, phone, address, "
                "vat_number, alert_emails, report_schedule, "
                "backup_reminder_hours, cause_emails "
                "FROM orgs WHERE id = ?",
                (int(org_id),)).fetchone()
            if not row:
                return None
            try:
                alert_emails = json.loads(row[8] or "[]")
            except (json.JSONDecodeError, TypeError):
                alert_emails = []
            return {"id": row[0], "name": row[1], "plan": row[2], "created": row[3],
                    "contact": row[4] or "", "phone": row[5] or "",
                    "address": row[6] or "", "vat_number": row[7] or "",
                    "alert_emails": alert_emails,
                    "report_schedule": row[9] or "none",
                    "backup_reminder_hours": (
                        BACKUP_REMINDER_DEFAULT_HOURS if row[10] is None
                        else int(row[10])),
                    "cause_emails": True if row[11] is None else bool(row[11])}
        except Exception:
            row = self.db.execute(
                "SELECT id, name, created FROM orgs WHERE id = ?",
                (int(org_id),)).fetchone()
            return ({"id": row[0], "name": row[1], "plan": "free", "created": row[2],
                     "contact": "", "phone": "", "address": "", "vat_number": "",
                     "alert_emails": [], "report_schedule": "none"}
                    if row else None)

    def set_org_name(self, org_id: int, name: str) -> None:
        name = name.strip()
        if not name:
            raise AuthError("Company name cannot be empty.")
        with self._lock:
            self.db.execute("UPDATE orgs SET name = ? WHERE id = ?",
                            (name, int(org_id)))
            self.db.commit()

    def set_org_details(self, org_id: int, *, contact: str = "",
                        phone: str = "", address: str = "",
                        vat_number: str = "") -> None:
        with self._lock:
            self.db.execute(
                "UPDATE orgs SET contact=?, phone=?, address=?, vat_number=? "
                "WHERE id = ?",
                (contact.strip() or None, phone.strip() or None,
                 address.strip() or None, vat_number.strip() or None,
                 int(org_id)))
            self.db.commit()

    # ----- platform settings (superadmin-managed) ---------------------------
    def get_setting(self, key: str, default=None):
        row = self.db.execute(
            "SELECT value FROM platform_settings WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            value = json.loads(row[0])
            if vault.is_sealed(value):
                opened = vault.unseal(value, self._dir)
                return json.loads(opened) if opened else default
            return value
        except (json.JSONDecodeError, TypeError):
            return default

    def set_setting(self, key: str, value) -> None:
        payload = json.dumps(value)
        if key in self._SEALED_SETTINGS:
            payload = json.dumps(vault.seal(payload, self._dir))
        with self._lock:
            self.db.execute(
                "INSERT INTO platform_settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, payload))
            self.db.commit()

    def get_smtp(self) -> dict | None:
        """The mail server the superadmin configured in Platform admin, or
        None to fall back to the smtp: block in config.yaml."""
        d = self.get_setting("smtp")
        return d if isinstance(d, dict) and d.get("host") else None

    def set_smtp(self, cfg: dict) -> None:
        self.set_setting("smtp", cfg)

    def get_billing_contact(self) -> dict | None:
        """Who a trial-expired/locked company should email to arrange payment
        and reactivation, as set by the superadmin. None if never configured."""
        d = self.get_setting("billing_contact")
        return d if isinstance(d, dict) and d.get("email") else None

    def get_regions(self) -> list:
        """Other independent mikromon deployments (each a fully separate
        install — own companies, own billing, own superadmin) a visitor can
        choose between on signup/login, e.g. one per geographic region for
        latency. [] means this is a single-region (or not-yet-configured)
        install and no picker should be shown. Each entry: {"name", "url"}."""
        d = self.get_setting("regions")
        return d if isinstance(d, list) else []

    def set_regions(self, regions: list) -> None:
        self.set_setting("regions", regions)

    def get_superadmin_bootstrap_email(self) -> str:
        """If set, only THIS email may auto-become the platform superadmin
        on a fresh server's first signup/login (see signup() and verify()).
        Closes the race where, on a newly-installed server that's already
        reachable, whoever visits and signs up FIRST — not necessarily the
        intended admin — would otherwise win the platform superadmin seat.
        Configure it once, before anyone signs up, via
        `SUPERADMIN_EMAIL=you@example.com sudo bash deploy/install.sh`
        (writes straight into auth.db — no console user-management command
        needed). Empty string (the default) keeps the original "whoever's
        first" rule, fine for a single trusted admin standing up a server
        by hand."""
        return self.get_setting("superadmin_bootstrap_email") or ""

    def set_superadmin_bootstrap_email(self, email: str) -> None:
        self.set_setting("superadmin_bootstrap_email",
                         _norm_email(email) if email else "")

    def get_nextdns(self) -> dict:
        """Platform-wide NextDNS.io API credentials, set once by a
        superadmin (Platform admin -> NextDNS) and used to auto-create a
        separate NextDNS profile per router (see mikromon/nextdns.py and
        push/features.py's nextdns_cloud_ops). `api_key` authenticates every
        call; `template_profile` (optional) is an existing profile id whose
        blocklist/security/privacy settings new profiles are cloned from, so
        routers don't start from a blank NextDNS config. {} if never
        configured."""
        d = self.get_setting("nextdns")
        return d if isinstance(d, dict) else {}

    def get_yoco(self) -> dict:
        """Yoco card-payment credentials, set once by a superadmin.

        `secret_key` authorises creating a hosted checkout. `webhook_secret`
        proves a "this was paid" callback really came from Yoco -- without it
        anyone who found the URL could upgrade themselves for nothing, so the
        webhook refuses everything until it is set. {} if never configured.
        """
        d = self.get_setting("yoco")
        return d if isinstance(d, dict) else {}

    def set_yoco(self, cfg: dict) -> None:
        self.set_setting("yoco", dict(cfg or {}))

    def set_nextdns(self, cfg: dict) -> None:
        self.set_setting("nextdns", cfg)

    def set_billing_contact(self, cfg: dict) -> None:
        self.set_setting("billing_contact", cfg)

    def seen_tips(self, identifier: str) -> set:
        """Tips this person has dismissed. "*" means they asked for none."""
        row = self.db.execute(
            "SELECT seen_tips FROM users WHERE lower(email) = ? "
            "OR lower(username) = ? LIMIT 1",
            ((identifier or "").strip().lower(),) * 2).fetchone()
        if not row:
            return set()
        try:
            return set(json.loads(row[0] or "[]"))
        except (json.JSONDecodeError, TypeError):
            return set()

    def mark_tip_seen(self, identifier: str, key: str) -> None:
        """Remember one tip as dismissed. Never un-marks: a tip that has been
        read once should not come back because of a later save."""
        seen = self.seen_tips(identifier)
        seen.add(str(key))
        self._update(self._require(identifier)["id"],
                     seen_tips=json.dumps(sorted(seen)))

    def mute_all_tips(self, identifier: str) -> None:
        """Turn the lot off. Stored as a single marker rather than by listing
        today's tips, so tips added later stay off too -- somebody who said
        "stop showing me these" meant all of them, not the ones that existed
        when they said it."""
        self._update(self._require(identifier)["id"],
                     seen_tips=json.dumps(["*"]))

    def set_alert_optin(self, identifier: str, on: bool) -> None:
        """Whether this person wants alert email for the routers they can see."""
        self._update(self._require(identifier)["id"], alert_optin=int(bool(on)))

    def get_alert_optin(self, identifier: str) -> bool:
        u = self.get_user(identifier)
        return bool(u and u.get("alert_optin"))

    def recipients_for_device(self, org_id: int, device: str) -> list:
        """Who should be emailed about `device`, lowercased and de-duplicated.

        Two sources, deliberately combined rather than one replacing the
        other:

          * the company-wide list on the Company details page, which predates
            per-person opt-in and is how most orgs are still set up. Dropping
            it would silently stop every existing customer's alerts.
          * anyone in the company who has opted in AND is allowed to see this
            particular router -- an owner sees all of them, a member only the
            ones allocated to them.

        The allocation check is the point: a member looking after three
        branches gets told when one of those three drops, and hears nothing
        about the rest of the company's sites. Reusing can_see means the
        answer can never drift from what that person is actually shown in the
        dashboard.
        """
        out = list(self.get_alert_emails(org_id))
        for u in self.list_users(org_id):
            if not u.get("alert_optin"):
                continue
            addr = (u.get("email") or "").strip()
            if addr and self.can_see(u, device):
                out.append(addr)
        seen, uniq = set(), []
        for a in out:
            key = a.strip().lower()
            if key and key not in seen:
                seen.add(key)
                uniq.append(key)
        return uniq

    def get_alert_emails(self, org_id: int) -> list:
        row = self.db.execute(
            "SELECT alert_emails FROM orgs WHERE id = ?",
            (int(org_id),)).fetchone()
        if not row:
            return []
        try:
            return [e for e in json.loads(row[0] or "[]") if e]
        except (json.JSONDecodeError, TypeError):
            return []

    def set_alert_emails(self, org_id: int, emails: list) -> None:
        clean = [e.strip().lower() for e in emails if e.strip()]
        with self._lock:
            self.db.execute(
                "UPDATE orgs SET alert_emails = ? WHERE id = ?",
                (json.dumps(clean), int(org_id)))
            self.db.commit()

    # ----- per-org Telegram alerts ------------------------------------------
    def _open_telegram_blob(self, stored: str) -> dict:
        """The dict sealed into `orgs.telegram`, or {} if it is empty or
        cannot be opened. A blob left unsealed (no cryptography package)
        is read as the dict itself."""
        if not stored:
            return {}
        try:
            value = json.loads(stored)
        except (json.JSONDecodeError, TypeError):
            return {}
        if isinstance(value, str):
            opened = vault.unseal(value, self._dir) if vault.is_sealed(value) else value
            if not opened:
                return {}
            try:
                value = json.loads(opened)
            except (json.JSONDecodeError, TypeError):
                return {}
        return value if isinstance(value, dict) else {}

    def _seal_telegram_blob(self, payload: dict) -> str:
        text = json.dumps(payload)
        sealed = vault.seal(text, self._dir)
        if isinstance(sealed, str) and vault.is_sealed(sealed):
            return json.dumps(sealed)
        return text

    def _telegram_raw(self, org_id: int):
        row = self.db.execute(
            "SELECT telegram FROM orgs WHERE id = ?",
            (int(org_id),)).fetchone()
        if not row or not row[0]:
            return {}
        return self._open_telegram_blob(row[0])

    def get_org_telegram(self, org_id: int) -> dict:
        """This org's Telegram alert settings, or a disabled empty record.

        Shape: {chat_ids, enabled, connect, frequency, message_types}.
        `frequency` is seconds between follow-up reminders while a site stays
        down (0 = off, the first alert only). Older rows have no frequency
        and read as off, which is what "instant, and nothing repeated"
        already did. A value saved by the previous preset list (including
        5 minutes) is kept.
        `message_types` is which Telegram alert categories this company
        wants. A row with no saved filter reads as every category on.
        The platform bot token is never stored here.
        """
        from .notify.telegram import frequency_seconds
        from .notify.telegram_prefs import normalize_prefs
        d = self._telegram_raw(org_id)
        ids = [str(x).strip() for x in (d.get("chat_ids") or [])
               if str(x).strip()]
        connect = d.get("connect") if isinstance(d.get("connect"), dict) else None
        return {"chat_ids": ids, "enabled": bool(d.get("enabled")),
                "connect": connect,
                "frequency": frequency_seconds(d.get("frequency")),
                "message_types": normalize_prefs(d.get("message_types"))}

    def set_org_telegram(self, org_id: int, *, chat_ids=None, enabled=None,
                         connect=_UNSET, frequency=_UNSET,
                         message_types=_UNSET, _claim=True) -> dict:
        """Merge and seal this org's Telegram settings. Omitted fields stay.

        `connect` is the pending deep-link claim ({code, expires}). Pass None
        to clear a used or expired code. Pass chat_ids=[] to disconnect.
        Saving a chat id takes it off every other company: one chat belongs
        to one company.
        `frequency` is the follow-up interval in seconds: 0 for off, or any
        whole number of minutes from 1 minute through 7 days. The first
        alert is always immediate. An unknown value is ignored.
        `message_types` is the Telegram category filter. Omitted keeps a
        filter already saved, and leaves an unsaved filter unsaved so the
        default (every category on) still applies.
        """
        from .notify.telegram import frequency_choice
        from .notify.telegram_prefs import normalize_prefs
        raw = self._telegram_raw(org_id)
        cur = self.get_org_telegram(org_id)
        if chat_ids is not None:
            seen, ids = set(), []
            for item in chat_ids:
                cid = str(item).strip()
                if cid and cid not in seen:
                    seen.add(cid)
                    ids.append(cid)
            cur["chat_ids"] = ids
        if enabled is not None:
            cur["enabled"] = bool(enabled)
        if connect is not _UNSET:
            cur["connect"] = connect
        if frequency is not _UNSET:
            choice = frequency_choice(frequency)
            if choice is not None:
                cur["frequency"] = choice[0]
        payload = {"chat_ids": cur["chat_ids"], "enabled": cur["enabled"],
                   "frequency": int(cur.get("frequency") or 0)}
        if cur.get("connect"):
            payload["connect"] = cur["connect"]
        if message_types is not _UNSET:
            payload["message_types"] = normalize_prefs(message_types)
        elif isinstance(raw.get("message_types"), dict) and raw.get("message_types"):
            payload["message_types"] = normalize_prefs(raw.get("message_types"))
        sealed = self._seal_telegram_blob(payload)
        with self._lock:
            self.db.execute(
                "UPDATE orgs SET telegram = ? WHERE id = ?",
                (sealed, int(org_id)))
            self.db.commit()
        # A chat id is one company's. Saving it here takes it off every
        # other company, so a second "Check connection" from the same
        # Telegram chat cannot leave both companies delivering into it.
        # `_claim=False` is the inner write that removes the id elsewhere;
        # it must not claim again or the two calls would recurse.
        if _claim and chat_ids is not None:
            self.release_telegram_chats(int(org_id), cur["chat_ids"])
        return self.get_org_telegram(org_id)

    def pending_telegram_codes(self, now: float | None = None) -> dict:
        """Unexpired deep-link codes, code -> org_id.

        "Check connection" uses this so confirming one organisation's tap
        does not drop another organisation's still-waiting /start.
        """
        now = time.time() if now is None else now
        rows = self.db.execute(
            "SELECT id, telegram FROM orgs "
            "WHERE telegram IS NOT NULL AND telegram != ''").fetchall()
        out = {}
        for r in rows:
            connect = self._open_telegram_blob(r[1] or "").get("connect") or {}
            if not isinstance(connect, dict):
                continue
            code = str(connect.get("code") or "")
            try:
                expires = float(connect.get("expires") or 0)
            except (TypeError, ValueError):
                expires = 0
            if code and expires >= now:
                out[code] = r[0]
        return out

    def telegram_chat_owners(self) -> dict:
        """chat id -> the companies that have saved it.

        Enabled or not. A chat listed on a company is that company's chat:
        the platform broadcast must not use it, and a chat listed on two
        companies is not a safe place to deliver either company's routers.
        """
        rows = self.db.execute(
            "SELECT id, telegram FROM orgs "
            "WHERE telegram IS NOT NULL AND telegram != ''").fetchall()
        out: dict[str, set] = {}
        for org_id, blob in rows:
            ids = self._open_telegram_blob(blob or "").get("chat_ids") or []
            for raw in ids:
                cid = str(raw).strip()
                if cid:
                    out.setdefault(cid, set()).add(int(org_id))
        return out

    def release_telegram_chats(self, keep_org_id: int, chat_ids) -> None:
        """Drop these chat ids from every company except `keep_org_id`.

        Connecting a chat, or pasting it into a company's box, moves it.
        The previous company keeps its other chats, its enabled switch, and
        its follow-up interval.
        """
        drop = {str(c).strip() for c in (chat_ids or []) if str(c).strip()}
        if not drop:
            return
        keep = int(keep_org_id)
        import logging as _log
        log = _log.getLogger(__name__)
        for org in self.list_orgs_summary():
            other = int(org["id"])
            if other == keep:
                continue
            cfg = self.get_org_telegram(other)
            current = list(cfg.get("chat_ids") or [])
            kept = [c for c in current if c not in drop]
            if kept == current:
                continue
            moved = sorted(set(current) - set(kept))
            self.set_org_telegram(other, chat_ids=kept, _claim=False)
            log.info(
                "telegram chat %s now belongs to org %s; removed from org %s",
                ", ".join(moved), keep, other)

    def get_report_schedule(self, org_id: int) -> str:
        row = self.db.execute(
            "SELECT report_schedule FROM orgs WHERE id = ?",
            (int(org_id),)).fetchone()
        return (row[0] if row else None) or "none"

    def set_report_schedule(self, org_id: int, schedule: str) -> None:
        valid = {"none", "weekly", "biweekly", "monthly"}
        if schedule not in valid:
            raise ValueError(f"schedule must be one of {sorted(valid)}")
        due = _next_report_due(schedule)
        with self._lock:
            self.db.execute(
                "UPDATE orgs SET report_schedule=?, report_next_due=? WHERE id=?",
                (schedule, due, int(org_id)))
            self.db.commit()

    def orgs_with_report_due(self, now: float) -> list:
        """Return orgs whose scheduled report is overdue."""
        rows = self.db.execute(
            "SELECT id, name, report_schedule, alert_emails, report_next_due "
            "FROM orgs WHERE report_schedule != 'none' "
            "AND report_next_due IS NOT NULL AND report_next_due <= ?",
            (now,)).fetchall()
        result = []
        for r in rows:
            try:
                emails = [e for e in json.loads(r[3] or "[]") if e]
            except (json.JSONDecodeError, TypeError):
                emails = []
            result.append({
                "org_id": r[0], "name": r[1], "schedule": r[2],
                "alert_emails": emails, "due": r[4],
            })
        return result

    def orgs_due_an_outage_reminder(self, now: float,
                                    every: float = OUTAGE_REMINDER_SECONDS
                                    ) -> list:
        """Orgs that have not been told what is down for `every` seconds.

        Includes orgs that have never been reminded, so the first fault on a
        new install is covered rather than waiting half a day for a clock
        that has not started.

        Deliberately NOT filtered by report_schedule: somebody who wants no
        weekly summary still wants to know their router is off.
        """
        rows = self.db.execute(
            "SELECT id, name, alert_emails FROM orgs "
            "WHERE outage_reminded IS NULL OR outage_reminded <= ?",
            (now - every,)).fetchall()
        out = []
        for r in rows:
            try:
                emails = [e for e in json.loads(r[2] or "[]") if e]
            except (json.JSONDecodeError, TypeError):
                emails = []
            out.append({"org_id": r[0], "name": r[1], "alert_emails": emails})
        return out

    def set_outage_reminded(self, org_id: int, ts: float | None) -> None:
        with self._lock:
            self.db.execute(
                "UPDATE orgs SET outage_reminded=? WHERE id=?",
                (ts, org_id))
            self.db.commit()

    def get_backup_reminder_hours(self, org_id: int) -> int:
        """Hours between "still on the backup line" reminders; 0 = off."""
        row = self.db.execute(
            "SELECT backup_reminder_hours FROM orgs WHERE id=?",
            (int(org_id),)).fetchone()
        if not row or row[0] is None:
            return BACKUP_REMINDER_DEFAULT_HOURS
        return max(0, int(row[0]))

    def set_backup_reminder_hours(self, org_id: int, hours: int) -> None:
        hours = int(hours)
        if hours not in BACKUP_REMINDER_CHOICES:
            raise ValueError(f"hours must be one of {BACKUP_REMINDER_CHOICES}")
        with self._lock:
            self.db.execute(
                "UPDATE orgs SET backup_reminder_hours=? WHERE id=?",
                (hours, int(org_id)))
            self.db.commit()

    def get_cause_emails(self, org_id: int) -> bool:
        row = self.db.execute(
            "SELECT cause_emails FROM orgs WHERE id=?",
            (int(org_id),)).fetchone()
        return True if not row or row[0] is None else bool(row[0])

    def set_cause_emails(self, org_id: int, on: bool) -> None:
        with self._lock:
            self.db.execute("UPDATE orgs SET cause_emails=? WHERE id=?",
                            (1 if on else 0, int(org_id)))
            self.db.commit()

    def get_ai(self) -> dict:
        """The AI monitor's platform settings, with defaults filled in."""
        out = dict(AI_DEFAULTS)
        d = self.get_setting("ai")
        if isinstance(d, dict):
            out.update({k: v for k, v in d.items() if k in AI_DEFAULTS})
            # Saved before there was a choice: a Claude key and no provider
            # means it was set up for Claude, and stays that way -- and a
            # Gemini key, for Gemini, from before the news was an option.
            if "provider" not in d and d.get("api_key"):
                out["provider"] = "claude"
            elif "provider" not in d and d.get("gemini_api_key"):
                out["provider"] = "gemini"
        return out

    def set_ai(self, cfg: dict) -> None:
        self.set_setting("ai", {k: v for k, v in cfg.items()
                                if k in AI_DEFAULTS})

    def set_report_next_due(self, org_id: int, ts: float | None) -> None:
        with self._lock:
            self.db.execute(
                "UPDATE orgs SET report_next_due=? WHERE id=?",
                (ts, int(org_id)))
            self.db.commit()

    def set_phone(self, identifier: str, phone: str) -> None:
        self._update(self._require(identifier)["id"], phone=_norm_phone(phone) or None)

    def accept_terms(self, identifier: str, version: str,
                     when: float | None = None) -> None:
        """Record that this person accepted the Terms & Conditions."""
        import time as _t
        self._update(self._require(identifier)["id"], terms_version=str(version),
                     terms_accepted=float(when if when is not None else _t.time()))

    def terms_of(self, identifier: str) -> tuple:
        """(version, accepted_at) this person agreed to, or ("", None)."""
        u = self.get_user(identifier) or {}
        if not u.get("id"):
            return "", None
        row = self.db.execute(
            "SELECT terms_version, terms_accepted FROM users WHERE id = ?",
            (int(u["id"]),)).fetchone()
        return ((row[0] or ""), row[1]) if row else ("", None)

    def org_name(self, org_id) -> str:
        org = self.org(org_id) if org_id is not None else None
        return org["name"] if org else ""

    def _has_superadmin(self) -> bool:
        return bool(self.db.execute(
            "SELECT 1 FROM users WHERE is_superadmin = 1 LIMIT 1"
        ).fetchone())

    def _grant_first_superadmin(self, user_id: int, email: str = "") -> bool:
        """Atomically promote user_id if and only if no superadmin exists yet
        AND (no bootstrap email is configured, or this login's email matches
        it — see get_superadmin_bootstrap_email). The guarded UPDATE makes
        two simultaneous first logins race-safe."""
        boot_email = self.get_setting("superadmin_bootstrap_email") or ""
        if boot_email and _norm_email(email) != boot_email:
            return False
        with self._lock:
            cur = self.db.execute(
                "UPDATE users SET is_superadmin = 1 WHERE id = ? AND NOT "
                "EXISTS (SELECT 1 FROM users WHERE is_superadmin = 1)",
                (user_id,))
            self.db.commit()
            return cur.rowcount > 0

    # Brute-force throttle, three ways, so that guessing is slow and a
    # stranger cannot lock the owner out:
    #   one login from one address   8 wrong passwords -> 5 minutes off
    #   one login from anywhere      40 in 15 minutes -> off for addresses it
    #                                has never signed in from (a botnet
    #                                guessing one account; the owner, from
    #                                an address they have used, still gets in)
    #   one address, any logins      30 in 15 minutes -> that address is off
    #                                (one machine trying many accounts)
    _MAX_FAILURES = 8
    _LOCKOUT_S = 300
    _WINDOW_S = 900
    _ACCOUNT_MAX = 40
    _IP_MAX = 30
    _TRACK_MAX = 20000               # entries kept per table, oldest dropped

    def _recent(self, table: dict, key, now: float) -> list:
        times = [t for t in table.get(key, ()) if now - t < self._WINDOW_S]
        if times:
            table[key] = times
        else:
            table.pop(key, None)
        return times

    def _login_locked(self, ident: str, ip: str = "",
                      user_id: int | None = None, known: str = "") -> bool:
        now = time.time()
        with self._lock:
            rec = self._login_fails.get((ident, ip))
            if rec and rec["until"]:
                if rec["until"] > now:
                    return True
                self._login_fails.pop((ident, ip), None)   # expired: fresh start
            if ip and len(self._recent(self._ip_fails, ip, now)) >= self._IP_MAX:
                return True
            if len(self._recent(self._acct_fails, ident, now)) < self._ACCOUNT_MAX:
                return False
        known = known or ip
        return not (user_id is not None and known
                    and self.known_login_ip(user_id, known))

    def _note_login_result(self, ident: str, ok: bool, ip: str = "") -> None:
        now = time.time()
        with self._lock:
            if ok:
                self._login_fails.pop((ident, ip), None)
                return
            rec = self._login_fails.setdefault((ident, ip), {"n": 0, "until": 0.0})
            rec["n"] += 1
            if rec["n"] >= self._MAX_FAILURES:
                rec["until"] = now + self._LOCKOUT_S
                rec["n"] = 0
            self._acct_fails.setdefault(ident, []).append(now)
            if ip:
                self._ip_fails.setdefault(ip, []).append(now)
            for table in (self._login_fails, self._acct_fails, self._ip_fails):
                while len(table) > self._TRACK_MAX:
                    table.pop(next(iter(table)))

    def verify(self, identifier: str, password: str,
               ip: str = "") -> dict | None:
        """The user, if the password is right and this login is not locked
        out for `ip` (the address the attempt comes from)."""
        ident = (identifier or "").strip().lower()
        known = (ip or "").strip()           # the address itself, for "signed in from here before"
        ip = address_group(known)            # what the limits count
        user = self.get_user(identifier)
        if self._login_locked(ident, ip, user["id"] if user else None, known):
            # Burn comparable time so a lockout is not a timing oracle.
            hash_password(password)
            return None
        if not user:
            # Spend ~equal time to reduce account enumeration via timing.
            hash_password(password)
            self._note_login_result(ident, False, ip)
            return None
        if _verify(password, user["salt"], user["pw_hash"], user["iterations"]):
            self._note_login_result(ident, True, ip)
            # First person ever to log in becomes the platform superadmin
            # (or, if a bootstrap email is configured, only that email does).
            if (not user["is_superadmin"] and not self._has_superadmin()
                    and self._grant_first_superadmin(
                        user["id"], user.get("email") or "")):
                user["is_superadmin"] = True
            return user
        self._note_login_result(ident, False, ip)
        return None

    # ----- where people sign in from ---------------------------------------------
    def known_login_ip(self, user_id: int, ip: str) -> bool:
        return self.db.execute(
            "SELECT 1 FROM login_history WHERE user_id = ? AND ip = ?",
            (int(user_id), ip)).fetchone() is not None

    def note_login(self, user_id: int, ip: str, agent: str = "",
                   now: float | None = None) -> bool:
        """Remember a successful sign-in. True when it came from an address
        this login has never used before -- but not for its very first
        sign-in, which has nothing to be compared with."""
        now = time.time() if now is None else now
        ip = (ip or "").strip()[:64]
        if not ip:
            return False
        with self._lock:
            seen_any = self.db.execute(
                "SELECT 1 FROM login_history WHERE user_id = ? LIMIT 1",
                (int(user_id),)).fetchone() is not None
            self.db.execute(
                "INSERT INTO login_history (user_id, ip, agent, first, last) "
                "VALUES (?,?,?,?,?) ON CONFLICT(user_id, ip) DO UPDATE SET "
                "last = excluded.last, agent = excluded.agent, "
                "count = count + 1",
                (int(user_id), ip, (agent or "")[:300], now, now))
            fresh = self.db.execute(
                "SELECT count FROM login_history WHERE user_id = ? AND ip = ?",
                (int(user_id), ip)).fetchone()[0] == 1
            # The 50 most recent addresses per login are enough.
            self.db.execute(
                "DELETE FROM login_history WHERE user_id = ? AND ip NOT IN "
                "(SELECT ip FROM login_history WHERE user_id = ? "
                "ORDER BY last DESC LIMIT 50)", (int(user_id), int(user_id)))
            self.db.commit()
        return seen_any and fresh

    def login_history(self, user_id: int, limit: int = 10) -> list:
        """Most recent first: {"ip", "agent", "first", "last", "count"}."""
        return [{"ip": r[0], "agent": r[1], "first": r[2], "last": r[3],
                 "count": r[4]} for r in self.db.execute(
            "SELECT ip, agent, first, last, count FROM login_history WHERE "
            "user_id = ? ORDER BY last DESC LIMIT ?", (int(user_id), int(limit)))]

    def list_orgs_summary(self) -> list:
        """All orgs with their owner email — for the superadmin panel."""
        rows = self.db.execute(
            "SELECT o.id, o.name, o.created, "
            "  (SELECT u.email FROM users u "
            "   WHERE u.org_id = o.id AND u.role = 'owner' "
            "   ORDER BY u.created LIMIT 1) as owner_email, "
            "  (SELECT COUNT(*) FROM users u WHERE u.org_id = o.id) as user_count "
            "FROM orgs o ORDER BY o.created"
        ).fetchall()
        return [{"id": r[0], "name": r[1], "created": r[2],
                 "owner_email": r[3] or "", "user_count": r[4]}
                for r in rows]

    # ----- authorization ----------------------------------------------------
    @staticmethod
    def is_owner(user: dict) -> bool:
        return bool(user) and user.get("role") == "owner"

    # An owner has admin rights *within their own company*; the web layer's
    # management gates use is_admin, so keep it as an alias.
    is_admin = is_owner

    @staticmethod
    def shared_with(user: dict, device: str):
        """None if this router is not shared with this person, else whether
        the share also lets them change it."""
        if not user:
            return None
        shared = user.get("shared") or {}
        return shared.get(device)

    @classmethod
    def can_see(cls, user: dict, device: str, device_org=None) -> bool:
        if not user:
            return False
        # A share is the one way across the company boundary, and it is per
        # router and per person. Checked BEFORE the org gate, because the
        # whole point is that the router belongs to somebody else.
        if cls.shared_with(user, device) is not None:
            return True
        if device_org is not None and user.get("org_id") != device_org:
            return False
        if cls.is_owner(user):
            return True
        devs = user.get("devices")
        return devs == "*" or (isinstance(devs, list) and device in devs)

    @classmethod
    def can_manage_device(cls, user: dict, device: str, device_org=None) -> bool:
        """Whether this person may CHANGE this router, as opposed to watch it.

        Being able to see a shared router is not being able to push config to
        it: that is a separate tick when the share is made, and defaults off.
        """
        if not user:
            return False
        share = cls.shared_with(user, device)
        if share is not None:
            # A shared router is managed only if the owner said so -- and
            # never merely because the guest happens to be an owner of their
            # OWN company.
            if device_org is not None and user.get("org_id") == device_org:
                return cls.is_owner(user)
            return bool(share)
        if device_org is not None and user.get("org_id") != device_org:
            return False
        return cls.is_owner(user)

    @classmethod
    def allowed_devices(cls, user: dict, org_devices) -> list:
        """What this person may see: their own company's, plus anything
        shared with them by another.

        `org_devices` is already scoped to their own org. Shared routers are
        by definition not in it, so they are added rather than filtered --
        and added even for an owner, who would otherwise see everything of
        their own and nothing of anyone else's.
        """
        if cls.is_owner(user) or user.get("devices") == "*":
            out = list(org_devices)
        else:
            allow = set(user.get("devices") or [])
            out = [d for d in org_devices if d in allow]
        seen = set(out)
        for name in sorted((user.get("shared") or {})):
            if name not in seen:
                out.append(name)
                seen.add(name)
        return out

    # ----- company REST API keys -------------------------------------------
    # High-entropy tokens for external programs. Only a SHA-256 hash is kept
    # (the same approach as the antivirus agent keys): the raw key is shown
    # once, at creation, and never again. Each key is bound to one company
    # (org_id) and can never act for another.
    API_KEY_PREFIX = "emt_"
    API_KEY_MAX_PER_ORG = 25
    API_KEY_LABEL_MAX = 80

    def _api_key_tables(self) -> None:
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS api_keys ("
            "id INTEGER PRIMARY KEY, "
            "org_id INTEGER NOT NULL, "
            "user_id INTEGER NOT NULL, "
            "label TEXT NOT NULL, "
            "prefix TEXT NOT NULL, "
            "key_hash TEXT NOT NULL UNIQUE, "
            "created REAL NOT NULL, "
            "last_used REAL, "
            "revoked REAL)")
        self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_api_keys_org "
            "ON api_keys(org_id)")

    @staticmethod
    def hash_api_key(key: str) -> str:
        return hashlib.sha256((key or "").strip().encode("utf-8")).hexdigest()

    def create_api_key(self, org_id: int, user_id: int, label: str,
                       now: float | None = None) -> dict:
        """Mint a key for this company. Returns the public row plus `key`
        (the raw token). The raw token is not stored."""
        label = (label or "").strip()
        if not label:
            raise ValueError("Give the key a label so you can tell them apart.")
        if len(label) > self.API_KEY_LABEL_MAX:
            raise ValueError(
                f"Keep the label to {self.API_KEY_LABEL_MAX} characters.")
        org_id, user_id = int(org_id), int(user_id)
        now = time.time() if now is None else now
        raw = self.API_KEY_PREFIX + secrets.token_urlsafe(32)
        prefix = raw[:len(self.API_KEY_PREFIX) + 6]
        with self._lock:
            n = self.db.execute(
                "SELECT COUNT(*) FROM api_keys WHERE org_id = ? "
                "AND revoked IS NULL", (org_id,)).fetchone()[0]
            if n >= self.API_KEY_MAX_PER_ORG:
                raise ValueError(
                    f"This company already has {self.API_KEY_MAX_PER_ORG} "
                    "API keys. Revoke one before creating another.")
            cur = self.db.execute(
                "INSERT INTO api_keys (org_id, user_id, label, prefix, "
                "key_hash, created) VALUES (?, ?, ?, ?, ?, ?)",
                (org_id, user_id, label, prefix, self.hash_api_key(raw), now))
            self.db.commit()
            kid = int(cur.lastrowid)
        return {"id": kid, "org_id": org_id, "user_id": user_id,
                "label": label, "prefix": prefix, "created": now,
                "last_used": None, "key": raw}

    def list_api_keys(self, org_id: int) -> list:
        """Active keys for this company: label, prefix, dates. Never the
        hash or the raw token."""
        rows = self.db.execute(
            "SELECT id, org_id, user_id, label, prefix, created, last_used "
            "FROM api_keys WHERE org_id = ? AND revoked IS NULL "
            "ORDER BY created DESC", (int(org_id),)).fetchall()
        return [{"id": r[0], "org_id": r[1], "user_id": r[2], "label": r[3],
                 "prefix": r[4], "created": r[5], "last_used": r[6]}
                for r in rows]

    def revoke_api_key(self, org_id: int, key_id: int,
                       now: float | None = None) -> bool:
        now = time.time() if now is None else now
        with self._lock:
            cur = self.db.execute(
                "UPDATE api_keys SET revoked = ? WHERE id = ? AND org_id = ? "
                "AND revoked IS NULL",
                (now, int(key_id), int(org_id)))
            self.db.commit()
        return cur.rowcount > 0

    def lookup_api_key(self, raw: str, now: float | None = None) -> dict | None:
        """The active key row for this token, or None. Updates last_used."""
        raw = (raw or "").strip()
        if (not raw.startswith(self.API_KEY_PREFIX) or len(raw) > 200
                or len(raw) < 20):
            return None
        digest = self.hash_api_key(raw)
        row = self.db.execute(
            "SELECT id, org_id, user_id, label, prefix, created, last_used "
            "FROM api_keys WHERE key_hash = ? AND revoked IS NULL",
            (digest,)).fetchone()
        if not row:
            return None
        stamp = time.time() if now is None else now
        with self._lock:
            self.db.execute(
                "UPDATE api_keys SET last_used = ? WHERE id = ?",
                (stamp, row[0]))
            self.db.commit()
        return {"id": row[0], "org_id": row[1], "user_id": row[2],
                "label": row[3], "prefix": row[4], "created": row[5],
                "last_used": stamp}

    def user_for_api_key(self, rec: dict) -> dict | None:
        """A user-shaped identity for an API key.

        The key always speaks for its company with full access to that
        company's devices. If the person who created it has left, the key
        still works for the company until it is revoked.
        """
        if not rec:
            return None
        org_id = int(rec["org_id"])
        if self.org(org_id) is None:
            return None
        user = None
        row = self.db.execute(
            "SELECT id, username, email, role, org_id, devices, created, "
            "is_superadmin, alert_optin, totp_on FROM users WHERE id = ?",
            (int(rec["user_id"]),)).fetchone()
        if row and int(row[4]) == org_id:
            user = {"id": row[0], "username": row[1], "email": row[2],
                    "role": "owner", "org_id": org_id,
                    "devices": "*", "created": row[6],
                    "login": row[2] or row[1],
                    "is_superadmin": bool(row[7]),
                    "alert_optin": bool(row[8]),
                    "totp_on": bool(row[9]),
                    "shared": {}}
        else:
            user = {"id": rec["user_id"], "username": None, "email": None,
                    "role": "owner", "org_id": org_id, "devices": "*",
                    "created": rec.get("created"),
                    "login": f"api-key:{rec['id']}",
                    "is_superadmin": False, "alert_optin": False,
                    "totp_on": False, "shared": {}}
        user["org_name"] = self.org_name(org_id)
        user["_api_key_id"] = rec["id"]
        user["_api_key"] = True
        return user

    def close(self) -> None:
        with self._lock:
            self.db.close()


def _norm_role(role: str) -> str:
    role = (role or "member").strip().lower()
    return "owner" if role == "owner" else "member"


def _norm_email(email: str) -> str:
    return (email or "").strip().lower()


def _norm_phone(phone: str) -> str:
    return (phone or "").strip()


def _dump_devices(devices) -> str:
    if devices in ("*", ["*"]):
        return "*"
    if devices is None:
        return "[]"
    if isinstance(devices, str):
        devices = [d.strip() for d in devices.split(",") if d.strip()]
        if devices == ["*"]:
            return "*"
    return json.dumps(sorted(set(devices)))


def _load_devices(raw: str):
    if raw == "*":
        return "*"
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return []
