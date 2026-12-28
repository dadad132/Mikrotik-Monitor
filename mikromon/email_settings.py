"""Platform email settings: parse, display, and friendly send errors.

The super admin configures the company's own mail server under Platform
admin. Settings live sealed in auth.db and win over the smtp: block in
config.yaml. Outgoing mail always uses SMTP; IMAP fields are stored with
the same sealed blob for mailbox access and reference.
"""
from __future__ import annotations

import smtplib
import socket
import ssl
from email.utils import formataddr, parseaddr

ENCRYPTION_STARTTLS = "starttls"
ENCRYPTION_SSL = "ssl"
ENCRYPTION_NONE = "none"
ENCRYPTIONS = (ENCRYPTION_STARTTLS, ENCRYPTION_SSL, ENCRYPTION_NONE)


def encryption_from_flags(use_tls, use_ssl) -> str:
    if use_ssl:
        return ENCRYPTION_SSL
    if use_tls:
        return ENCRYPTION_STARTTLS
    return ENCRYPTION_NONE


def flags_from_encryption(mode: str) -> tuple[bool, bool]:
    """Return (use_tls, use_ssl) for a UI encryption choice."""
    mode = (mode or "").strip().lower()
    if mode in ("ssl", "ssl/tls", "smtps"):
        return False, True
    if mode in ("none", "plain", "off"):
        return False, False
    return True, False


def _imap_of(raw) -> dict:
    imap = (raw or {}).get("imap") if isinstance(raw, dict) else None
    return imap if isinstance(imap, dict) else {}


def public_settings(saved, fallback=None) -> dict:
    """Settings safe to render: no passwords, plus flags that one is stored.

    `saved` is the auth.db dict (or None). `fallback` is a SmtpConfig from
    config.yaml, used to pre-fill the form when Platform has nothing yet.
    """
    saved = saved if isinstance(saved, dict) else {}
    imap = _imap_of(saved)
    src = saved if saved.get("host") else None
    if src is None and fallback is not None and getattr(fallback, "host", ""):
        src = {
            "host": fallback.host,
            "port": fallback.port,
            "username": fallback.username,
            "from_addr": fallback.from_addr,
            "from_name": getattr(fallback, "from_name", "") or "",
            "reply_to": getattr(fallback, "reply_to", "") or "",
            "use_tls": fallback.use_tls,
            "use_ssl": fallback.use_ssl,
            "subject_prefix": fallback.subject_prefix,
            "password": "",
        }
        imap = {}
    src = src or {}
    use_tls = bool(src.get("use_tls", True))
    use_ssl = bool(src.get("use_ssl", False))
    return {
        "host": src.get("host", "") or "",
        "port": src.get("port", 587) or 587,
        "username": src.get("username", "") or "",
        "from_addr": src.get("from_addr", "") or "",
        "from_name": src.get("from_name", "") or "",
        "reply_to": src.get("reply_to", "") or "",
        "use_tls": use_tls,
        "use_ssl": use_ssl,
        "encryption": encryption_from_flags(use_tls, use_ssl),
        "subject_prefix": src.get("subject_prefix", "") or "[EasyMikrotik]",
        "password_saved": bool(saved.get("password")),
        "imap": {
            "host": imap.get("host", "") or "",
            "port": imap.get("port", 993) or 993,
            "username": imap.get("username", "") or "",
            "use_ssl": bool(imap.get("use_ssl", True)),
            "password_saved": bool(imap.get("password")),
        },
        "source": "platform" if saved.get("host") else (
            "config" if src.get("host") else ""),
    }


def parse_form(flat: dict, existing: dict | None) -> dict:
    """Build the sealed settings dict from a Platform form post.

    A blank password keeps the one already stored. IMAP is optional: empty
    IMAP host clears the saved mailbox details.
    """
    existing = existing if isinstance(existing, dict) else {}
    old_imap = _imap_of(existing)
    try:
        port = int(flat.get("port") or 587)
    except (TypeError, ValueError):
        port = 587
    if port <= 0 or port > 65535:
        port = 587

    encryption = (flat.get("encryption") or "").strip().lower()
    if encryption in ENCRYPTIONS:
        use_tls, use_ssl = flags_from_encryption(encryption)
    else:
        # Older forms posted the two checkboxes.
        use_tls = flat.get("use_tls") == "1"
        use_ssl = flat.get("use_ssl") == "1"

    password = flat.get("password", "")
    if not password:
        password = existing.get("password", "") or ""

    cfg = {
        "host": (flat.get("host") or "").strip(),
        "port": port,
        "username": (flat.get("username") or "").strip(),
        "password": password,
        "from_addr": (flat.get("from_addr") or "").strip(),
        "from_name": (flat.get("from_name") or "").strip(),
        "reply_to": (flat.get("reply_to") or "").strip(),
        "use_tls": use_tls,
        "use_ssl": use_ssl,
        "subject_prefix": ((flat.get("subject_prefix") or "").strip()
                           or "[EasyMikrotik]"),
    }

    imap_host = (flat.get("imap_host") or "").strip()
    if imap_host:
        try:
            imap_port = int(flat.get("imap_port") or 993)
        except (TypeError, ValueError):
            imap_port = 993
        if imap_port <= 0 or imap_port > 65535:
            imap_port = 993
        imap_password = flat.get("imap_password", "")
        if not imap_password:
            imap_password = old_imap.get("password", "") or ""
        cfg["imap"] = {
            "host": imap_host,
            "port": imap_port,
            "username": (flat.get("imap_username") or "").strip(),
            "password": imap_password,
            "use_ssl": flat.get("imap_ssl") == "1",
        }
    return cfg


def apply_headers(msg, smtp) -> None:
    """Set From / Reply-To from the live mail settings."""
    from_addr = getattr(smtp, "from_addr", "") or ""
    from_name = (getattr(smtp, "from_name", "") or "").strip()
    reply_to = (getattr(smtp, "reply_to", "") or "").strip()
    if from_addr:
        current = msg.get("From") or from_addr
        _name, addr = parseaddr(current)
        addr = addr or from_addr
        value = formataddr((from_name, addr)) if from_name else addr
        if msg.get("From"):
            msg.replace_header("From", value)
        else:
            msg["From"] = value
    if reply_to:
        if msg.get("Reply-To"):
            msg.replace_header("Reply-To", reply_to)
        else:
            msg["Reply-To"] = reply_to


def friendly_smtp_error(exc: BaseException, password: str = "") -> str:
    """A message a person can act on. Never includes the saved password."""
    text = str(exc) or type(exc).__name__
    if password:
        text = text.replace(password, "••••")
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return ("The mail server rejected the username or password. "
                "Check the SMTP username and password.")
    if isinstance(exc, smtplib.SMTPConnectError):
        return f"Could not connect to the mail server: {text[:200]}"
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "The mail server refused the recipient address."
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return ("The mail server refused the From address. Check that it "
                "belongs to this mailbox.")
    if isinstance(exc, ssl.SSLError):
        return ("TLS/SSL failed. Use STARTTLS with port 587, or SSL/TLS "
                "with port 465, matching what the mail server expects.")
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return ("The mail server did not answer in time. Check the host "
                "and port.")
    if isinstance(exc, ConnectionRefusedError):
        return ("Connection refused. Check the host and port, and that "
                "this server is allowed to reach the mail server.")
    if isinstance(exc, socket.gaierror):
        return "The mail server hostname could not be resolved."
    if isinstance(exc, OSError):
        return f"Could not reach the mail server: {text[:200]}"
    if isinstance(exc, smtplib.SMTPException):
        return f"The mail server returned an error: {text[:200]}"
    return f"Could not send email ({type(exc).__name__}): {text[:200]}"
