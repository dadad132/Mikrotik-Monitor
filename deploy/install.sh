#!/usr/bin/env bash
#
# Install / upgrade mikromon as a systemd service on Ubuntu 22.04 / 24.04 / 26.04+.
# Safe to re-run — idempotent at every step.
# Run as root from the project root:  sudo bash deploy/install.sh
#
set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
APP_DIR=/opt/mikromon
SERVICE_USER=mikromon
SYSTEMD_UNIT=/etc/systemd/system/mikromon.service
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WEB_PORT=8080

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
log()  { echo "  $*"; }
step() { echo; echo ">> $*"; }
die()  { echo "ERROR: $*" >&2; exit 1; }

# Tee all output to a log file from this point on.
LOG_FILE="/tmp/mikromon-install.log"
exec > >(tee "${LOG_FILE}") 2>&1
echo "Install log: ${LOG_FILE}  (also saved to ${APP_DIR}/last-install.log after step 4)"

# ---------------------------------------------------------------------------
# 1. Sanity checks
# ---------------------------------------------------------------------------
step "Pre-flight checks"

[[ "${EUID}" -eq 0 ]] || die "Must be run as root.  Use: sudo bash deploy/install.sh"

if ! command -v systemctl &>/dev/null; then
    die "systemctl not found — systemd is required to register the service."
fi

log "Source : ${SRC_DIR}"
log "Install: ${APP_DIR}"

# ---------------------------------------------------------------------------
# Timezone — every timestamp mikromon shows (scheduled reports, alert
# emails, the activity log, backup dates) is rendered using the server's OS
# timezone (Python's datetime.fromtimestamp()), so if that doesn't match
# reality every one of them is off by the same fixed amount. Defaults to
# Africa/Johannesburg (SAST); override with:
#   TZ_NAME=Some/Other sudo -E bash deploy/install.sh
# Idempotent — only changes anything if the current zone actually differs.
# ---------------------------------------------------------------------------
step "Setting system timezone"
TZ_NAME="${TZ_NAME:-Africa/Johannesburg}"
if command -v timedatectl &>/dev/null; then
    CURRENT_TZ="$(timedatectl show --property=Timezone --value 2>/dev/null || true)"
    if [[ "${CURRENT_TZ}" != "${TZ_NAME}" ]]; then
        timedatectl set-timezone "${TZ_NAME}"
        log "Timezone set to ${TZ_NAME} (was ${CURRENT_TZ:-unknown})"
    else
        log "Timezone already ${TZ_NAME} — no change"
    fi
else
    log "WARN: timedatectl not found — set the system timezone manually"
fi

# ---------------------------------------------------------------------------
# 2. System packages  (apt is idempotent by design)
# ---------------------------------------------------------------------------
step "Installing system packages (apt)"

apt-get update -qq

# python3-full  →  python3 + python3-venv + standard-library extras (Ubuntu 22+)
# python3-dev   →  headers for building C extensions (e.g. PyYAML's C backend)
# build-essential libssl-dev libffi-dev libyaml-dev  →  C-extension build toolchain
# ca-certificates curl  →  trusted roots for pip HTTPS downloads
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3-full \
    python3-pip \
    python3-dev \
    build-essential \
    libssl-dev \
    libffi-dev \
    libyaml-dev \
    ca-certificates \
    curl

PYTHON_BIN="$(command -v python3)"
PYTHON_VER="$("${PYTHON_BIN}" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
log "Python ${PYTHON_VER} at ${PYTHON_BIN}"

# ---------------------------------------------------------------------------
# 3. Dedicated unprivileged system user  (skip if already exists)
# ---------------------------------------------------------------------------
step "Creating service user"

if ! id -u "${SERVICE_USER}" &>/dev/null; then
    useradd --system --home "${APP_DIR}" --shell /usr/sbin/nologin "${SERVICE_USER}"
    log "Created system user '${SERVICE_USER}'"
else
    log "System user '${SERVICE_USER}' already exists — skipping"
fi

# ---------------------------------------------------------------------------
# 4. Application files
# ---------------------------------------------------------------------------
step "Copying application files"

mkdir -p "${APP_DIR}"

# rsync with --delete keeps the destination in sync with the source and
# removes stale files from previous installs.  Falls back to cp on minimal
# images that don't have rsync.
if command -v rsync &>/dev/null; then
    rsync -a --delete \
        --exclude='__pycache__/' \
        --exclude='*.pyc' \
        --exclude='*.pyo' \
        "${SRC_DIR}/mikromon/" "${APP_DIR}/mikromon/"
else
    rm -rf "${APP_DIR}/mikromon"
    cp -r "${SRC_DIR}/mikromon" "${APP_DIR}/"
    find "${APP_DIR}/mikromon" -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
    find "${APP_DIR}/mikromon" \( -name '*.pyc' -o -name '*.pyo' \) -delete 2>/dev/null || true
fi

# Always overwrite requirements.txt so pip can detect changes on upgrade.
cp "${SRC_DIR}/requirements.txt" "${APP_DIR}/"

# Record WHICH commit is now running. The app directory is an rsync of the
# checkout, not the checkout itself, so `git pull` alone changes nothing that
# runs -- and the only symptom is a fix that appears not to have worked. The
# Platform admin panel reads this file, so the question "is my fix even
# deployed?" is answerable at a glance instead of by assumption.
{
  git -C "${SRC_DIR}" rev-parse --short HEAD
  git -C "${SRC_DIR}" log -1 --format=%cI
} > "${APP_DIR}/VERSION" 2>/dev/null || echo "unknown" > "${APP_DIR}/VERSION"

# example config — overwrite so it stays current with the source.
cp "${SRC_DIR}/config.example.yaml" "${APP_DIR}/config.example.yaml"

# Live config — only create on first install; never overwrite user's edits.
if [[ ! -f "${APP_DIR}/config.yaml" ]]; then
    cp "${SRC_DIR}/config.example.yaml" "${APP_DIR}/config.yaml"
    log "Created ${APP_DIR}/config.yaml  — set email in Platform admin (or smtp:) and billing: before starting"
else
    log "${APP_DIR}/config.yaml already exists — not overwritten"
fi

# ---------------------------------------------------------------------------
# 5. Python virtual environment + dependencies
# ---------------------------------------------------------------------------
step "Building Python virtual environment"

# Re-use existing venv if present; --upgrade-deps keeps pip current.
if [[ -d "${APP_DIR}/.venv" ]]; then
    log "Virtual environment already exists — reusing"
else
    "${PYTHON_BIN}" -m venv "${APP_DIR}/.venv"
    log "Created new virtual environment"
fi

PIP="${APP_DIR}/.venv/bin/pip"

log "Upgrading pip / setuptools / wheel..."
"${PIP}" install --quiet --upgrade pip setuptools wheel

log "Installing / upgrading requirements.txt..."
"${PIP}" install --quiet --upgrade -r "${APP_DIR}/requirements.txt"

echo
"${PIP}" list --format=columns
echo

# ---------------------------------------------------------------------------
# 6. File ownership and permissions
# ---------------------------------------------------------------------------
step "Setting file permissions"

chown -R "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}"
chmod 640 "${APP_DIR}/config.yaml"
chmod 755 "${APP_DIR}"

# ---------------------------------------------------------------------------
# Quarantine a corrupted auth.db, if there is one. Both the dashboard and any
# CLI command open this file at startup — if it's corrupted (e.g. from an
# earlier bug that wrote to it as a different OS user than the running
# service), EVERYTHING that touches it crashes, including the service itself.
# Detect that here, before anything else tries to open it, and move it aside
# so a fresh, empty, valid one gets created automatically. Restore a backup
# afterward (Platform -> Server backup -> Restore) to get real data back.
# ---------------------------------------------------------------------------
AUTH_DB_CHECK="${APP_DIR}/auth.db"
if [[ -f "${AUTH_DB_CHECK}" ]]; then
  step "Checking auth.db integrity"
  if ! "${APP_DIR}/.venv/bin/python" - "${AUTH_DB_CHECK}" <<'PY'
import sqlite3, sys
path = sys.argv[1]
try:
    conn = sqlite3.connect(path)
    ok = conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    conn.close()
except Exception:
    ok = False
sys.exit(0 if ok else 1)
PY
  then
    BAD="${AUTH_DB_CHECK}.corrupted-$(date +%Y%m%d-%H%M%S).bak"
    mv "${AUTH_DB_CHECK}" "${BAD}"
    rm -f "${AUTH_DB_CHECK}-wal" "${AUTH_DB_CHECK}-shm"
    chown "${SERVICE_USER}:${SERVICE_USER}" "$(dirname "${AUTH_DB_CHECK}")" 2>/dev/null || true
    log "auth.db was corrupted — moved to $(basename "${BAD}"), a fresh one will"
    log "be created automatically. Restore a backup afterward to get your"
    log "accounts/companies back (Platform -> Server backup -> Restore)."
  else
    log "auth.db integrity OK"
  fi
fi

# ---------------------------------------------------------------------------
# Pin who's allowed to become this server's platform superadmin. Normally,
# whoever signs up (or logs in) FIRST on a fresh server automatically gets
# the superadmin seat — convenient, but only safe if you reach the new
# server before anyone/anything else does. Set SUPERADMIN_EMAIL=you@x.com
# to pre-register your email so only IT can claim the seat; everyone else
# who signs up first just gets a normal (non-superadmin) company account.
# Safe to re-run with a different address; leave unset to keep the original
# "whoever's first" behavior.
# ---------------------------------------------------------------------------
if [[ -n "${SUPERADMIN_EMAIL:-}" ]]; then
  step "Pinning platform superadmin to ${SUPERADMIN_EMAIL}"
  "${APP_DIR}/.venv/bin/python" - "${AUTH_DB_CHECK}" "${SUPERADMIN_EMAIL}" <<'PY'
import json, sqlite3, sys
path, email = sys.argv[1], sys.argv[2].strip().lower()
conn = sqlite3.connect(path)
conn.execute("CREATE TABLE IF NOT EXISTS platform_settings ("
             "key TEXT PRIMARY KEY, value TEXT NOT NULL)")
conn.execute(
    "INSERT INTO platform_settings (key, value) VALUES (?, ?) "
    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    ("superadmin_bootstrap_email", json.dumps(email)))
conn.commit()
conn.close()
print("bootstrap superadmin email set to", email)
PY
  chown "${SERVICE_USER}:${SERVICE_USER}" "${AUTH_DB_CHECK}" 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 7. Web dashboard network binding
# ---------------------------------------------------------------------------
step "Configuring web dashboard (host 0.0.0.0, port ${WEB_PORT})"

CONFIG_FILE="${APP_DIR}/config.yaml"

# Idempotent: patches only the web: block's host/port lines.
# Uses a state-machine so it never touches smtp.port or api_port.
"${PYTHON_BIN}" - "${CONFIG_FILE}" "${WEB_PORT}" <<'PYEOF'
import sys

config_path = sys.argv[1]
port        = int(sys.argv[2])

with open(config_path) as fh:
    lines = fh.readlines()

original = list(lines)
in_web   = False

for i, line in enumerate(lines):
    stripped = line.lstrip()
    indent   = len(line) - len(stripped)

    # Detect entering / leaving the top-level "web:" block.
    if line.startswith("web:"):
        in_web = True
        continue
    if in_web and indent == 0 and not line.startswith(" ") and line.strip():
        in_web = False

    if in_web:
        if stripped.startswith("host:"):
            lines[i] = line.replace("127.0.0.1", "0.0.0.0")
        elif stripped.startswith("port:"):
            key = line[: line.index("port:") + 5]
            rest = line[len(key):]
            current = rest.strip().split()[0] if rest.strip() else ""
            if current != str(port):
                lines[i] = f"{key} {port}\n"

if lines != original:
    with open(config_path, "w") as fh:
        fh.writelines(lines)
    print(f"  web.host → 0.0.0.0, web.port → {port}")
else:
    print(f"  web binding already correct (0.0.0.0:{port}) — no change")
PYEOF

# ---------------------------------------------------------------------------
# SMTP email relay — optional, env-var driven so credentials never live in
# this script or in git. Set SMTP_HOST/SMTP_USER/SMTP_PASS (and optionally
# SMTP_PORT/SMTP_FROM/SMTP_USE_TLS/SMTP_USE_SSL) before running the installer,
# e.g.:
#   SMTP_HOST=mail.yourdomain.com SMTP_PORT=587 \
#   SMTP_USER=noreply@yourdomain.com SMTP_PASS='...' \
#   sudo -E bash deploy/install.sh
# After install, the super admin can also set (or replace) these under
# Platform admin → Email settings, without editing this file.
# Safe to re-run — only touches the smtp: block, and only when all three
# required vars are set. Existing smtp: settings are left alone otherwise.
# ---------------------------------------------------------------------------
if [[ -n "${SMTP_HOST:-}" && -n "${SMTP_USER:-}" && -n "${SMTP_PASS:-}" ]]; then
  step "Writing smtp: settings to config.yaml"
  "${APP_DIR}/.venv/bin/python" - "${CONFIG_FILE}" \
      "${SMTP_HOST}" "${SMTP_PORT:-2525}" "${SMTP_USER}" "${SMTP_PASS}" \
      "${SMTP_FROM:-${SMTP_USER}}" \
      "${SMTP_USE_TLS:-true}" "${SMTP_USE_SSL:-false}" <<'PY'
import sys, yaml
path, host, port, user, pw, from_addr, use_tls, use_ssl = sys.argv[1:9]
try:
    with open(path) as f: data = yaml.safe_load(f) or {}
except Exception:
    data = {}
smtp = data.get("smtp") or {}
smtp.update({"host": host, "port": int(port), "username": user, "password": pw,
             "from_addr": from_addr,
             "use_tls": use_tls.lower() == "true",
             "use_ssl": use_ssl.lower() == "true"})
smtp.setdefault("to_addrs", [])
smtp.setdefault("subject_prefix", "[EasyMikrotik]")
smtp.setdefault("min_severity", "WARNING")
data["smtp"] = smtp
with open(path, "w") as f: yaml.safe_dump(data, f, sort_keys=False)
print("smtp config written to", path, "(host:", host, "port:", port, ")")
PY
  log "SMTP relay configured (credentials not stored in this script or git)."
else
  log "SMTP not set via env vars — leaving config.yaml's smtp: block as-is."
  log "To (re)configure it non-interactively next time:"
  log "  SMTP_HOST=... SMTP_USER=... SMTP_PASS=... sudo -E bash deploy/install.sh"
fi

# ---------------------------------------------------------------------------
# Billing — ensure billing.db is set so trials/free-plan device caps and the
# superadmin "Assign plan" control work out of the box. Idempotent: only
# fills in billing.db if the billing: block is completely absent, so an
# existing install's payfast_* settings (or an intentional opt-out) are never
# touched or overwritten.
# ---------------------------------------------------------------------------
step "Ensuring billing.db is configured"
"${APP_DIR}/.venv/bin/python" - "${CONFIG_FILE}" <<'PY'
import sys, yaml
path = sys.argv[1]
try:
    with open(path) as f: data = yaml.safe_load(f) or {}
except Exception:
    data = {}
if not data.get("billing"):
    data["billing"] = {"db": "./billing.db"}
    with open(path, "w") as f: yaml.safe_dump(data, f, sort_keys=False)
    print("billing.db enabled (trials, free-plan caps, manual plan assignment)")
else:
    print("billing: already configured — left as-is")
PY

# ---------------------------------------------------------------------------
# Alert history — ensure alert_log_db is set so scheduled status reports
# (Account -> Company details) can summarize what actually happened during
# the report period, not just a live snapshot. Idempotent: only fills it in
# if the key is completely absent.
# ---------------------------------------------------------------------------
step "Ensuring alert_log_db is configured"
"${APP_DIR}/.venv/bin/python" - "${CONFIG_FILE}" <<'PY'
import sys, yaml
path = sys.argv[1]
try:
    with open(path) as f: data = yaml.safe_load(f) or {}
except Exception:
    data = {}
if not data.get("alert_log_db"):
    data["alert_log_db"] = "./alert_log.db"
    with open(path, "w") as f: yaml.safe_dump(data, f, sort_keys=False)
    print("alert_log_db enabled (status reports now summarize the full period)")
else:
    print("alert_log_db already configured — left as-is")
PY

# ---------------------------------------------------------------------------
# 8. Firewall — open the dashboard port  (ufw is idempotent)
# ---------------------------------------------------------------------------
step "Opening firewall port ${WEB_PORT}/tcp"

if command -v ufw &>/dev/null; then
    ufw allow "${WEB_PORT}/tcp" comment "mikromon dashboard" || true
    log "UFW rule present for port ${WEB_PORT}/tcp"
else
    log "ufw not found — skipping (open port ${WEB_PORT} manually if needed)"
fi

# ---------------------------------------------------------------------------
# 8b. Network stack — hold up under a flood
# ---------------------------------------------------------------------------
# SYN cookies keep a SYN flood from filling the queue of half-open
# connections, so real visitors still get in during one. Pings are NOT
# rate-limited here: routers ping this server during Safe mode and a limit
# could make a healthy router revert. Stop ping floods at the edge router.
step "Hardening the network stack against floods"
cat > /etc/sysctl.d/90-easymikrotik-net.conf <<'SYS'
# Written by deploy/install.sh (EasyMikroTik).
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 3
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
SYS
if sysctl -p /etc/sysctl.d/90-easymikrotik-net.conf >/dev/null 2>&1; then
    log "SYN-flood protection on"
else
    log "Could not apply /etc/sysctl.d/90-easymikrotik-net.conf (container?) — skipped"
fi

# ---------------------------------------------------------------------------
# 9. systemd service units (monitor + web dashboard)
# ---------------------------------------------------------------------------
step "Registering systemd services"

WEB_UNIT=/etc/systemd/system/mikromon-web.service

# Stop running services before replacing their unit files so the new code
# is fully in place before anything restarts. Tolerate a failed/canceled stop
# (e.g. racing an in-flight Restart=always cycle if the service was already
# crash-looping) — the "Enabling and starting" step below re-checks and
# fixes the end state regardless, so this must not abort the whole install.
for svc in mikromon-web mikromon; do
    if systemctl is-active --quiet "${svc}" 2>/dev/null; then
        systemctl stop "${svc}" || log "WARN: stop ${svc} did not complete cleanly — continuing"
        log "Stopped ${svc} for upgrade"
    fi
done

cp "${SRC_DIR}/deploy/mikromon.service"     "${SYSTEMD_UNIT}"
cp "${SRC_DIR}/deploy/mikromon-web.service" "${WEB_UNIT}"
chmod 644 "${SYSTEMD_UNIT}" "${WEB_UNIT}"
systemctl daemon-reload

log "Monitor unit : ${SYSTEMD_UNIT}"
log "Web unit     : ${WEB_UNIT}"

# ---------------------------------------------------------------------------
# WireGuard dial-home hub — lets routers connect BACK to this box. The hub key
# is generated here; mikromon (Provision tab) generates each device's keypair,
# writes the peers into ${WG_PEERS}, and a path-unit applies them with
# `wg syncconf`. The hub public key + IP are written to ${APP_DIR}/hub.json so
# the dashboard fills the router script automatically. Best-effort/guarded.
# ---------------------------------------------------------------------------
step "Setting up the WireGuard dial-home hub"
WG_PEERS="/etc/wireguard/wg-peers.conf"
WG_ROUTES="/etc/wireguard/wg-routes.conf"
WG_PORT=51820
WG_SUBNET="10.10.0.0/16"
WG_LOG="${APP_DIR}/wg-install-error.log"
set +e
(
  set -e
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      wireguard wireguard-tools

  # On many VPS providers (OVHcloud, Hetzner, etc.) the WireGuard kernel module
  # ships in linux-modules-extra rather than the base kernel package.
  KVER="$(uname -r)"
  EXTRA_PKG="linux-modules-extra-${KVER}"
  if apt-cache show "${EXTRA_PKG}" &>/dev/null; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
          "${EXTRA_PKG}" || true
  fi
  # Load the module now (wireguard may be a loadable module or built-in).
  modprobe wireguard 2>/dev/null || true
  # Use a direct kernel capability test: try to create a probe interface.
  # This works for both loadable modules AND built-in kernels (where modinfo
  # finds no .ko file and returns 1 even though wireguard is available).
  if ! ip link add wg-probe type wireguard 2>/dev/null; then
      echo "WireGuard kernel support not available for kernel ${KVER}."
      echo "Reboot into a stock Ubuntu kernel and re-run the installer."
      exit 1
  fi
  ip link delete wg-probe 2>/dev/null || true

  # IP forwarding must be on for the hub to relay packets between peers.
  echo "net.ipv4.ip_forward=1"  > /etc/sysctl.d/99-wireguard.conf
  echo "net.ipv6.conf.all.forwarding=1" >> /etc/sysctl.d/99-wireguard.conf
  sysctl -p /etc/sysctl.d/99-wireguard.conf >/dev/null

  mkdir -p /etc/wireguard
  # The wireguard package sets /etc/wireguard to 700 root:root.  Grant the
  # service group traverse and read -- deliberately NOT write.
  #
  # This used to be 770 so the dashboard could replace wg-peers.conf by
  # renaming a temp file over it. But write on a DIRECTORY lets its group
  # rename over ANY file in it, whatever that file's own mode: wg0.key, and
  # wg0.conf, whose PostUp lines root runs. That made an internet-facing
  # service one rename away from root. (It was also reset to 750 a few
  # lines further down on every run, so it never stayed in effect anyway.)
  #
  # What the rename protected is kept another way: the dashboard rewrites
  # wg-peers.conf in place without ever emptying it (web._inplace_write),
  # so a reload that catches it mid-write never sees an empty peer list.
  chmod 750 /etc/wireguard
  chgrp "${SERVICE_USER}" /etc/wireguard
  chmod 600 /etc/wireguard/wg0.key 2>/dev/null || true
  [ -f "${WG_PEERS}" ] || install -o "${SERVICE_USER}" -g "${SERVICE_USER}" \
      -m 640 /dev/null "${WG_PEERS}"
  # One site-to-site LAN subnet per line (see the VPN tab) — the reload
  # service below adds a kernel route for each so the hub can forward
  # traffic to it, same idea as WG_PEERS but for routes instead of peers.
  [ -f "${WG_ROUTES}" ] || install -o "${SERVICE_USER}" -g "${SERVICE_USER}" \
      -m 640 /dev/null "${WG_ROUTES}"

  # Stop the wg-quick service first so systemd doesn't immediately respawn
  # the interface while we reconfigure (handles re-runs cleanly).
  systemctl stop wg-quick@wg0 2>/dev/null || true

  # Tear down any leftover wg0 interface.
  if ip link show wg0 &>/dev/null; then
    ip link delete wg0 2>/dev/null || true
  fi

  # Migrating from another server: preserve the OLD hub's identity instead of
  # generating a new one, so already-provisioned routers don't need to be
  # touched at all (they already trust this exact public key). Env-var
  # driven so the private key never sits in this script or in git — set it
  # once for this run only, e.g.:
  #   WG_PRIVATE_KEY='...' sudo -E bash deploy/install.sh
  if [[ -n "${WG_PRIVATE_KEY:-}" && ! -f /etc/wireguard/wg0.key ]]; then
    umask 077
    echo "${WG_PRIVATE_KEY}" > /etc/wireguard/wg0.key
    wg pubkey < /etc/wireguard/wg0.key > /etc/wireguard/wg0.pub
    echo "Seeded wg0.key from WG_PRIVATE_KEY (preserving the old hub's identity)."
  fi

  if [ ! -f /etc/wireguard/wg0.key ]; then
    umask 077
    wg genkey | tee /etc/wireguard/wg0.key | wg pubkey > /etc/wireguard/wg0.pub
  fi
  HUB_PRIV="$(cat /etc/wireguard/wg0.key)"
  HUB_PUB="$(cat /etc/wireguard/wg0.pub)"

  # Plain WireGuard config — no PostUp.  Peers are loaded by
  # mikromon-wg-reload.service AFTER wg-quick starts so we never run
  # under wg-quick's restrictive AppArmor confinement.
  cat > /etc/wireguard/wg0.conf <<CONF
[Interface]
PrivateKey = ${HUB_PRIV}
Address = 10.10.0.1/16
ListenPort = ${WG_PORT}
CONF
  chmod 600 /etc/wireguard/wg0.conf

  # This service runs as a plain systemd unit (not under wg-quick's AppArmor).
  # bash can open /etc/wireguard/* freely; wg sees only an inherited fd.
  # Enabled at boot so initial peers load after wg0 comes up.
  # Also triggered by the path unit whenever mikromon writes new peers.
  #
  # IMPORTANT: `wg syncconf` speaks the low-level wg config format, which does
  # NOT understand wg-quick-only directives (Address/DNS/MTU/Table/Pre*/Post*/
  # SaveConfig). wg0.conf has `Address = 10.10.0.1/16`, so feeding it raw makes
  # `wg syncconf` reject the WHOLE config and load NO peers — the hub then
  # silently drops every router handshake (router dials, server never replies).
  # Strip those wg-quick-only lines first, keeping PrivateKey/ListenPort + peers.
  #
  # The exit status of `bash -c` is the status of its LAST command. This
  # ExecStart used to end with the route-adding `while` loop, so a failing
  # `wg syncconf` -- the one step that actually matters -- still produced
  # status=0/SUCCESS. Every diagnostics report showed that success line, and
  # it never meant the peers had been applied. syncconf is now checked
  # explicitly, fails the unit loudly, and the peer count is logged so
  # `journalctl -u mikromon-wg-reload` says what was loaded rather than
  # only that something ran.
  #
  # After syncing peers, also ensure the /16 kernel route exists.  wg syncconf
  # updates the WireGuard peer table but does NOT add kernel IP routes, so
  # devices allocated outside 10.10.0.0/24 would otherwise be unreachable.
  # Same reasoning for site-to-site LAN subnets registered on the VPN tab
  # (WG_ROUTES, one CIDR per line) — each needs its own kernel route too, so
  # the hub knows to forward that traffic into the tunnel instead of dropping it.
  cat > /etc/systemd/system/mikromon-wg-reload.service <<UNIT
[Unit]
Description=Apply mikromon WireGuard peers to wg0
After=wg-quick@wg0.service
PartOf=wg-quick@wg0.service
[Service]
Type=oneshot
ExecStart=/usr/bin/bash -c 'if ! wg syncconf wg0 <(grep -vE "^[[:space:]]*(Address|DNS|MTU|Table|PreUp|PostUp|PreDown|PostDown|SaveConfig)[[:space:]]*=" /etc/wireguard/wg0.conf; cat ${WG_PEERS} 2>/dev/null || true); then echo "mikromon: wg syncconf FAILED - no peers were applied, the hub will ignore every router" >&2; exit 1; fi; echo "mikromon: applied \$(grep -c PublicKey ${WG_PEERS} 2>/dev/null || echo 0) peer(s) to wg0"; ip -4 route replace ${WG_SUBNET} dev wg0 2>/dev/null || true; while read -r r; do [ -n "\$r" ] && ip -4 route replace "\$r" dev wg0 2>/dev/null || true; done < ${WG_ROUTES}; exit 0'
[Install]
WantedBy=multi-user.target
UNIT
  cat > /etc/systemd/system/mikromon-wg-reload.path <<UNIT
[Unit]
Description=Watch the mikromon WireGuard peers/routes files
[Path]
PathModified=${WG_PEERS}
PathModified=${WG_ROUTES}
Unit=mikromon-wg-reload.service
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  # Enable the service at boot, then (re)start it so it always picks up the
  # freshly-written wg0.conf regardless of whether it was already running.
  systemctl enable wg-quick@wg0
  if ! systemctl restart wg-quick@wg0; then
    journalctl -n 60 -u wg-quick@wg0 --no-pager > "${WG_LOG}" 2>&1 || true
    echo ""
    echo "WireGuard failed to start. Full error saved to: ${WG_LOG}"
    echo "Run: cat ${WG_LOG}"
    exit 1
  fi
  # Load any already-registered peers immediately, then enable path watcher.
  # Report the outcome instead of swallowing it — if this step fails, peers are
  # NOT on wg0 and routers can't connect, which is otherwise invisible.
  systemctl enable mikromon-wg-reload.service
  systemctl enable --now mikromon-wg-reload.path
  if systemctl start mikromon-wg-reload.service; then
    PEER_COUNT="$(wg show wg0 peers 2>/dev/null | grep -c . || true)"
    echo "WireGuard peers applied to wg0 (currently ${PEER_COUNT:-0} peer(s))."
  else
    journalctl -n 30 -u mikromon-wg-reload.service --no-pager > "${WG_LOG}" 2>&1 || true
    echo ""
    echo "WARNING: applying WireGuard peers to wg0 FAILED — routers will not be"
    echo "able to connect until this is fixed. Error saved to: ${WG_LOG}"
    echo "Run: cat ${WG_LOG}"
  fi
  if command -v ufw >/dev/null 2>&1; then
    ufw allow ${WG_PORT}/udp          # WireGuard handshake port
    ufw allow in  on wg0              # traffic arriving from tunnel peers
    ufw allow out on wg0              # responses going back through the tunnel
  fi
  # publish the hub's public key + IP so the dashboard fills the router script
  HUB_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  "${APP_DIR}/.venv/bin/python" - "${APP_DIR}/hub.json" "${HUB_PUB}" \
      "${WG_PORT}" "${WG_PEERS}" "${WG_SUBNET}" "${HUB_IP}" "${WG_ROUTES}" <<'PY'
import json, sys
path, pub, port, peers, subnet, ip, routes = sys.argv[1:8]
try:
    with open(path) as f: data = json.load(f)
except Exception:
    data = {}
data.update({"hub_pubkey": pub, "listen_port": port, "wg_peers": peers,
             "wg_routes": routes, "subnet": subnet})
data.setdefault("hub_ip", ip)
with open(path, "w") as f: json.dump(data, f, indent=2)
PY
  chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/hub.json"
)
WG_OK=$?
set -e
# Guarantee the peers file is accessible regardless of WG install outcome.
# (The wireguard package sets /etc/wireguard to 700; fix it unconditionally.)
mkdir -p /etc/wireguard
chmod 750 /etc/wireguard
chgrp "${SERVICE_USER}" /etc/wireguard
[ -f "${WG_PEERS}" ] || install -o "${SERVICE_USER}" -g "${SERVICE_USER}" \
    -m 640 /dev/null "${WG_PEERS}"
[ -f "${WG_ROUTES}" ] || install -o "${SERVICE_USER}" -g "${SERVICE_USER}" \
    -m 640 /dev/null "${WG_ROUTES}"
if [ "${WG_OK}" -eq 0 ]; then
  log "WireGuard hub up (wg0 on :${WG_PORT}/udp); peers: ${WG_PEERS}"
  log "Hub public key: $(cat /etc/wireguard/wg0.pub 2>/dev/null)"
else
  log "WARN: WireGuard hub step failed/skipped. The dashboard still generates"
  log "      router scripts; set up WireGuard manually and put the hub public"
  log "      key + IP into ${APP_DIR}/hub.json."
  log ""
  log "      WireGuard error log : cat ${WG_LOG}"
  log "      Full install log    : cat ${APP_DIR}/last-install.log"
fi

# ---------------------------------------------------------------------------
# On-demand WebFig/Winbox remote access (Option A) — an nginx reverse proxy on
# the hub. Its links are https://<ACCESS_HOST>:<port>, so the host has to be
# reachable from wherever people browse. Chosen, in this order:
#   1. ACCESS_HOST=... given for this run;
#   2. the host a previous run configured -- unless it is a private address,
#      so an earlier auto-detection gone wrong does not stick for ever;
#   3. the dashboard's own domain (DOMAIN=, or web.domain in config.yaml),
#      which already has a trusted certificate WebFig can use;
#   4. this server's public IP, then whatever `hostname -I` lists first.
# Every plain re-run used to start again from 4. On a server behind NAT that
# lands on a private 172.16.x.x address, so a host fixed with ACCESS_HOST=
# lasted exactly until the next upgrade.
# ---------------------------------------------------------------------------
_private_host() {
  case "$1" in
    ""|localhost|10.*|127.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
      return 0 ;;
  esac
  return 1
}
_config_get() {  # _config_get <section> <key>: a value from config.yaml, or ""
  [[ -f "${CONFIG_FILE}" && -x "${APP_DIR}/.venv/bin/python" ]] || return 0
  "${APP_DIR}/.venv/bin/python" - "${CONFIG_FILE}" "$1" "$2" <<'PY' 2>/dev/null || true
import sys, yaml
try:
    with open(sys.argv[1]) as f:
        data = yaml.safe_load(f) or {}
    print(str((data.get(sys.argv[2]) or {}).get(sys.argv[3]) or "").strip())
except Exception:
    pass
PY
}
if [[ -z "${ACCESS_HOST:-}" ]]; then
  PREV_ACCESS_HOST="$(_config_get access hub_host)"
  if ! _private_host "${PREV_ACCESS_HOST}"; then
    ACCESS_HOST="${PREV_ACCESS_HOST}"
    log "Remote access: keeping ${ACCESS_HOST} (set ACCESS_HOST=... to change it)."
  fi
fi
if [[ -z "${ACCESS_HOST:-}" ]]; then
  ACCESS_HOST="${DOMAIN:-$(_config_get web domain)}"
  if [[ -n "${ACCESS_HOST}" ]]; then
    log "Remote access: using the dashboard's domain, ${ACCESS_HOST}."
  fi
fi
if [[ -z "${ACCESS_HOST:-}" ]]; then
  # Try public IP first (works on OVHcloud, Hetzner, etc.), fall back to local.
  # -f, or an error page from the lookup service becomes the "address".
  ACCESS_HOST="$(curl -4 -fs --max-time 5 https://api.ipify.org 2>/dev/null \
    || hostname -I 2>/dev/null | awk '{print $1}')" || ACCESS_HOST=""
fi
# On a NATed server the fallback is a private address. Everything then
# installs cleanly, every port really does open -- and every WebFig link
# times out, because the address in it exists only on this LAN.
if [[ -n "${ACCESS_HOST}" ]] && _private_host "${ACCESS_HOST}"; then
  log "WARN: remote access is using ${ACCESS_HOST}, a PRIVATE address."
  log "      WebFig/Winbox links built from it only work on this LAN."
  log "      Re-run with ACCESS_HOST=your.domain to fix it, and have the router"
  log "      in front of this server forward TCP 20000-29999 to it."
fi
if [[ -n "${ACCESS_HOST}" ]]; then
  step "Setting up remote access (nginx) for ${ACCESS_HOST}"
  ACCESS_LOG="${APP_DIR}/access-install-error.log"
  set +e
  (
    set -e
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        nginx libnginx-mod-stream openssl
    # Remove the default nginx welcome page so it never shows instead of the dashboard.
    rm -f /etc/nginx/sites-enabled/default
    mkdir -p /etc/nginx/streams.d /etc/nginx/conf.d
    # Ensure nginx loads the stream include (WebFig uses http/conf.d, already
    # included by default; Winbox needs a top-level stream{} block).
    if ! grep -q "streams.d/\*.conf" /etc/nginx/nginx.conf; then
      cat >> /etc/nginx/nginx.conf <<'NGX'

# easymikrotik on-demand Winbox proxies (raw TCP)
stream {
    include /etc/nginx/streams.d/*.conf;
}
NGX
    fi
    # Empty include files so `nginx -t` passes before any grant exists.
    : > /etc/nginx/conf.d/easymikrotik-access.conf
    : > /etc/nginx/streams.d/easymikrotik-access.conf

    # TLS for the WebFig leg. Try Let's Encrypt; fall back to a self-signed cert
    # so nginx still starts (replace it with a real cert later).
    CERT="/etc/letsencrypt/live/${ACCESS_HOST}/fullchain.pem"
    KEY="/etc/letsencrypt/live/${ACCESS_HOST}/privkey.pem"
    if [[ ! -f "${CERT}" ]]; then
      if command -v certbot >/dev/null 2>&1 || \
         DEBIAN_FRONTEND=noninteractive apt-get install -y certbot >/dev/null 2>&1; then
        certbot certonly --nginx -d "${ACCESS_HOST}" --non-interactive \
            --agree-tos -m "admin@${ACCESS_HOST}" || true
      fi
    fi
    if [[ ! -f "${CERT}" ]]; then
      CERT="/etc/ssl/easymikrotik-${ACCESS_HOST}.crt"
      KEY="/etc/ssl/easymikrotik-${ACCESS_HOST}.key"
      [[ -f "${CERT}" ]] || openssl req -x509 -newkey rsa:2048 -nodes \
          -keyout "${KEY}" -out "${CERT}" -days 825 \
          -subj "/CN=${ACCESS_HOST}" >/dev/null 2>&1
      echo "NOTE: using a self-signed cert for ${ACCESS_HOST} (browser will warn)."
    fi

    # Write the access: block into config.yaml (PyYAML ships in the venv).
    "${APP_DIR}/.venv/bin/python" - "${CONFIG_FILE}" "${ACCESS_HOST}" \
        "${APP_DIR}/access-grants.json" "${CERT}" "${KEY}" <<'PY'
import sys, yaml
path, host, grants, cert, key = sys.argv[1:6]
try:
    with open(path) as f: data = yaml.safe_load(f) or {}
except Exception:
    data = {}
data["access"] = {
    "hub_host": host, "ttl_minutes": 15, "grants_file": grants,
    "tls_cert": cert, "tls_key": key,
    "nginx_http_conf": "/etc/nginx/conf.d/easymikrotik-access.conf",
    "nginx_stream_conf": "/etc/nginx/streams.d/easymikrotik-access.conf"}
with open(path, "w") as f: yaml.safe_dump(data, f, sort_keys=False)
print("access config written to", path)
PY

    # Grants file (owned by the web service so it can record open/close).
    [ -f "${APP_DIR}/access-grants.json" ] || echo '{"grants":{}}' \
        > "${APP_DIR}/access-grants.json"
    chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/access-grants.json"

    # Reload units: .path applies on open/close, .timer expires grants (auto-close).
    # These are copied verbatim rather than generated, so the /opt/mikromon
    # baked into them has to be rewritten for a non-default APP_DIR -- every
    # other unit gets APP_DIR substituted because it is written by a heredoc.
    cp "${SRC_DIR}/deploy/easymikrotik-access-reload."* /etc/systemd/system/
    sed -i "s#/opt/mikromon#${APP_DIR}#g"         /etc/systemd/system/easymikrotik-access-reload.service         /etc/systemd/system/easymikrotik-access-reload.path         /etc/systemd/system/easymikrotik-access-reload.timer
    systemctl daemon-reload
    systemctl enable --now easymikrotik-access-reload.path
    systemctl enable --now easymikrotik-access-reload.timer

    # No sudo rules here any more. mikromon-web runs with NoNewPrivileges,
    # so sudo from inside it is refused by the kernel whatever sudoers says;
    # the rules this used to write never once took effect. What they were
    # for is done by mikromon-status.timer (below), which runs as root.

    if command -v ufw >/dev/null 2>&1; then
      ufw allow 20000:24999/tcp comment 'easymikrotik WebFig'
      ufw allow 25000:29999/tcp comment 'easymikrotik Winbox'
    fi
    nginx -t && { systemctl reload nginx || systemctl restart nginx; }
    cd "${APP_DIR}"
    "${APP_DIR}/.venv/bin/python" -m mikromon access-apply -c "${CONFIG_FILE}"
  ) >"${ACCESS_LOG}" 2>&1
  if [ $? -eq 0 ]; then
    log "Remote access ready on ${ACCESS_HOST} (per-device WebFig/Winbox)."
  else
    log "WARN: remote-access (nginx) setup failed — see ${ACCESS_LOG} and"
    log "      deploy/REMOTE-ACCESS.md. The rest of the install is unaffected."
  fi
  set -e
else
  log "Remote access (WebFig/Winbox) not configured — re-run with"
  log "ACCESS_HOST=your.public.hostname to enable it (see deploy/REMOTE-ACCESS.md)."
fi

# ---------------------------------------------------------------------------
# Domain reverse proxy — point a domain (e.g. easymikrotik.com, or a
# per-region hostname like us.easymikrotik.com) at THIS box. Off by default —
# a fresh server must be told explicitly, so standing up a second/third/etc.
# server (e.g. one per region) never silently tries to grab TLS for a domain
# that isn't actually pointed at it. Set DOMAIN= as an env var, e.g.:
#   DOMAIN=easymikrotik.com sudo bash deploy/install.sh
# Or add  web.domain: easymikrotik.com  to config.yaml and re-run (that's
# also how a re-run keeps using the domain a PREVIOUS run already set up).
# The installer: installs nginx, gets a Let's Encrypt TLS cert for the domain,
# writes an HTTPS reverse-proxy config (port 443 → localhost:8080), redirects
# HTTP 80 → HTTPS, and sets web.secure_cookies: true in config.yaml.
# Safe to re-run — idempotent. Login over the server's plain IP:8080 keeps
# working even with a domain configured (see web.py's _cookie_header).
# ---------------------------------------------------------------------------
DOMAIN="${DOMAIN:-}"
if [[ -z "${DOMAIN}" ]] && [[ -f "${APP_DIR}/config.yaml" ]] \
   && [[ -x "${APP_DIR}/.venv/bin/python" ]]; then
  DOMAIN="$("${APP_DIR}/.venv/bin/python" - "${APP_DIR}/config.yaml" <<'PY'
import sys
try:
    import yaml
    with open(sys.argv[1]) as f:
        c = yaml.safe_load(f) or {}
    print((c.get("web") or {}).get("domain", ""))
except Exception:
    pass
PY
  )" || DOMAIN=""
fi

if [[ -n "${DOMAIN}" ]]; then
  step "Setting up HTTPS domain: ${DOMAIN}"
  DOMAIN_LOG="${APP_DIR}/domain-install-error.log"
  set +e
  (
    set -e
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        nginx certbot python3-certbot-nginx

    # UFW: allow HTTP and HTTPS so certbot and the browser can reach the server.
    if command -v ufw &>/dev/null; then
      ufw allow 80/tcp  comment "HTTP (Let's Encrypt + redirect)"  || true
      ufw allow 443/tcp comment "HTTPS (${DOMAIN})"               || true
    fi

    # Minimal HTTP-only server block so certbot's HTTP-01 challenge works.
    NGINX_CONF="/etc/nginx/sites-available/easymikrotik"
    cat > "${NGINX_CONF}" <<NGX
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN} www.${DOMAIN};
    location / { return 301 https://\$host\$request_uri; }
    location /.well-known/acme-challenge/ { root /var/www/html; }
}
NGX
    ln -sf "${NGINX_CONF}" /etc/nginx/sites-enabled/easymikrotik 2>/dev/null || true
    # Remove the default site so it doesn't conflict on port 80.
    rm -f /etc/nginx/sites-enabled/default
    nginx -t && { systemctl reload nginx || systemctl restart nginx; }

    # Obtain/renew the TLS cert.  --nginx plugin handles the verification.
    certbot certonly --nginx \
        -d "${DOMAIN}" -d "www.${DOMAIN}" \
        --non-interactive --agree-tos \
        -m "admin@${DOMAIN}" \
        --deploy-hook "systemctl reload nginx" || true

    CERT="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
    KEY="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"
    if [[ ! -f "${CERT}" ]]; then
      echo "Let's Encrypt cert not obtained — using self-signed (browser will warn)."
      CERT="/etc/ssl/easymikrotik-${DOMAIN}.crt"
      KEY="/etc/ssl/easymikrotik-${DOMAIN}.key"
      [[ -f "${CERT}" ]] || openssl req -x509 -newkey rsa:2048 -nodes \
          -keyout "${KEY}" -out "${CERT}" -days 825 \
          -subj "/CN=${DOMAIN}" >/dev/null 2>&1
    fi

    # HSTS only with a REAL certificate. On a self-signed one it would tell
    # the browser to refuse http AND refuse to let anyone click through the
    # certificate warning -- locking the operator out of their own server
    # with no way back except clearing HSTS state in the browser.
    #
    # Without it the site is merely reachable over http, which is how a
    # session ends up in the clear behind a small "Not secure" that nobody
    # reads: one old bookmark or one plain link is enough.
    HSTS_LINE=""
    if [[ -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]]; then
      HSTS_LINE='    add_header Strict-Transport-Security "max-age=31536000" always;'
    fi

    # Rate limits, per visitor address, so one visitor cannot flood the
    # site: 10 requests a second (bursts of 120 -- far above a person
    # clicking around), 20 login/sign-up posts a minute, 60 connections at
    # once. Past them nginx answers 429 without bothering Python. The
    # dashboard keeps its own limits too (mikromon/webguard.py), which is
    # also why X-Real-IP below must stay \$remote_addr: the app trusts it
    # from nginx and from nowhere else. Single quotes: written as-is.
    RL_ZONES='# Rate limits per visitor address (see deploy/install.sh).
limit_req_zone  $binary_remote_addr zone=em_req:10m rate=10r/s;
map $request_method $em_post_addr { POST $binary_remote_addr; default ""; }
limit_req_zone  $em_post_addr zone=em_auth:10m rate=20r/m;
limit_conn_zone $binary_remote_addr zone=em_conn:10m;'
    RL_SERVER='    limit_req_status  429;
    limit_conn_status 429;
    limit_conn        em_conn 60;'
    RL_ALL='        limit_req zone=em_req burst=120 nodelay;'
    RL_AUTH='        limit_req zone=em_auth burst=20 nodelay;'

    write_site() {
    cat > "${NGINX_CONF}" <<NGX
${RL_ZONES}

# HTTP → HTTPS redirect
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN} www.${DOMAIN};
    server_tokens off;
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 301 https://\$host\$request_uri; }
}

# HTTPS dashboard proxy
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name ${DOMAIN} www.${DOMAIN};

    ssl_certificate     ${CERT};
    ssl_certificate_key ${KEY};
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_session_cache   shared:SSL:10m;

    # Security headers. "always" puts them on error pages too.
    #
    # Content-Security-Policy: scripts only from this site, nothing to
    # embed (object-src), no <base> hijack, and no framing by other sites.
    # The dashboard's pages carry their own inline scripts and onclick
    # handlers, so inline script is allowed -- the protection kept is that
    # no script can be loaded from anywhere else. Styles, fonts and images
    # may come over https so an uploaded invoice design with a web font
    # still renders. No form-action: paying redirects a posted form to Yoco
    # (and the old PayFast page posts there), which form-action would block.
    #
    # Permissions-Policy: switch off browser features the site never uses,
    # so injected code cannot ask for them either.
    server_tokens off;
    add_header X-Frame-Options        SAMEORIGIN always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy        strict-origin-when-cross-origin always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https:; img-src 'self' data: https:; font-src 'self' data: https:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; upgrade-insecure-requests" always;
    add_header Permissions-Policy     "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), magnetometer=(), gyroscope=(), accelerometer=()" always;
${HSTS_LINE}

    # Slow or oversized requests: a visitor trickling headers or a body to
    # hold connections open is cut off; forms are small.
${RL_SERVER}
    client_header_timeout 15s;
    client_body_timeout   30s;
    send_timeout          60s;
    keepalive_timeout     30s;
    client_max_body_size  2m;

    # Proxy to the Python dashboard (every location below inherits these).
    proxy_http_version 1.1;
    proxy_set_header   Host              \$host;
    proxy_set_header   X-Real-IP         \$remote_addr;
    proxy_set_header   X-Forwarded-For   \$proxy_add_x_forwarded_for;
    proxy_set_header   X-Forwarded-Proto \$scheme;
    proxy_read_timeout 120s;
    proxy_buffering    off;

    location / {
${RL_ALL}
        proxy_pass http://127.0.0.1:${WEB_PORT};
    }
    # Logging in and signing up: each try costs a password hash, and a
    # sign-up sends an email, so posts here are limited far more tightly.
    location ~ ^/(login|signup)(/|\$) {
${RL_ALL}
${RL_AUTH}
        proxy_pass http://127.0.0.1:${WEB_PORT};
    }
    # The superadmin's server-backup upload is the one large body.
    location = /superadmin/backup/restore-upload {
        client_max_body_size    4g;
        client_body_timeout     120s;
        proxy_request_buffering off;
        proxy_read_timeout      600s;
        proxy_pass http://127.0.0.1:${WEB_PORT};
    }
}
NGX
    }
    write_site
    # A config nginx refuses would stay on disk and stop nginx at its next
    # restart. If it is the rate limits it objects to (an old nginx, say),
    # keep the site and drop them, rather than leave a broken file behind.
    if ! nginx -t >/dev/null 2>&1; then
      echo "nginx refused the rate limits; writing the site without them."
      RL_ZONES=""; RL_SERVER=""; RL_ALL=""; RL_AUTH=""
      write_site
    fi
    nginx -t && { systemctl reload nginx || systemctl restart nginx; }

    # Save domain to config.yaml.
    # Only enable secure_cookies when we have a real Let's Encrypt cert —
    # a self-signed cert still serves HTTPS but the browser won't trust it
    # for cookie purposes until the user explicitly accepts it, so keeping
    # secure_cookies=false until a real cert is in place avoids a login loop.
    LE_CERT="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
    REAL_CERT="false"
    [[ -f "${LE_CERT}" ]] && REAL_CERT="true"
    "${APP_DIR}/.venv/bin/python" - "${APP_DIR}/config.yaml" "${DOMAIN}" "${REAL_CERT}" <<'PY'
import sys
try:
    import yaml
    path, domain, real_cert = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(path) as f:
        data = yaml.safe_load(f) or {}
    web = data.setdefault("web", {})
    web["domain"] = domain
    web["secure_cookies"] = (real_cert == "true")
    with open(path, "w") as f:
        yaml.safe_dump(data, f, sort_keys=False)
    status = "true" if real_cert == "true" else "false (self-signed cert — re-run after DNS propagates)"
    print(f"config.yaml updated: web.domain={domain}, secure_cookies={status}")
except Exception as e:
    print(f"config.yaml update failed: {e}")
PY
    chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/config.yaml"
  ) >"${DOMAIN_LOG}" 2>&1
  DOM_OK=$?
  set -e
  if [[ ${DOM_OK} -eq 0 ]]; then
    log "HTTPS domain ready: https://${DOMAIN}"
    log "HTTP redirects to HTTPS automatically."
    # This line used to say "Cert auto-renews via certbot systemd timer"
    # without anything having checked that such a timer exists or runs. A
    # Let's Encrypt certificate lasts 90 days, Let's Encrypt no longer sends
    # expiry warnings, and a renewal that silently stopped is invisible until
    # every browser refuses the site at once. So: arm it, then verify it.
    systemctl enable --now certbot.timer >/dev/null 2>&1 || true
    RENEW_TIMER=""
    for t in certbot.timer snap.certbot.renew.timer; do
      if [[ "$(systemctl is-active "$t" 2>/dev/null)" == "active" ]]; then
        RENEW_TIMER="$t"; break
      fi
    done
    if [[ -n "${RENEW_TIMER}" ]]; then
      log "Cert renewal is armed (${RENEW_TIMER})."
    else
      log "WARN: nothing is scheduled to renew the TLS certificate."
      log "      It will simply expire in 90 days. Fix with:"
      log "        sudo systemctl enable --now certbot.timer"
    fi
    if certbot renew --dry-run >/dev/null 2>&1; then
      log "Renewal dry run passed, so the real one will work too."
    else
      log "WARN: 'certbot renew --dry-run' FAILED. Renewal will not happen."
      log "      Run it by hand to see why: sudo certbot renew --dry-run"
    fi
    CERT_END="$(openssl x509 -enddate -noout \
        -in "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" 2>/dev/null \
        | cut -d= -f2)"
    [[ -n "${CERT_END}" ]] && log "Certificate valid until ${CERT_END}."
    # With HTTPS working, the plain-HTTP dashboard port is only kept as a way
    # in from the office network and the VPN, for the day the domain or the
    # certificate breaks. From the internet it would carry passwords
    # unencrypted and skip nginx's timeouts and limits. (Step 8 opens it to
    # everyone on every run; this narrows it again, so a re-run is safe.)
    if command -v ufw &>/dev/null \
       && [[ -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]]; then
      ufw delete allow "${WEB_PORT}/tcp" >/dev/null 2>&1 || true
      for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10; do
        ufw allow from "${net}" to any port "${WEB_PORT}" proto tcp \
            comment "mikromon dashboard (LAN and VPN only)" >/dev/null 2>&1 || true
      done
      log "Port ${WEB_PORT} now answers the local network and the VPN only;"
      log "from the internet, use https://${DOMAIN}."
    fi
  else
    log "WARN: domain setup failed. Check: cat ${DOMAIN_LOG}"
    log "      Make sure ${DOMAIN} DNS A record points to this server first."
  fi
else
  log "Domain proxy not configured. To enable HTTPS on your domain:"
  log "  DOMAIN=easymikrotik.com sudo bash deploy/install.sh"
  log "  (DNS A record must already point to this server)"
fi

# ---------------------------------------------------------------------------
# Auto-correct secure_cookies in config.yaml.
# Rule: true only when a real Let's Encrypt cert exists for the domain.
# This self-heals on every re-run so the user never has to edit the file.
# ---------------------------------------------------------------------------
step "Checking secure_cookies setting"
"${APP_DIR}/.venv/bin/python" - "${APP_DIR}/config.yaml" <<'PY'
import sys, os
try:
    import yaml
    path = sys.argv[1]
    with open(path) as f:
        data = yaml.safe_load(f) or {}
    web    = data.get("web") or {}
    domain = web.get("domain", "")
    current = web.get("secure_cookies", False)
    # A real cert exists when certbot put it here.
    le_cert = f"/etc/letsencrypt/live/{domain}/fullchain.pem" if domain else ""
    should_be = bool(domain and le_cert and os.path.isfile(le_cert))
    if current != should_be:
        web["secure_cookies"] = should_be
        data["web"] = web
        with open(path, "w") as f:
            yaml.safe_dump(data, f, sort_keys=False)
        print(f"  secure_cookies: {current} → {should_be}" +
              ("" if should_be else
               "  (no Let's Encrypt cert yet — login will work over HTTP)"))
    else:
        print(f"  secure_cookies already correct ({current})")
except Exception as e:
    print(f"  WARNING: could not check secure_cookies: {e}")
PY

# ---------------------------------------------------------------------------
# Root status snapshot — what the dashboard cannot read for itself.
#
# mikromon-web runs unprivileged with NoNewPrivileges=true, so sudo can never
# work from inside it: the kernel refuses, whatever sudoers says. Earlier
# builds tried anyway (sudo wg show, sudo nginx -t), and the Platform panel
# told people to add sudoers lines that could not take effect -- then
# reported the refusal as "nginx refuses its own configuration".
#
# Instead this root timer writes what only root can see into
# /run/mikromon-status every 30 seconds, readable by the service group only:
#   wg0.dump   `wg show wg0 dump`, private and preshared keys blanked out
#   wg0.txt    `wg show wg0`, which never prints the private key
#   nginx-t    `nginx -t` output, last line exit=<code>
#   certs.tsv  path <TAB> notAfter for every certificate this server holds
# The directory belongs to root, so the dashboard can read it and nothing
# more; the script lives outside ${APP_DIR}, which the dashboard can write.
# ---------------------------------------------------------------------------
step "Installing the root status snapshot (mikromon-status.timer)"
set +e
(
  set -e
  install -d -o root -g root -m 755 /usr/local/lib/mikromon
  cat > /usr/local/lib/mikromon/status-snapshot.sh <<'SNAP'
#!/usr/bin/env bash
# Installed by mikromon's deploy/install.sh. Runs as root, with the
# dashboard's group, from mikromon-status.service; see install.sh.
set -u -o pipefail
umask 027
cd /run/mikromon-status || exit 1

# WireGuard. A dump's first line carries the hub's private key and each peer
# line its preshared key: both are blanked on the way through, so neither is
# ever written to disk here.
if wg show wg0 dump 2> .wg0.err \
     | awk 'BEGIN { FS = OFS = "\t" }
            NR == 1 { $1 = "(hidden)" }
            NR > 1 && $2 != "(none)" { $2 = "(hidden)" }
            { print }' > .wg0.dump; then
  mv -f .wg0.dump wg0.dump
  if wg show wg0 > .wg0.txt 2>/dev/null; then mv -f .wg0.txt wg0.txt; fi
  rm -f .wg0.err wg0.err
else
  mv -f .wg0.err wg0.err
  rm -f .wg0.dump .wg0.txt wg0.dump wg0.txt
fi

if command -v nginx >/dev/null 2>&1; then
  rc=0
  nginx -t > .nginx-t 2>&1 || rc=$?
  echo "exit=${rc}" >> .nginx-t
  mv -f .nginx-t nginx-t
else
  rm -f nginx-t
fi

: > .certs.tsv
for c in /etc/letsencrypt/live/*/fullchain.pem /etc/ssl/easymikrotik-*.crt; do
  [ -f "$c" ] || continue
  end="$(openssl x509 -enddate -noout -in "$c" 2>/dev/null)" || continue
  printf '%s\t%s\n' "$c" "${end#notAfter=}" >> .certs.tsv
done
mv -f .certs.tsv certs.tsv
exit 0
SNAP
  chmod 755 /usr/local/lib/mikromon/status-snapshot.sh

  # RuntimeDirectoryPreserve keeps /run/mikromon-status between runs: a
  # oneshot "stops" the moment it finishes, and without it systemd would
  # delete the directory -- and every reading in it -- each time.
  cat > /etc/systemd/system/mikromon-status.service <<UNIT
[Unit]
Description=Snapshot WireGuard, nginx and certificate state for the mikromon dashboard
[Service]
Type=oneshot
Group=${SERVICE_USER}
RuntimeDirectory=mikromon-status
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
ExecStart=/usr/bin/bash /usr/local/lib/mikromon/status-snapshot.sh
PrivateTmp=true
ProtectHome=true
UNIT
  cat > /etc/systemd/system/mikromon-status.timer <<UNIT
[Unit]
Description=Refresh the mikromon dashboard's root status snapshot
[Timer]
OnBootSec=20s
OnUnitActiveSec=30s
AccuracySec=5s
[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now mikromon-status.timer
  systemctl start mikromon-status.service

  # The sudo rules earlier builds wrote, and that the panel told people to
  # add, cannot take effect for a NoNewPrivileges service. Removed so nobody
  # mistakes them for what makes anything work.
  for f in /etc/sudoers.d/mikromon-access /etc/sudoers.d/mikromon-wg \
           /etc/sudoers.d/mikromon-nginx; do
    if [[ -f "$f" ]]; then
      rm -f "$f"
      echo "Removed $f (sudo cannot work from inside the dashboard)."
    fi
  done
)
STATUS_OK=$?
set -e
if [[ ${STATUS_OK} -eq 0 ]]; then
  log "Root status snapshot armed (mikromon-status.timer, every 30s)."
else
  log "WARN: could not install mikromon-status.timer. The Platform panel"
  log "      will not be able to read WireGuard or nginx state."
fi

# ---------------------------------------------------------------------------
# Off-site backups: every night, encrypted, uploaded off this server.
# Set up in Platform admin > Off-site backups; until then the job records
# that it is switched off and does nothing. Runs as the service user -- root
# opening the databases would leave files the service cannot write -- and
# systemd hands it a read-only copy of the hub's WireGuard key, which has to
# be in the backup: every router dials home to it.
# ---------------------------------------------------------------------------
step "Arming nightly off-site backups (mikromon-offsite.timer)"
OFFSITE_CRED=""
if [[ -f /etc/wireguard/wg0.key ]]; then
  OFFSITE_CRED="LoadCredential=hub-wg-key:/etc/wireguard/wg0.key"
fi
cat > /etc/systemd/system/mikromon-offsite.service <<UNIT
[Unit]
Description=EasyMikroTik off-site backup (encrypted, uploaded off this server)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${APP_DIR}
${OFFSITE_CRED}
ExecStartPre=/bin/rm -f ${APP_DIR}/offsite-run-now
ExecStart=${APP_DIR}/.venv/bin/python -m mikromon offsite-backup -c ${APP_DIR}/config.yaml
Nice=10
IOSchedulingClass=idle
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${APP_DIR}
UNIT
cat > /etc/systemd/system/mikromon-offsite.timer <<UNIT
[Unit]
Description=Nightly EasyMikroTik off-site backup
[Timer]
OnCalendar=*-*-* 02:30:00
RandomizedDelaySec=1800
Persistent=true
[Install]
WantedBy=timers.target
UNIT
# "Back up now" in Platform admin drops this file; the service removes it.
cat > /etc/systemd/system/mikromon-offsite.path <<UNIT
[Unit]
Description=Run the off-site backup when Platform admin asks
[Path]
PathExists=${APP_DIR}/offsite-run-now
Unit=mikromon-offsite.service
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
if systemctl enable --now mikromon-offsite.timer mikromon-offsite.path; then
  log "Off-site backups armed: nightly around 02:30 (set the storage in"
  log "Platform admin > Off-site backups)."
else
  log "WARN: could not arm mikromon-offsite.timer -- off-site backups will"
  log "      not run until this is fixed."
fi
[[ -n "${OFFSITE_CRED}" ]] || log "WARN: /etc/wireguard/wg0.key not found --" \
  "off-site backups will not include the hub's WireGuard key."

# ---------------------------------------------------------------------------
# Enable and start both services — always, not just on upgrade.
# mikromon first (monitor daemon), then mikromon-web (dashboard).
# ---------------------------------------------------------------------------
step "Enabling and starting mikromon services"
for svc in mikromon mikromon-web; do
    systemctl enable "${svc}" 2>/dev/null || true
    if systemctl is-active --quiet "${svc}" 2>/dev/null; then
        systemctl restart "${svc}" && log "Restarted ${svc}" \
            || log "WARN: could not restart ${svc} — check: journalctl -u ${svc} -e"
    else
        systemctl start "${svc}" && log "Started ${svc}" \
            || log "WARN: could not start ${svc} — check: journalctl -u ${svc} -e"
    fi
done

# Resolve the server's primary IP for the final message.
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
SERVER_IP="${SERVER_IP:-<your-server-ip>}"

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------
cat <<EOF

============================================================
  mikromon installed / upgraded successfully!
============================================================

Dashboard will be available at:
$(if [[ -n "${DOMAIN}" ]]; then
    echo "  https://${DOMAIN}  (landing: https://${DOMAIN}/landing)"
  else
    echo "  http://${SERVER_IP}:${WEB_PORT}  (landing preview: http://${SERVER_IP}:${WEB_PORT}/landing)"
  fi)

Next steps:

  1. Edit the config (SMTP credentials, devices, etc.):
       sudo -u ${SERVICE_USER} nano ${APP_DIR}/config.yaml

  2. Test the router connection:
       sudo -u ${SERVICE_USER} \\
         ${APP_DIR}/.venv/bin/python -m mikromon test-connection \\
         -c ${APP_DIR}/config.yaml

  3. Test email delivery:
       sudo -u ${SERVICE_USER} \\
         ${APP_DIR}/.venv/bin/python -m mikromon test-email \\
         -c ${APP_DIR}/config.yaml

  4. Enable and start both services:
       sudo systemctl enable --now mikromon mikromon-web

  5. Watch the logs:
       journalctl -u mikromon -f
       journalctl -u mikromon-web -f

============================================================
EOF

# ---------------------------------------------------------------------------
# Post-install: copy log, write status summary
# ---------------------------------------------------------------------------
cp "${LOG_FILE}" "${APP_DIR}/last-install.log" 2>/dev/null || true

# Say what is actually present, rather than what was meant to be. Every
# serious fault here has been something reported as done that was not.
step "Checking what is actually installed"
{
  if [[ -s "${APP_DIR}/zoho-oauth.json" ]] \
     && grep -q '"refresh_token"' "${APP_DIR}/zoho-oauth.json" 2>/dev/null; then
    ZORG="$(grep -o '"organization_name"[^,]*' "${APP_DIR}/zoho-oauth.json" \
            2>/dev/null | cut -d'"' -f4)"
    log "Zoho credentials: present${ZORG:+ (${ZORG})}"
    chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/zoho-oauth.json" 2>/dev/null || true
    chmod 600 "${APP_DIR}/zoho-oauth.json" 2>/dev/null || true
  elif [[ -e "${APP_DIR}/zoho-oauth.json" ]]; then
    log "WARN: ${APP_DIR}/zoho-oauth.json exists but holds no refresh token."
    log "      Re-run: python3 tools/zoho_setup.py"
  else
    log "Zoho credentials: not set up (python3 tools/zoho_setup.py)"
  fi

  for C in /etc/letsencrypt/live/*/fullchain.pem; do
    [[ -f "$C" ]] || continue
    D="$(basename "$(dirname "$C")")"
    E="$(openssl x509 -enddate -noout -in "$C" 2>/dev/null | cut -d= -f2)"
    if [[ -n "$E" ]]; then
      if openssl x509 -checkend 604800 -noout -in "$C" >/dev/null 2>&1; then
        log "Certificate ${D}: valid until ${E}"
      else
        log "WARN: certificate ${D} expires within 7 days (${E})."
        log "      sudo certbot renew --dry-run   # then: sudo certbot renew"
      fi
    fi
  done
} 2>/dev/null || true

{
  echo "Date   : $(date)"
  echo "Commit : $(git -C "${SRC_DIR}" log --oneline -1 2>/dev/null || echo unknown)"
  echo "WireGuard (wg-quick@wg0)  : $(systemctl is-active wg-quick@wg0  2>/dev/null || echo unknown)"
  echo "mikromon                  : $(systemctl is-active mikromon        2>/dev/null || echo unknown)"
  echo "mikromon-web              : $(systemctl is-active mikromon-web    2>/dev/null || echo unknown)"
} | tee "${APP_DIR}/install-status.txt"

echo ""
echo "Full log  : cat ${APP_DIR}/last-install.log"
echo "Status    : cat ${APP_DIR}/install-status.txt"
