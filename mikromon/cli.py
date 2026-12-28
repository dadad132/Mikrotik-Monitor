"""Command-line interface for mikromon."""
from __future__ import annotations

import argparse
import logging
import os
import sys

from . import __version__
from .checks import ALL_CHECKS
from .config import ConfigError, load_config
from .device import Device, DeviceError
from .engine import Engine
from .notify import build_notifiers
from .util import as_int, human_duration, uptime_to_seconds

log = logging.getLogger("mikromon")


def _setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mikromon",
        description="Monitor MikroTik routers and email the IT admin when "
                    "something happens (WAN failover, internet down, reboots, "
                    "resource exhaustion, suspicious logins, config changes).",
    )
    p.add_argument("command", nargs="?", default="run",
                   choices=["run", "once", "demo", "dashboard",
                            "test-connection", "test-email", "list-checks",
                            "useradd", "userlist", "userdel", "passwd",
                            "set-devices", "set-superadmin", "backup-list",
                            "backup-now", "backup-server", "restore-server",
                            "access-apply", "offsite-backup",
                            "reset-2fa"],
                   help="run | once | demo | dashboard | test-connection | "
                        "test-email | list-checks | useradd | userlist | "
                        "userdel | passwd | set-devices | set-superadmin | "
                        "backup-list | backup-now | backup-server | "
                        "restore-server | access-apply | offsite-backup | "
                        "reset-2fa")
    p.add_argument("-c", "--config", default="config.yaml",
                   help="path to config file (default: config.yaml)")
    p.add_argument("--dry-run", action="store_true",
                   help="run checks but print alerts instead of sending them")
    p.add_argument("--interval", type=float, default=1.5,
                   help="seconds between polls in demo mode (default: 1.5)")
    p.add_argument("--serve", action="store_true",
                   help="in demo mode, serve the dashboard after the scenario")
    p.add_argument("--port", type=int, default=None,
                   help="web dashboard port (default: 8080)")
    # user-management arguments
    p.add_argument("--user",
                   help="email (useradd/userdel/passwd/set-devices/set-superadmin)")
    p.add_argument("--password", help="password (useradd/passwd)")
    p.add_argument("--role", choices=["owner", "member"], default="member",
                   help="role for useradd (default: member)")
    p.add_argument("--company",
                   help="new company name — useradd creates it with this user "
                        "as owner")
    p.add_argument("--org", type=int,
                   help="existing company id to add a member to (useradd)")
    p.add_argument("--devices", default="",
                   help="comma-separated device names this user may see, or '*' "
                        "for all (useradd/set-devices)")
    p.add_argument("--revoke", action="store_true",
                   help="revoke instead of grant (set-superadmin)")
    # config-push arguments
    p.add_argument("--apply", action="store_true",
                   help="actually apply a config-push (default is a safe dry-run)")
    p.add_argument("--device",
                   help="limit a push command (backup-*) to one device by name")
    p.add_argument("--name", help="backup file name (backup-now)")
    p.add_argument("-o", "--out", help="output file path (backup-server)")
    p.add_argument("--archive", help="backup archive to read (restore-server)")
    p.add_argument("--identity",
                   help="file holding the private key (AGE-SECRET-KEY-1...) "
                        "that opens an encrypted off-site backup "
                        "(restore-server)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="enable DEBUG logging")
    p.add_argument("--version", action="version", version=f"mikromon {__version__}")
    return p


def main(argv=None) -> int:
    # Make Unicode (σ, — , °C) printable on legacy Windows code pages.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    args = build_parser().parse_args(argv)

    # `demo` is self-contained — it needs no config file or real router.
    if args.command == "demo":
        _setup_logging("DEBUG" if args.verbose else "INFO")
        return _cmd_demo(args)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    _setup_logging("DEBUG" if args.verbose else config.log_level)

    if args.command in ("useradd", "userlist", "userdel", "passwd",
                        "set-devices", "set-superadmin", "reset-2fa"):
        return _cmd_users(args, config)

    if args.command in ("backup-list", "backup-now"):
        return _cmd_push(args, config)

    if args.command == "backup-server":
        return _cmd_backup_server(args, config)

    if args.command == "restore-server":
        return _cmd_restore_server(args, config)

    if args.command == "offsite-backup":
        # Run nightly by mikromon-offsite.timer (deploy/install.sh).
        from . import offsite
        status = offsite.run(config, args.config)
        if status.get("ok"):
            print(f"Uploaded {status.get('object')} "
                  f"({status.get('size', 0):,} bytes)"
                  + ("" if status.get("wireguard") else
                     " -- WITHOUT the hub's WireGuard key, which this run "
                     "could not read"))
            return 0
        print(f"Off-site backup not made: {status.get('error')}",
              file=sys.stderr)
        return 1

    if args.command == "access-apply":
        return _cmd_access_apply(config)

    if args.command == "dashboard":
        from . import web

        if not config.metrics_db:
            print("Set 'metrics_db:' in the config to enable the dashboard.",
                  file=sys.stderr)
            return 2
        web.serve(config.metrics_db, config.state_file, config.web_host,
                  args.port or config.web_port, auth_db=config.auth_db,
                  secure_cookies=config.web_secure_cookies,
                  metrics_token=config.metrics_token,
                  devices_db=config.devices_db, defaults=config.defaults,
                  push_log_db=config.push_log_db, access_cfg=config.access,
                  billing_cfg=config.billing, smtp_cfg=config.smtp,
                  config_path=args.config, alert_log_db=config.alert_log_db,
                  telegram_cfg=getattr(config, "telegram", None),
                  provision_fetch_insecure=config.web_provision_fetch_insecure)
        return 0

    if args.command == "list-checks":
        return _cmd_list_checks(config)
    if args.command == "test-connection":
        return _cmd_test_connection(config)
    if args.command == "test-email":
        return _cmd_test_email(config)

    engine = Engine(config, dry_run=args.dry_run)
    if args.command == "once":
        # A single poll — suitable for cron. Sends real alerts unless --dry-run.
        # State persists in state.json, so `confirmations` still applies across
        # successive cron invocations.
        alerts = engine.run_once()
        print(f"Cycle complete: {len(alerts)} alert(s).")
        for a in alerts:
            print("  " + a.one_line())
        return 0

    try:
        engine.run()
    except KeyboardInterrupt:
        pass
    return 0


# ----- sub-commands ---------------------------------------------------------
def _cmd_list_checks(config) -> int:
    print("Available checks:")
    for cls in ALL_CHECKS:
        print(f"  {cls.name:12s} flags={','.join(cls.flags)} "
              f"requires={','.join(cls.requires)}")
    print("\nPer-device enablement:")
    for dev in config.devices:
        on = [cls.name for cls in ALL_CHECKS if cls.is_enabled(dev)]
        extra = []
        if dev.check_enabled("reachability"):
            extra.append("reachability")
        print(f"  {dev.name}: {', '.join(extra + on) or '(none)'}")
    return 0


def _cmd_test_connection(config) -> int:
    rc = 0
    for cfg in config.devices:
        dev = Device(cfg)
        print(f"\n== {cfg.name} ({cfg.host}:{cfg.api_port}) ==")
        if not dev.reachable():
            print("  UNREACHABLE (no TCP response on the API port)")
            rc = 1
            continue
        try:
            dev.connect()
            snap = dev.fetch(["resource"])
            res = snap.resource
            print(f"  OK  board={res.get('board-name', '?')} "
                  f"version={res.get('version', '?')}")
            print(f"      uptime={human_duration(uptime_to_seconds(res.get('uptime')))} "
                  f"cpu={as_int(res.get('cpu-load'))}% "
                  f"free-mem={res.get('free-memory', '?')}")
        except DeviceError as exc:
            print(f"  CONNECT FAILED: {exc}")
            rc = 1
        finally:
            dev.close()
    return rc


def _cmd_users(args, config) -> int:
    from .auth import AuthError, AuthStore

    if not config.auth_db:
        print("Set 'auth_db:' in the config first (e.g. auth_db: ./auth.db).",
              file=sys.stderr)
        return 2
    store = AuthStore(config.auth_db)
    try:
        if args.command == "userlist":
            users = store.list_users()
            if not users:
                print("(no users yet)")
            for u in users:
                devs = "*" if u["devices"] == "*" else ",".join(u["devices"]) or "-"
                org = store.org_name(u["org_id"]) or f"#{u['org_id']}"
                who = u.get("email") or u.get("username") or "?"
                print(f"  {who:28} {org:16} role={u['role']:6} devices={devs}")
            return 0
        if not args.user:
            print("--user (email) is required for this command.", file=sys.stderr)
            return 2
        if args.command == "useradd":
            if not args.password:
                print("--password is required for useradd.", file=sys.stderr)
                return 2
            if args.company:
                org_id = store.signup(args.user, args.password, args.company,
                                      role=args.role)
                print(f"Created company '{args.company}' (id {org_id}) with "
                      f"owner '{args.user}'.")
            elif args.org is not None:
                store.add_member(args.org, args.user, args.password,
                                 role=args.role, devices=args.devices or None)
                print(f"Added {args.role} '{args.user}' to company #{args.org}.")
            else:
                print("Provide --company NAME (new company) or --org ID "
                      "(existing).", file=sys.stderr)
                return 2
        elif args.command == "passwd":
            if not args.password:
                print("--password is required for passwd.", file=sys.stderr)
                return 2
            store.set_password(args.user, args.password)
            print(f"Password updated for '{args.user}'.")
        elif args.command == "set-devices":
            store.set_devices(args.user, args.devices or None)
            print(f"Devices for '{args.user}' set to: {args.devices or '(none)'}")
        elif args.command == "set-superadmin":
            store.set_superadmin(args.user, not args.revoke)
            print(f"'{args.user}' is now "
                  f"{'NOT ' if args.revoke else ''}the platform superadmin.")
        elif args.command == "userdel":
            store.delete_user(args.user)
            print(f"Deleted '{args.user}'.")
        elif args.command == "reset-2fa":
            # For the platform admin who lost both the phone and the
            # recovery codes: nobody else on the website can reset theirs.
            if not store.get_user(args.user):
                raise AuthError(f"No such user: {args.user!r}")
            store.totp_disable(args.user)
            print(f"Two-factor sign-in reset for '{args.user}'. They set it "
                  f"up again when they next sign in.")
        return 0
    except AuthError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()


def _push_device_cfgs(config):
    """Device configs to push to: YAML devices, or the web-managed store."""
    if config.devices:
        return config.devices
    if getattr(config, "devices_db", None):
        from .devices_store import DevicesStore

        store = DevicesStore(config.devices_db)
        try:
            return store.list_configs(config.defaults)
        finally:
            store.close()
    return []


def _cmd_backup_server(args, config) -> int:
    """Bundle every configured mikromon data file (config, auth/devices/
    billing/metrics/push-log/alert-history DBs, the tunnel-IP registry,
    alert state) into one archive — for moving the whole install to a new
    server. See mikromon/backup.py for exactly what is (and isn't)
    included."""
    from .backup import backup_filename, backup_paths, build_archive_to_file

    paths = backup_paths(
        config_path=args.config, auth_db=config.auth_db,
        devices_db=config.devices_db, metrics_db=config.metrics_db,
        push_log_db=config.push_log_db,
        billing_db=(config.billing or {}).get("db"),
        state_file=config.state_file,
        access_grants_file=(config.access or {}).get("grants_file"),
        alert_log_db=config.alert_log_db)
    included = [name for name, path in paths.items() if os.path.isfile(path)]
    if not included:
        print("Nothing to back up — no configured data files were found.",
              file=sys.stderr)
        return 2
    out_path = args.out or backup_filename()
    skipped = build_archive_to_file(paths, out_path)
    print(f"Wrote {out_path} ({os.path.getsize(out_path):,} bytes) "
          f"containing: {', '.join(included)}")
    if skipped:
        print("NOTE: skipped unreadable file(s), not included in the "
              "archive: " + ", ".join(f"{n} ({e})" for n, e in skipped),
              file=sys.stderr)
    if "config.yaml" not in included:
        print("NOTE: config.yaml wasn't found at the path passed via -c — "
              "double-check it's included.", file=sys.stderr)
    print("NOTE: this does NOT include the hub's WireGuard identity "
          "(/etc/wireguard/ on this server) — copy that separately so "
          "already-provisioned routers keep dialing home without changes.")
    return 0


def _cmd_restore_server(args, config) -> int:
    """Restore a backup-server archive onto THIS install, overwriting its
    config/auth/devices/billing/metrics/push-log files with the archive's
    contents. Dry-run by default (shows what would be overwritten); pass
    --apply to actually write. Run with the mikromon/mikromon-web services
    STOPPED — this does not coordinate with a live process holding these
    files open."""
    from .backup import backup_paths, restore_archive

    if not args.archive:
        print("Specify the backup to restore with --archive path/to/backup.tar.gz",
              file=sys.stderr)
        return 2
    if not os.path.isfile(args.archive):
        print(f"No such file: {args.archive}", file=sys.stderr)
        return 2
    if args.archive.endswith(".age"):
        return _restore_encrypted(args, config)
    paths = backup_paths(
        config_path=args.config, auth_db=config.auth_db,
        devices_db=config.devices_db, metrics_db=config.metrics_db,
        push_log_db=config.push_log_db,
        billing_db=(config.billing or {}).get("db"),
        state_file=config.state_file,
        access_grants_file=(config.access or {}).get("grants_file"),
        alert_log_db=config.alert_log_db)
    if not args.apply:
        print("DRY RUN — would overwrite (stop the services, then re-run "
              "with --apply):")
        for name, dest in paths.items():
            print(f"  {name} -> {dest}")
        return 0
    with open(args.archive, "rb") as fh:
        data = fh.read()
    written = restore_archive(data, paths)
    print(f"Restored {len(written)} file(s): {', '.join(written)}")
    print("If you use the on-demand remote-access (Winbox/WebFig) feature, "
          "the restored config.yaml's access: block still points at the OLD "
          "server — re-run 'sudo ACCESS_HOST=<this server> bash "
          "deploy/install.sh' to regenerate it (and the TLS cert) for this "
          "host. It's safe to re-run.")
    print("Now start the services: "
          "sudo systemctl enable --now mikromon mikromon-web")
    return 0


def _restore_encrypted(args, config) -> int:
    """Rebuild from an off-site backup: open it with the private key, put
    back the data files, the secrets key(s) and -- run as root -- the hub's
    WireGuard key, so every router keeps dialing home to this server."""
    import tarfile
    import tempfile

    from . import offsite
    from .backup import _restore_from_tar

    if not args.identity or not os.path.isfile(args.identity):
        print("An encrypted backup needs --identity: the file with the "
              "private key (AGE-SECRET-KEY-1...) shown when the key was "
              "made.", file=sys.stderr)
        return 2
    paths = offsite.archive_paths(config, args.config, cred_dir="/nonexistent")
    paths.pop("system/wireguard/wg0.key", None)
    if not args.apply:
        print("DRY RUN -- would overwrite (stop the services, then re-run "
              "with --apply):")
        for name, dest in paths.items():
            print(f"  {name} -> {dest}")
        print(f"  system/wireguard/wg0.key -> {offsite.WG_KEY_PATH} "
              f"(as root)")
        return 0
    with open(args.identity, encoding="utf-8") as fh:
        identity = fh.read()
    work = tempfile.mkdtemp(prefix="mikromon-restore-")
    plain = os.path.join(work, "backup.tar.gz")
    try:
        offsite.decrypt_file(args.archive, plain, identity)
        with tarfile.open(plain, mode="r:gz") as tar:
            written = _restore_from_tar(tar, paths)
            wg = None
            if "system/wireguard/wg0.key" in tar.getnames():
                wg = tar.extractfile("system/wireguard/wg0.key").read()
    except ValueError as exc:
        print(f"Could not open the backup: {exc}", file=sys.stderr)
        return 2
    finally:
        for p in (plain,):
            if os.path.exists(p):
                os.unlink(p)
        os.rmdir(work)
    as_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if as_root:
        # Written as root, the files would be root's -- and the service,
        # which runs as its own user, could not open its own databases.
        for dest in written:
            st = os.stat(os.path.dirname(os.path.abspath(dest)))
            os.chown(dest, st.st_uid, st.st_gid)
        if wg:
            os.makedirs(os.path.dirname(offsite.WG_KEY_PATH), exist_ok=True)
            fd = os.open(offsite.WG_KEY_PATH,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(wg)
            written.append(offsite.WG_KEY_PATH)
    print(f"Restored {len(written)} file(s): {', '.join(written)}")
    if wg and not as_root:
        print("NOT restored: the hub's WireGuard key -- run this as root "
              "(sudo) so it goes back into /etc/wireguard.", file=sys.stderr)
    elif not wg:
        print("This backup has no WireGuard key in it; routers will need "
              "setting up again unless /etc/wireguard/wg0.key is the old "
              "server's.", file=sys.stderr)
    print("Now re-run 'sudo bash deploy/install.sh': it rebuilds wg0.conf "
          "from the restored key and starts the services.")
    return 0


def _cmd_access_apply(config) -> int:
    """Hub-side: render the active WebFig/Winbox access grants into nginx
    config, reload nginx, and check the ports really opened. Invoked (as
    root) by easymikrotik-access-reload.{path,timer}.

    It used to write the files, ask for a reload and report success whatever
    happened -- a config nginx refused, or a port it could not open, left
    the grant recorded, the unit green and the browser with "connection
    refused". Each step is now checked, and the outcome is written to
    access-status.json for the device page and the Platform self-check."""
    import subprocess
    import time as _time

    from . import access

    acc = config.access or {}
    need = ("grants_file", "nginx_http_conf", "nginx_stream_conf")
    missing = [k for k in need if not acc.get(k)]
    if missing:
        print(f"access config incomplete (missing: {', '.join(missing)}).",
              file=sys.stderr)
        return 2

    def run(cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=60)
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            return None, str(exc)
        return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()

    started = _time.time()
    conf_files = (acc["nginx_http_conf"], acc["nginx_stream_conf"])
    before = {}
    for path in conf_files:
        try:
            with open(path, encoding="utf-8") as fh:
                before[path] = fh.read()
        except OSError:
            before[path] = None
    ports = access.apply_hub_config(
        acc["grants_file"], acc.get("tls_cert", ""), acc.get("tls_key", ""),
        acc["nginx_http_conf"], acc["nginx_stream_conf"],
        # The certificate is for the name the links use: the dashboard's
        # domain when hub_host is a private address it never links to.
        host=access.cert_host(acc.get("hub_host", ""),
                              getattr(config, "web_domain", "")))
    status = {"ran": started, "ports": ports, "ok": True, "error": "",
              "detail": ""}

    def finish(rc):
        status["took"] = round(_time.time() - started, 1)
        try:
            access.write_status(acc["grants_file"], status)
        except OSError as exc:
            print(f"could not record the outcome: {exc}", file=sys.stderr)
        if status["error"]:
            print(status["error"], file=sys.stderr)
            if status["detail"]:
                print(status["detail"], file=sys.stderr)
        else:
            print(f"Applied {len(ports)} active access port(s): "
                  f"{', '.join(map(str, ports)) or '(none)'}")
        return rc

    rc, out = run(["nginx", "-t"])
    if rc is not None and rc != 0:
        # Put back what nginx last accepted. A config it refuses also stops
        # it starting again -- and the dashboard sits behind the same nginx.
        for path, text in before.items():
            try:
                if text is None:
                    os.remove(path)
                else:
                    access._write(path, text)
            except OSError:
                pass
        status.update(ok=False, detail=out[-1500:], error=(
            "nginx refused the configuration: " + access.first_complaint(out)))
        return finish(1)

    reload_out = ""
    for cmd in (["systemctl", "reload", "nginx"], ["nginx", "-s", "reload"]):
        rc, out = run(cmd)
        if rc == 0:
            break
        reload_out = out or reload_out
    else:
        status.update(ok=False, detail=reload_out[-1500:], error=(
            "nginx could not be reloaded (is it running? "
            "sudo systemctl status nginx)"))
        return finish(1)

    closed = access.ports_not_open(ports)
    if closed:
        said = access.nginx_complaints(closed, since=started)
        status.update(ok=False, detail="\n".join(said), error=(
            f"nginx reloaded but did not open port"
            f"{'' if len(closed) == 1 else 's'} "
            f"{', '.join(map(str, closed))}"
            + (": " + access.first_complaint(said[-1]) if said else "")))
        return finish(1)
    return finish(0)


def _cmd_push(args, config) -> int:
    """Config-push (read-write) commands. Dry-run unless --apply is given."""
    from .device import DeviceError
    from .push import Pusher, PushError, rw_device
    from .push.api import PushApi

    cfgs = _push_device_cfgs(config)
    if args.device:
        cfgs = [c for c in cfgs if c.name == args.device]
    if not cfgs:
        print("No devices to push to.", file=sys.stderr)
        return 2

    rc = 0
    for cfg in cfgs:
        print(f"\n== {cfg.name} ({cfg.host}) ==")
        if not cfg.push_username:
            print("  note: no push_username set — using the monitor credentials. "
                  "Use a dedicated read-write user for pushes.")
        dev = rw_device(cfg)
        api = PushApi(dev)
        pusher = Pusher(cfg, api, dry_run=not args.apply)
        try:
            if args.command == "backup-list":
                api.connect()
                rows = pusher.list_backups()
                if not rows:
                    print("  (no .backup/.rsc files on the router)")
                for r in rows:
                    print(f"  {r['name']:42} {str(r['size']):>10}  {r['time']}")
            elif args.command == "backup-now":
                plan = pusher.plan_backup(args.name or None)
                if pusher.dry_run:
                    print(pusher.apply(plan)["diff"])
                    print("  (dry-run — add --apply to actually create it)")
                else:
                    api.connect()
                    res = pusher.apply(plan)
                    print(f"  done: {res['applied']} operation(s) applied.")
        except (DeviceError, PushError) as exc:
            print(f"  ERROR: {exc}", file=sys.stderr)
            rc = 1
        finally:
            dev.close()
    return rc


def _cmd_demo(args) -> int:
    import os
    import time

    from .mock import demo_config, demo_devices, seed_demo_users
    from .notify import build_notifiers

    config = demo_config()
    for path in (config.state_file, config.metrics_db, config.auth_db,
                 config.devices_db, config.push_log_db):
        if path and os.path.exists(path):
            os.unlink(path)  # start the story (and accounts/devices) fresh
    devices = demo_devices(config)
    engine = Engine(config, devices=devices, notifiers=build_notifiers(config))
    frames = devices[0].frames

    # Deterministic simulated clock: each poll is exactly poll_interval apart,
    # so throughput rates are realistic no matter how fast the demo is displayed.
    sim = {"t": time.time()}
    engine.now_fn = lambda: sim["t"]

    print("=" * 70)
    print("mikromon DEMO — simulating a MikroTik (no real router needed)")
    print(f"Alert emails are written to ./{config.outbox_dir}/ as .eml + .html")
    print("=" * 70)
    total_alerts = 0
    for i, frame in enumerate(frames):
        sim["t"] += config.poll_interval
        print(f"\n--- poll {i + 1}/{len(frames)}: {frame['note']} ---")
        alerts = engine.run_once()
        total_alerts += len(alerts)
        if not alerts:
            print("   (all healthy)")
        for a in alerts:
            print("   " + a.one_line())
            if a.cause:
                print(f"        why: {a.cause}")
        time.sleep(max(0.0, args.interval))
    print(f"\nDemo complete: {total_alerts} alert(s) raised. "
          f"Open the digests in ./{config.outbox_dir}/")
    if args.serve:
        from . import web
        from .devices_store import DevicesStore

        assert config.auth_db and config.devices_db  # always set by demo_config()
        seed_demo_users(config.auth_db)
        ds = DevicesStore(config.devices_db)  # populate the /devices page
        ds.seed_from(config.devices, config.defaults)
        ds.close()
        port = args.port or config.web_port
        print(f"\nServing the dashboard with the demo data on "
              f"http://127.0.0.1:{port}  (Ctrl-C to stop)")
        print("  Log in as  admin@demo.local/admin123   (owner; Devices + Team)")
        print("         or  branch@demo.local/branch123 (sees only DEMO-Router-Branch)")
        print("  As the owner, use the Devices page to add/edit/test routers, and")
        print("  Team to add members and choose which devices each one sees.")
        web.serve(config.metrics_db, config.state_file, "127.0.0.1", port,
                  auth_db=config.auth_db, devices_db=config.devices_db,
                  defaults=config.defaults, push_log_db=config.push_log_db)
    else:
        print("Tip: re-run with --serve to view this data in the web dashboard "
              "(with login + per-user device access).")
    return 0


def _cmd_test_email(config) -> int:
    notifiers = build_notifiers(config)
    if not notifiers:
        print("No notifiers configured (set email in Platform admin, "
              "or add an 'smtp:' section).",
              file=sys.stderr)
        return 2
    for n in notifiers:
        print(f"Sending test via '{n.name}'...")
        n.send_test()
    print("Done. Check the inbox(es) listed in smtp.to_addrs.")
    return 0
