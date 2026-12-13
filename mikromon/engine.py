"""The monitoring engine: poll every device, run its checks, dispatch alerts."""
from __future__ import annotations

import dataclasses
import logging
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as _FutureTimeout

from . import restarts as _restarts
from .alert import Severity
from .checks import enabled_checks, required_datasets
from .checks.wan_traffic import _wan_interfaces
from .context import CheckContext
from .device import NOT_CONNECTED, Device, DeviceError
from .metrics import MetricsStore
from .notify import build_notifiers
from .state import StateStore

log = logging.getLogger(__name__)

# Shortest a poll cycle will wait for its devices before carrying on without
# the stragglers. Never below this even if poll_interval is tiny, so a fast
# interval cannot start abandoning healthy-but-slow routers.
# Housekeeping cadence. Hourly is far more often than needed to hold a
# 30-day window, and cheap because the delete is indexed on ts.
_PRUNE_EVERY_SECONDS = 3600

# When this share of the fleet goes unreachable in the SAME cycle, the fault
# is on this side of the tunnel, not on that many routers at once.
#
# Both bounds matter. The fraction alone would mis-fire on a two-device
# install where one going down is 50%; the count alone would mis-fire on a
# large fleet where three genuinely failing branches are unremarkable.
_FLEET_OUTAGE_FRACTION = 0.6
_FLEET_OUTAGE_MIN_DEVICES = 3
_CYCLE_BUDGET_FLOOR = 30

# Not a stored "since": a condition that was not already open at startup.
_WAS_NOT_OPEN = object()

# How soon to re-ask a router that REFUSED the update check. Short enough
# that a momentary refusal costs minutes rather than a day, long enough
# that a router which always refuses is not asked on every poll.
_UPDATE_RETRY_SECONDS = 3600

# Each router is asked to check MikroTik's servers for a newer RouterOS once
# per calendar day, on the first poll after local midnight.
#
# /system/package/update reports latest-version as EMPTY until a
# check-for-updates has actually run, so simply reading the menu -- which is
# all this ever did -- can never tell whether an update exists: the Devices
# page showed "—" for every router forever. The check is a real request out
# from each router to MikroTik, so it is nightly rather than per poll.
#
# Deliberately a calendar-day comparison rather than "24 hours since the last
# one": an elapsed-time rule drifts, so a fleet checked at 00:00 slips to
# 00:07, then 00:15, and eventually lands in the working day. Anchoring to the
# date keeps it at midnight indefinitely, and survives restarts because the
# timestamp lives in the device's saved facts.


def _local_day(ts: float) -> tuple:
    """(year, day-of-year) in LOCAL time -- the unit "once a night" is
    measured in. UTC would put the rollover in the middle of the afternoon
    for some of the world."""
    lt = time.localtime(ts)
    return (lt.tm_year, lt.tm_yday)


class Engine:
    def __init__(self, config, dry_run: bool = False, devices=None,
                 notifiers=None):
        self.config = config
        self.dry_run = dry_run
        self.state = StateStore(config.state_file).load()
        # `devices`/`notifiers` can be injected (used by the demo and tests).
        self.notifiers = (notifiers if notifiers is not None
                          else build_notifiers(config))
        # Device source: injected > web-managed store (devices_db) > YAML.
        self.devices_store = None
        if devices is not None:
            self.devices = devices
        elif getattr(config, "devices_db", None):
            from .devices_store import DevicesStore

            self.devices_store = DevicesStore(config.devices_db)
            seeded = self.devices_store.seed_from(config.devices, config.defaults)
            if seeded:
                log.info("Seeded %d device(s) from YAML into %s",
                         seeded, config.devices_db)
            self.devices = self._devices_from_store()
        else:
            self.devices = [Device(d) for d in config.devices]
        # Time source for checks (overridable so the demo can use a stable
        # simulated clock, making throughput math deterministic).
        self.now_fn = time.time
        self.metrics = None
        if getattr(config, "metrics_db", None):
            self.metrics = MetricsStore(config.metrics_db)
            self.metrics.prune(getattr(config, "metrics_retention_days", 30))
        # Retention used to be enforced ONLY here, at startup. A server
        # left running for weeks therefore kept every sample it had ever
        # taken, and every dashboard read got slower the whole time.
        self._retention_days = float(getattr(config, "metrics_retention_days", 30))
        self._next_prune = self.now_fn() + _PRUNE_EVERY_SECONDS
        self._stop = threading.Event()
        # Devices whose poll has been submitted and not yet returned. Guards
        # against stacking a second poll on a router that is already stuck.
        self._in_flight: set = set()
        # Poll devices concurrently (bounded), not one at a time — with many
        # devices, sequential polling could take far longer than
        # poll_interval to get through everyone, since a slow/unreachable
        # device blocks every device queued behind it.
        self.poll_concurrency = max(1, int(getattr(config, "poll_concurrency", 20)))
        self._pool = ThreadPoolExecutor(max_workers=self.poll_concurrency,
                                        thread_name_prefix="mikromon-poll")
        known = {d.name for d in self.devices}
        self.state.prune_unknown_devices(known)
        # Web-managed mode: the devices DB is the single source of truth, so
        # sweep metrics for any device no longer in it (orphans from deletes or
        # from older builds) — otherwise their stale series keep them on the
        # dashboard even though they're gone from the Devices tab.
        if self.devices_store is not None and self.metrics is not None:
            self.metrics.keep_only(known)
        # Startup grace period: suppress alerts right after the monitor
        # (re)starts, since every device can look unreachable for a while as
        # hub tunnels reconnect — that's not a real outage. A condition that
        # becomes unhealthy during the window and is still unhealthy when it
        # ends is alerted then. One that was already open in the saved state
        # is not logged or sent again (see _maybe_resync_after_grace).
        self._open_at_start = {}
        for device, dnode in (self.state.data.get("devices") or {}).items():
            if not isinstance(dnode, dict):
                continue
            for key, cond in (dnode.get("conditions") or {}).items():
                if isinstance(cond, dict) and cond.get("status") == "problem":
                    self._open_at_start[(device, key)] = cond.get("since")
        self._start_ts = self.now_fn()
        self._grace_seconds = max(0, int(getattr(config, "startup_grace_minutes", 20))) * 60
        self._grace_resynced = self._grace_seconds == 0
        # Routers restarted from the dashboard (restarts.py): where the
        # dashboard says so, and the alerts held while each comes back --
        # {device: {"until", "rec", "alerts": {key: Alert}}}.
        self._restarts_path = _restarts.path_for(
            getattr(config, "devices_db", None))
        self._held: dict = {}
        # The AI monitor (aimonitor.py): an incident per lost line, its likely
        # cause, a search online for outages in the area, and "still on the
        # backup line" reminders. Its own failures are logged, never fatal.
        self.aimon = None
        try:
            self.aimon = self._build_aimonitor(config)
        except Exception:  # noqa: BLE001 -- monitoring matters more
            log.exception("AI monitor could not start; carrying on without it")

    def _build_aimonitor(self, config):
        from .aimonitor import AIMonitor
        from .incidents import IncidentStore, incidents_path
        path = incidents_path(
            getattr(config, "devices_db", None) or config.state_file,
            getattr(config, "incidents_db", None))
        return AIMonitor(
            IncidentStore(path),
            auth_db=getattr(config, "auth_db", None),
            devices_db=getattr(config, "devices_db", None),
            smtp_cfg=getattr(config, "smtp", None),
            billing_db=(getattr(config, "billing", None) or {}).get("db"),
            push_log_db=getattr(config, "push_log_db", None),
            poll_interval=int(getattr(config, "poll_interval", 60) or 60),
            confirmations=int(getattr(config, "confirmations", 2) or 2),
            clock=lambda: self.now_fn(),
            quiet=lambda: self.dry_run or self._in_startup_grace())

    def _in_startup_grace(self) -> bool:
        return self._grace_seconds > 0 and self.now_fn() - self._start_ts < self._grace_seconds

    def _maybe_resync_after_grace(self) -> None:
        """Called once, right as the startup grace period ends.

        transition() only fires on a state change, so a condition that went
        bad during the grace window (and was held back) would otherwise stay
        silent. Those still-unhealthy conditions are announced now.

        A condition that was already "problem" in the state loaded at
        startup is the same incident the previous process already reported.
        Announcing it again logs it as a new notification and sends it to
        Telegram. It is left alone. If it clears and goes bad again, `since`
        changes and it is a new incident.
        """
        if self._grace_resynced or self._in_startup_grace():
            return
        self._grace_resynced = True
        still_down = []
        quiet = 0
        for device, dnode in self.state.data.get("devices", {}).items():
            if not isinstance(dnode, dict):
                continue
            for key, cond in (dnode.get("conditions") or {}).items():
                if not isinstance(cond, dict) or cond.get("status") != "problem":
                    continue
                prior = self._open_at_start.get((device, key), _WAS_NOT_OPEN)
                if prior is not _WAS_NOT_OPEN and cond.get("since") == prior:
                    quiet += 1
                    continue
                from .alert import Alert
                grace_min = self._grace_seconds // 60
                still_down.append(Alert(
                    device, key,
                    Severity(cond.get("severity", Severity.WARNING)),
                    cond.get("title") or f"{key} is still unhealthy",
                    detail=f"Still unresolved after the {grace_min}-minute "
                          f"startup grace period.",
                    recovery=False, ts=self.now_fn()))
        if quiet:
            log.info("Startup grace ended; not re-logging or re-sending %d "
                     "condition(s) that were already open before this start",
                     quiet)
        if still_down:
            log.info("Startup grace period ended; %d condition(s) still "
                     "unhealthy, alerting now", len(still_down))
            self.dispatch(still_down)

    def _poll_and_release(self, device):
        """Poll one device, always releasing its in-flight slot afterwards --
        including when it fails or is abandoned by the cycle budget, or the
        skip in run_once would lock that device out permanently."""
        try:
            return self._poll_device(device)
        finally:
            self._in_flight.discard(device.name)

    def _devices_from_store(self):
        return [Device(c) for c in
                self.devices_store.list_configs(self.config.defaults)]

    def _record_facts(self, cfg, snap, now) -> None:
        """Persist a little inventory metadata (model, RouterOS version, serial,
        identity) so the dashboard can show a device table + version stats."""
        res = snap.resource
        rb = snap.first("routerboard")
        ident = snap.first("identity")
        facts = self.state.facts(cfg.name)
        model = rb.get("model") or rb.get("board-name") or res.get("board-name")
        iface_names = sorted(
            i.get("name", "") for i in snap.rows("interface")
            if i.get("name") and not str(i.get("disabled", "false")).lower()
            in ("true", "yes"))
        wanted = {
            "model": model,
            "version": res.get("version"),
            "firmware": rb.get("current-firmware") or rb.get("upgrade-firmware"),
            "serial": rb.get("serial-number"),
            "identity": ident.get("name"),
            "uptime": res.get("uptime"),
            "arch": res.get("architecture-name"),
            "host": cfg.host,
            "wan_links": [ep.label(i) for i, ep in enumerate(cfg.wan.links)],
            "interfaces": [n for n in iface_names if n],
            # The exact interface names WanTrafficCheck is currently sampling
            # under (same precedence: traffic_interfaces > wan.links >
            # monitor_interfaces > auto-detect) — lets the dashboard drop
            # throughput cards for interfaces that were removed or renamed,
            # instead of showing their last-ever value forever.
            "wan_traffic_interfaces": _wan_interfaces(snap, cfg),
        }
        for key, val in wanted.items():
            if val not in (None, "", []):
                facts[key] = str(val) if isinstance(val, (str, int)) else val
        if any(v not in (None, "", []) for v in wanted.values()):
            facts["updated"] = now
        # Cache update availability (reads current router state, no network check).
        try:
            upd = snap.first("pkg_update")
            latest = str(upd.get("latest-version", "")).strip()
            installed = str(upd.get("installed-version", "")).strip()
            if latest and installed:
                facts["update_available"] = latest != installed
                # Kept so the page can NAME the version rather than just
                # asserting that one exists.
                facts["update_latest"] = latest
                facts["update_installed"] = installed
        except Exception:
            pass
        # Cache disk usage percentage.
        try:
            free_hdd = int(res.get("free-hdd-space", 0))
            total_hdd = int(res.get("total-hdd-space", 0))
            if total_hdd > 0:
                facts["disk_used_pct"] = round(
                    (1.0 - free_hdd / total_hdd) * 100, 1)
        except (ValueError, TypeError):
            pass

    def _maybe_check_updates(self, device, cfg, now) -> None:
        """Ask this router to look for a newer RouterOS, once a night.

        Fires on the first poll after local midnight, so the whole fleet's
        update state is fresh before anyone looks at it in the morning, and
        the checks land when nobody is using the links.

        Without this, latest-version stays empty and "update available" can
        never be answered for a router nobody has opened the Update tab on.
        The timestamp is recorded whether or not the command was accepted, so
        a router that refuses it (an older read-only monitor user) is asked
        once a night rather than on every single poll."""
        facts = self.state.facts(cfg.name)
        last = facts.get("update_checked") or 0
        ok_last = facts.get("update_check_ok")
        # Already asked today AND the router accepted it. A device that has
        # never been checked (last=0, i.e. 1970) does not wait until the
        # coming midnight -- a router added at 09:00 should report its update
        # state the same morning.
        #
        # A check the router REFUSED is retried within the hour instead of
        # being left until tomorrow. This used to record "checked" before
        # knowing the outcome, so one momentary refusal -- an API hiccup, a
        # reboot, no DNS at that second -- cost a full day of update state,
        # and nothing said so. Most of the fleet showing a dash is what that
        # looked like from the outside.
        # A refusal stored as "not connected to the router" is the mark of
        # that bug, not of the router: ask again on the first poll instead of
        # waiting out the retry hour, so the fix shows straight after an
        # update. Once per run, so if it ever recurred it could not become a
        # check (and a warning) on every poll.
        retried = getattr(self, "_stale_update_retry", None)
        if retried is None:
            retried = self._stale_update_retry = set()
        stale = (ok_last is False and cfg.name not in retried
                 and facts.get("update_check_error") == NOT_CONNECTED)
        if stale:
            retried.add(cfg.name)
        if last and not stale:
            if ok_last is False:
                if now - last < _UPDATE_RETRY_SECONDS:
                    return
            elif _local_day(last) == _local_day(now):
                return
        facts["update_checked"] = now
        accepted, why = device.run_command_err(
            ("system", "package", "update"), "check-for-updates")
        facts["update_check_ok"] = bool(accepted)
        # In the router's own words, on the page. Without this the only
        # symptom of a login that cannot run the check is a blank column,
        # which reads exactly like "nothing to update".
        facts["update_check_error"] = "" if accepted else why
        if accepted:
            log.debug("%s: asked for a RouterOS update check", cfg.name)
        else:
            # Worth a real log line, not debug: a router that never accepts
            # this never reports an update, and the only symptom is a blank
            # column that looks identical to "nothing to do".
            log.warning("%s: refused the RouterOS update check -- its update "
                        "state cannot be read. Usually the stored login "
                        "lacks the rights, or the router could not reach "
                        "MikroTik. Retrying within the hour.", cfg.name)

    def _flush_metrics(self, ctx) -> None:
        if self.metrics and ctx.samples:
            self.metrics.record((ctx.now, ctx.device, m, lab, v)
                                for (m, v, lab) in ctx.samples)

    # ----- lifecycle --------------------------------------------------------
    def run(self) -> None:
        """Run forever (until SIGINT/SIGTERM), polling every poll_interval."""
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, lambda *_: self._stop.set())
            except ValueError:
                pass  # not on the main thread (e.g. tests)
        log.info("mikromon started: %d device(s), polling every %ds "
                 "(up to %d at once)%s",
                 len(self.devices), self.config.poll_interval,
                 self.poll_concurrency, " [DRY RUN]" if self.dry_run else "")
        if getattr(self, "aimon", None) is not None:
            self.aimon.start()
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:  # noqa: BLE001 — never let the loop die
                log.exception("Unexpected error during poll cycle")
            self._stop.wait(self.config.poll_interval)
        log.info("mikromon stopping; saving state.")
        if getattr(self, "aimon", None) is not None:
            self.aimon.stop()
        self._pool.shutdown(wait=False)
        self.state.save()

    def run_once(self) -> list:
        """Poll all devices once, dispatch alerts, persist state. Returns alerts."""
        # Pick up devices added/edited/removed in the dashboard since last poll.
        if self.devices_store is not None:
            self.devices = self._devices_from_store()
            known = {d.name for d in self.devices}
            self.state.prune_unknown_devices(known)
            if self.metrics is not None:
                self.metrics.keep_only(known)
        batch = []
        # Copied BEFORE polling so a fleet-wide false alarm can be undone
        # rather than merely unsent: if the conditions were left flipped, the
        # recovery alert would still go out a minute later and report every
        # router "back up" from an outage nobody was ever told about.
        reach_before = {
            d.name: dict(self.state.condition(d.name, "reachability"))
            for d in self.devices}
        # A device already being polled from an earlier cycle is skipped
        # rather than queued again: re-submitting one that is stuck would
        # pile up threads until the pool had none left for the healthy
        # routers, turning one sick device into a fleet-wide outage.
        pending = []
        for device in self.devices:
            if device.name in self._in_flight:
                log.warning("%s: previous poll still running, skipping this "
                            "cycle", device.name)
                continue
            self._in_flight.add(device.name)
            pending.append((device.name,
                            self._pool.submit(self._poll_and_release, device)))

        # Wait for the cycle, but not forever. A router that accepts a TCP
        # connection and then never answers holds the API session open for
        # the full per-device timeout on EVERY dataset, which runs to minutes
        # -- and this loop used to wait for all of it. Nothing downstream ran
        # in the meantime, including state.save(), so one sick device froze
        # the recorded state of every other device on the dashboard. Seen
        # live: eight routers polled fine and their samples landed, while
        # state.json stayed pinned to the previous cycle for ten minutes
        # because a ninth never returned.
        deadline = self.now_fn() + max(_CYCLE_BUDGET_FLOOR,
                                       int(self.config.poll_interval))
        for name, fut in pending:
            try:
                batch.extend(fut.result(
                    timeout=max(0.0, deadline - self.now_fn())))
            except _FutureTimeout:
                # Left running deliberately -- cancelling mid-request would
                # not free the socket any sooner. It releases itself, and the
                # skip above keeps it from being doubled up next cycle.
                log.warning("%s: poll exceeded the cycle budget; carrying on "
                            "without it so the rest of the fleet still "
                            "updates", name)
            except Exception:  # noqa: BLE001 — one device's crash must not
                log.exception("Unexpected error polling a device")  # skip the rest
        batch = self._filter_fleet_wide_outage(batch, reach_before)
        batch = self._hold_planned_restarts(batch)
        # Before dispatch, so a failover alert goes out already saying what
        # the router and the rest of the fleet make of it.
        if getattr(self, "aimon", None) is not None:
            try:
                self.aimon.observe(batch, self.state, self.devices)
            except Exception:  # noqa: BLE001 -- alerts must still go out
                log.exception("AI monitor observe failed")
        self.dispatch(batch)
        self._prune_if_due()
        self._maybe_resync_after_grace()
        self._flush_notifiers()
        self.state.save()
        self._check_scheduled_reports()
        return batch

    def _filter_fleet_wide_outage(self, batch, reach_before):
        """Replace a storm of per-router offline alerts with one honest one.

        Most of the fleet cannot fail between one poll and the next. When it
        looks like it has, what actually happened is on this side: this
        service restarted, the hub reloaded its WireGuard peers (which it
        does on every provision), or the host lost its own network.

        Confirmed from a live report: three routers in two different
        companies, on different ISPs, recovering at the same second. Each of
        those had produced a "Device UNREACHABLE" email and then a recovery
        email, none of which described anything that had happened to a
        router.

        The affected conditions are put BACK, not just silenced. Leaving them
        flipped means the recovery alert still arrives next cycle, announcing
        that routers are "back up" from an outage nobody was told about --
        which is more confusing than the original false alarm.
        """
        total = len(self.devices)
        if total < _FLEET_OUTAGE_MIN_DEVICES:
            return batch
        newly_down = [
            a for a in batch
            if a.key == "reachability" and not a.recovery
            and reach_before.get(a.device, {}).get("status") != "problem"]
        if (len(newly_down) < _FLEET_OUTAGE_MIN_DEVICES
                or len(newly_down) < total * _FLEET_OUTAGE_FRACTION):
            return batch

        names = sorted(a.device for a in newly_down)
        for name in names:
            prior = reach_before.get(name)
            cond = self.state.condition(name, "reachability")
            cond.clear()
            if prior:
                cond.update(prior)
        kept = [a for a in batch if a not in newly_down]
        log.error("%d of %d routers went unreachable in the same cycle -- "
                  "treating that as a fault at this end, not %d separate "
                  "outages. Not alerting per router: %s",
                  len(newly_down), total, len(newly_down), ", ".join(names))
        from .alert import Alert
        kept.append(Alert(
            "mikromon", "fleet_unreachable", Severity.CRITICAL,
            f"Lost contact with {len(newly_down)} of {total} routers at once",
            cause=("Routers in different companies, on different links, do "
                   "not fail in the same minute. Something at the monitoring "
                   "end is far more likely: this service restarting, the "
                   "WireGuard hub reloading its peers (which happens every "
                   "time a router is provisioned), or this server losing its "
                   "own network. The routers themselves have NOT been "
                   "alerted on individually, and their recorded state is "
                   "unchanged. Affected: " + ", ".join(names)),
            ts=self.now_fn()))
        return kept

    def _hold_planned_restarts(self, batch):
        """Hold the alerts of a router that was restarted from the dashboard.

        Somebody pressed Reboot, or updated it: of course it goes offline. It
        used to be emailed as UNREACHABLE and then "reachable again" all the
        same. Now, when the dashboard has said a router is restarting
        (restarts.py) and it goes down in that window, its alerts are held
        for restarts.GRACE_SECONDS and the dashboard shows it as Restarting.
        Back within that, the held alerts are dropped together with the
        recoveries that end them -- nobody hears about a restart they
        started. Still down at the end, each alert goes out then, saying it
        was restarted from the dashboard and has not come back.
        """
        now = self.now_fn()
        held_map = self.__dict__.setdefault("_held", {})
        try:
            expected = _restarts.expected(
                getattr(self, "_restarts_path", ""), now)
        except Exception:  # noqa: BLE001 -- alerts must still go out
            log.exception("could not read the dashboard's planned restarts")
            expected = {}
        out = []
        for a in batch:
            held = held_map.get(a.device)
            if a.recovery:
                # The end of something that was never announced is not
                # announced either.
                if held is not None and held["alerts"].pop(a.key, None):
                    continue
                out.append(a)
                continue
            if held is None and a.device in expected:
                rec = expected[a.device]
                held = held_map[a.device] = {
                    "until": now + _restarts.GRACE_SECONDS, "rec": rec,
                    "alerts": {}}
                self.state.facts(a.device)["restarting"] = {
                    "since": now, "until": held["until"],
                    "what": _restarts.describe(rec)}
                log.info("%s: restarted from the dashboard (%s); holding its "
                         "alerts for %ds", a.device, _restarts.describe(rec),
                         _restarts.GRACE_SECONDS)
            if held is not None and now < held["until"]:
                held["alerts"].setdefault(a.key, a)
                continue
            out.append(a)
        for device, held in list(held_map.items()):
            if held["alerts"] and now < held["until"]:
                continue
            mins = _restarts.GRACE_SECONDS // 60
            for key, a in held["alerts"].items():
                if self.state.condition(device, key).get("status") != "problem":
                    continue
                note = (f"{_restarts.describe(held['rec'])}, and not back "
                        f"{mins} minutes later.")
                out.append(dataclasses.replace(
                    a, ts=now,
                    detail=(a.detail + " " if a.detail else "") + note))
            if held["alerts"]:
                log.warning("%s: still down %d minutes after a restart from "
                            "the dashboard; alerting", device, mins)
            else:
                log.info("%s: back after its restart from the dashboard; "
                         "nobody was alerted", device)
            del held_map[device]
            self.state.facts(device).pop("restarting", None)
        return out

    def _prune_if_due(self) -> None:
        """Enforce metrics retention on a timer while the service runs."""
        if self.metrics is None or self.now_fn() < getattr(
                self, "_next_prune", float("inf")):
            return
        self._next_prune = self.now_fn() + _PRUNE_EVERY_SECONDS
        try:
            self.metrics.prune(self._retention_days)
        except Exception:  # noqa: BLE001 — housekeeping must not stop polling
            log.exception("metrics prune failed")

    def _check_scheduled_reports(self) -> None:
        # "Still on the backup line" -- its own try, like the passes below.
        if getattr(self, "aimon", None) is not None:
            try:
                self.aimon.check_reminders(self.state)
            except Exception:  # noqa: BLE001
                log.exception("backup-line reminder pass failed")
        for n in self.notifiers:
            if hasattr(n, "check_scheduled"):
                try:
                    n.check_scheduled(self.state, self.devices_store)
                except Exception:  # noqa: BLE001
                    log.exception("check_scheduled failed for %s", n.name)
            # Separate from the scheduled report, and run even when one is
            # switched off: somebody who wants no weekly summary still wants
            # to know their router is off. One failing must not stop the
            # other, which is why it is its own try.
            if hasattr(n, "check_outage_reminders"):
                # Telegram follow-ups are reminders, not the initial alert.
                # During startup grace and a dry run nothing is delivered
                # (same as dispatch), so a site that was already down is not
                # announced just because this process started. Email
                # reminders do not use this flag and are unchanged.
                quiet = ((self.dry_run or self._in_startup_grace())
                         and getattr(n, "reminders_wait_for_grace", False))
                if not quiet:
                    try:
                        n.check_outage_reminders(self.state, self.devices_store)
                    except Exception:  # noqa: BLE001
                        log.exception("outage reminder failed for %s", n.name)
            # An account three months suspended with nobody having asked
            # about it. Its own try, so one failing pass does not take the
            # others down with it.
            if hasattr(n, "check_dormant_accounts"):
                try:
                    n.check_dormant_accounts()
                except Exception:  # noqa: BLE001
                    log.exception("dormant account check failed for %s",
                                  n.name)

    # ----- per-device -------------------------------------------------------
    def _poll_device(self, device) -> list:
        cfg = device.cfg
        ctx = CheckContext(cfg.name, self.state, now=self.now_fn(),
                           default_confirm=self.config.confirmations)

        # 1) Is the device itself reachable on the API port?
        if cfg.check_enabled("reachability"):
            up = device.reachable()
            ctx.sample("up", 1 if up else 0)
            if device.last_probe_ms is not None:
                ctx.sample("latency_ms", device.last_probe_ms)
            ctx.transition(
                "reachability", healthy=up, severity=Severity.CRITICAL,
                title="Device UNREACHABLE",
                cause=f"No TCP response from {cfg.host}:{cfg.api_port}. The "
                      "router is powered off, crashed, or cut off from the "
                      "network (or the API service/port is blocked).",
                recovery_title="Device reachable again",
            )
            if not up:
                log.warning("%s unreachable at %s:%s", cfg.name, cfg.host,
                            cfg.api_port)
                self._flush_metrics(ctx)
                return ctx.alerts

        # 2) Connect + pull the datasets the enabled checks need (plus a little
        #    inventory metadata for the dashboard's device list / version stats).
        datasets = set(required_datasets(cfg)) | {"resource", "identity",
                                                  "routerboard", "pkg_update"}
        try:
            device.connect()
            snap = device.fetch(datasets)
        except DeviceError as exc:
            if not cfg.check_enabled("reachability"):
                ctx.sample("up", 0)
            ctx.transition(
                "api_error", healthy=False, severity=Severity.CRITICAL,
                title="RouterOS API error",
                cause=str(exc) + " — check the monitor username/password, that "
                      "the API service is enabled, and the source IP is allowed.",
                recovery_title="RouterOS API reachable again",
            )
            device.close()
            self._flush_metrics(ctx)
            return ctx.alerts
        else:
            if not cfg.check_enabled("reachability"):
                ctx.sample("up", 1)
            ctx.transition("api_error", healthy=True, severity=Severity.CRITICAL,
                           title="RouterOS API error",
                           recovery_title="RouterOS API reachable again")

        self._record_facts(cfg, snap, ctx.now)

        # 3) Run each enabled check, isolating failures.
        for check in enabled_checks(cfg):
            try:
                check.run(snap, cfg, ctx)
            except Exception:  # noqa: BLE001
                log.exception("%s: check '%s' failed", cfg.name, check.name)

        if snap.errors:
            log.debug("%s: datasets unavailable: %s", cfg.name, snap.errors)
        # The update check last, deliberately: it reaches out from the router
        # to MikroTik and can be slow, so everything worth recording is
        # flushed before it runs. Its result lands in /system/package/update
        # and is picked up by a later poll -- nothing here waits for an answer.
        #
        # But BEFORE the connection is closed: the check is a command sent
        # over this same API session. It used to run after close(), with no
        # session left to send it on, so every router in the fleet answered
        # "not connected to the router" and showed "Check refused". And the
        # close is in a finally, so a failure saving the readings cannot
        # leave the connection open either.
        try:
            self._flush_metrics(ctx)
            self._maybe_check_updates(device, cfg, ctx.now)
        finally:
            device.close()
        return ctx.alerts

    # ----- dispatch ---------------------------------------------------------
    def dispatch(self, alerts) -> None:
        if not alerts:
            return
        for a in alerts:
            log.info("ALERT %s", a.one_line())
        if self.dry_run:
            return
        if self._in_startup_grace():
            log.info("Suppressing %d alert(s) during the %ds startup grace "
                     "period", len(alerts), self._grace_seconds)
            return
        if not self.notifiers:
            log.warning("%d alert(s) but no notifiers configured", len(alerts))
            return
        for notifier in self.notifiers:
            try:
                notifier.send(alerts)
            except Exception:  # noqa: BLE001
                log.exception("Notifier '%s' failed", notifier.name)

    def _flush_notifiers(self) -> None:
        """Let a notifier finish anything it still holds between polls.

        Telegram does not use this: the first alert is sent in send(), and
        "still offline" reminders run from check_outage_reminders. Kept for
        a notifier that still batches. Skipped during the startup grace
        window and in a dry run, which must not deliver anything.
        """
        if self.dry_run or self._in_startup_grace():
            return
        for notifier in self.notifiers or []:
            flush = getattr(notifier, "flush", None)
            if flush is None:
                continue
            try:
                flush()
            except Exception:  # noqa: BLE001
                log.exception("Notifier '%s' flush failed",
                              getattr(notifier, "name", "?"))
