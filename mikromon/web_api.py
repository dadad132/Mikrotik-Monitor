"""Company-scoped REST API for Easy MikroTik.

Account holders mint keys on /account. External programs then call
/api/v1/... with `Authorization: Bearer <token>` (or `X-API-Key`). Every
request is bound to the key's company: another company's routers, and
routers that belong to nobody, are invisible even when the key was made
by a platform superadmin.

Device passwords and the raw API key never appear in a response.
"""
from __future__ import annotations

import json
import logging
import re
from urllib.parse import unquote, urlparse

from .config import ConfigError, build_device

log = logging.getLogger(__name__)

JSON = "application/json; charset=utf-8"

# Fields that must never leave the server, on a stored device or a live
# RouterOS row.
_DEVICE_SECRETS = ("password", "push_password")
_ROW_SECRETS = frozenset({
    "password", "secret", "private-key", "preshared-key", "passphrase",
    "wpa-pre-shared-key", "wpa2-pre-shared-key", "wpa-psk", "wpa2-psk",
})

_PATH_OK = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_JSON = 512 * 1024
_MAX_SCRIPT = 32 * 1024
_MAX_PATH_SEGS = 12


def is_company_api_path(path: str) -> bool:
    """True for the user REST API. Antivirus agent routes stay separate."""
    if path in ("/api/v1", "/api/v1/"):
        return True
    if not path.startswith("/api/v1/"):
        return False
    return not path.startswith("/api/v1/edr/")


def extract_token(headers) -> str:
    authz = headers.get("Authorization") or ""
    if authz[:7].lower() == "bearer ":
        return authz[7:].strip()
    return (headers.get("X-API-Key") or "").strip()


def json_error(code: str, detail: str = "") -> str:
    body = {"error": code}
    if detail:
        body["detail"] = detail
    return json.dumps(body)


def public_device(raw: dict | None) -> dict | None:
    """Device config safe to return: passwords become flags, never values."""
    if not raw:
        return None
    out = dict(raw)
    for k in _DEVICE_SECRETS:
        present = bool(out.pop(k, None))
        out[k + "_set"] = present
    return out


def redact_rows(rows):
    """Copy RouterOS rows with secret fields replaced by a flag."""
    if isinstance(rows, dict):
        # A feature read may return {"ifaces": [...], "addrs": [...]} rather
        # than a single row. Recurse into nested lists/dicts of rows.
        if any(isinstance(v, (list, dict)) for v in rows.values()):
            return {k: redact_rows(v) for k, v in rows.items()}
        return _redact_row(rows)
    if isinstance(rows, list):
        return [redact_rows(r) for r in rows]
    return rows


def _redact_row(row: dict) -> dict:
    out = {}
    for k, v in row.items():
        if str(k).lower() in _ROW_SECRETS or str(k).lower().endswith("password"):
            out[k] = None
            out[str(k) + "_set"] = bool(v)
        elif isinstance(v, (list, dict)):
            out[k] = redact_rows(v)
        else:
            out[k] = v
    return out


def parse_ros_path(path) -> tuple:
    """Turn `/ip/address`, `ip/address` or `["ip","address"]` into a tuple."""
    if isinstance(path, (list, tuple)):
        segs = [str(s).strip() for s in path if str(s).strip()]
    else:
        text = str(path or "").strip()
        if not text:
            raise ValueError("A RouterOS path is required, e.g. /interface.")
        text = text.lstrip("/")
        segs = [s for s in re.split(r"[/\s]+", text) if s]
    if not segs:
        raise ValueError("A RouterOS path is required, e.g. /interface.")
    if len(segs) > _MAX_PATH_SEGS:
        raise ValueError("That RouterOS path is too long.")
    for s in segs:
        if s in (".", "..") or not _PATH_OK.match(s):
            raise ValueError(f"Invalid RouterOS path segment: {s!r}.")
    return tuple(segs)


def parse_cli(cli: str) -> tuple:
    """Split a RouterOS CLI line into (path, command).

    `/interface print` and `/ip/address/print` both become
    `(("ip","address"), "print")` as appropriate.
    """
    text = (cli or "").strip()
    if not text:
        raise ValueError("A command is required.")
    if text.startswith("/"):
        text = text[1:]
    parts = [p for p in re.split(r"[/\s]+", text) if p]
    if not parts:
        raise ValueError("A command is required.")
    verbs = {"print", "add", "set", "remove", "enable", "disable",
             "run", "export", "comment", "unset", "find", "get"}
    if len(parts) > 1 and parts[-1].lower() in verbs:
        return parse_ros_path(parts[:-1]), parts[-1].lower()
    return parse_ros_path(parts), "print"


def _read_json(handler) -> dict:
    length = int(handler.headers.get("Content-Length", 0) or 0)
    if length > _MAX_JSON:
        raise ValueError("That request is too large.")
    raw = handler.rfile.read(length) if length else b""
    if not raw:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"JSON body is not valid: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError("JSON body must be an object.")
    return data


def _json_to_form(body: dict) -> tuple[dict, dict]:
    """Feature push: JSON fields become the form dicts the planners expect."""
    fields = body.get("fields") if isinstance(body.get("fields"), dict) else body
    extra_multi = body.get("multi") if isinstance(body.get("multi"), dict) else {}
    flat, multi = {}, {}
    skip = {"apply", "fields", "multi", "dry_run"}
    for k, v in (fields or {}).items():
        if k in skip:
            continue
        if isinstance(v, list):
            multi[str(k)] = ["" if x is None else str(x) for x in v]
        elif isinstance(v, bool):
            if v:
                flat[str(k)] = "1"
        elif v is None:
            flat[str(k)] = ""
        else:
            flat[str(k)] = str(v)
    for k, v in extra_multi.items():
        if isinstance(v, list):
            multi[str(k)] = ["" if x is None else str(x) for x in v]
    return flat, multi


def _wants_apply(body: dict) -> bool:
    if "apply" in body:
        v = body.get("apply")
        if isinstance(v, bool):
            return v
        return str(v).strip().lower() in ("1", "true", "yes", "on")
    if "dry_run" in body:
        v = body.get("dry_run")
        if isinstance(v, bool):
            return not v
        return str(v).strip().lower() not in ("1", "true", "yes", "on")
    return False


class Api:
    """Dispatches one authenticated /api/v1 request."""

    def __init__(self, handler, *, auth, billing, devices_db, defaults,
                 metrics_db, state_file, helpers):
        self.h = handler
        self.auth = auth
        self.billing = billing
        self.devices_db = devices_db
        self.defaults = defaults or {}
        self.metrics_db = metrics_db
        self.state_file = state_file
        self.helpers = helpers  # web.py functions/methods the API reuses

    def send(self, code, payload, headers=None):
        body = payload if isinstance(payload, str) else json.dumps(payload)
        hdrs = {"Cache-Control": "no-store"}
        if headers:
            hdrs.update(headers)
        return self.h._send(code, body, JSON, hdrs)

    def fail(self, code, error, detail=""):
        extra = None
        if code == 401:
            extra = {"WWW-Authenticate": "Bearer"}
        return self.send(code, json_error(error, detail), extra)

    def dispatch(self, method: str, path: str):
        if self.auth is None:
            return self.fail(404, "not_found", "This server has no accounts.")
        token = extract_token(self.h.headers)
        if not token:
            return self.fail(401, "unauthorized",
                             "Send Authorization: Bearer <api-key> or X-API-Key.")
        rec = self.auth.lookup_api_key(token)
        if rec is None:
            return self.fail(401, "unauthorized", "Unknown or revoked API key.")
        user = self.auth.user_for_api_key(rec)
        if user is None:
            return self.fail(401, "unauthorized", "Unknown or revoked API key.")
        org_id = int(user["org_id"])
        if self.billing is not None and self.billing.is_locked(org_id):
            return self.send(402, {
                "error": "account_suspended",
                "detail": "This account is suspended pending payment. "
                          "Contact billing to restore access.",
            })
        try:
            return self._route(method, path, user, org_id)
        except ValueError as exc:
            return self.fail(400, "bad_request", str(exc))
        except ConfigError as exc:
            return self.fail(400, "bad_request", str(exc))
        except Exception as exc:  # noqa: BLE001 — never leak a traceback
            log.exception("company API %s %s failed", method, path)
            return self.fail(500, "internal_error", "The request could not be completed.")

    def _route(self, method, path, user, org_id):
        bits = [unquote(b) for b in path.strip("/").split("/") if b]
        # bits: api, v1, ...
        rest = bits[2:] if len(bits) >= 2 else []
        if not rest:
            if method != "GET":
                return self.fail(405, "method_not_allowed")
            return self.send(200, self._index())
        if rest[0] != "devices":
            return self.fail(404, "not_found", "No such API endpoint.")
        if not self.devices_db:
            return self.fail(400, "devices_unavailable",
                             "Device management is not enabled on this server.")
        if len(rest) == 1:
            if method == "GET":
                return self._list_devices(org_id)
            if method == "POST":
                return self._create_device(user, org_id)
            return self.fail(405, "method_not_allowed")
        name = rest[1]
        if not name:
            return self.fail(400, "bad_request", "A device name is required.")
        owned = self._owned_name(name, org_id)
        if owned is None:
            return self.fail(404, "not_found", "No such device.")
        name = owned
        if len(rest) == 2:
            if method == "GET":
                return self._get_device(name, org_id)
            if method in ("PUT", "PATCH"):
                return self._update_device(user, org_id, name)
            if method == "DELETE":
                return self._delete_device(user, name)
            return self.fail(405, "method_not_allowed")
        action = rest[2]
        if action == "status" and method == "GET" and len(rest) == 3:
            return self._device_status(name)
        if action == "alerts" and method == "GET" and len(rest) == 3:
            return self._device_alerts(name)
        if action == "interfaces" and method == "GET" and len(rest) == 3:
            return self._device_interfaces(name)
        if action == "snapshot" and method == "GET" and len(rest) == 3:
            return self._device_snapshot(name)
        if action == "features":
            return self._features(method, rest[3:], name, user)
        if action == "command" and method == "POST" and len(rest) == 3:
            return self._command(name)
        if action == "script" and method == "POST" and len(rest) == 3:
            return self._script(name)
        return self.fail(404, "not_found", "No such API endpoint.")

    def _index(self):
        return {
            "name": "Easy MikroTik company API",
            "version": 1,
            "auth": "Authorization: Bearer <api-key>  or  X-API-Key: <api-key>",
            "endpoints": [
                "GET /api/v1/devices",
                "POST /api/v1/devices",
                "GET|PUT|PATCH|DELETE /api/v1/devices/{name}",
                "GET /api/v1/devices/{name}/status",
                "GET /api/v1/devices/{name}/alerts",
                "GET /api/v1/devices/{name}/interfaces",
                "GET /api/v1/devices/{name}/snapshot",
                "GET /api/v1/devices/{name}/features",
                "GET|POST /api/v1/devices/{name}/features/{slug}",
                "POST /api/v1/devices/{name}/command",
                "POST /api/v1/devices/{name}/script",
            ],
        }

    # ----- scoping ----------------------------------------------------------
    def _store(self):
        from .devices_store import DevicesStore
        return DevicesStore(self.devices_db)

    def _owned_name(self, name, org_id) -> str | None:
        """The device name if this company owns it; None otherwise.

        Shared routers from another company are deliberately excluded: an
        API key never crosses the company boundary.
        """
        ds = self._store()
        try:
            org = ds.org_of(name)
            if org is None or int(org) != int(org_id):
                return None
            return name
        finally:
            ds.close()

    def _raw(self, name):
        ds = self._store()
        try:
            return ds.raw(name)
        finally:
            ds.close()

    def _cfg(self, name):
        raw = self._raw(name)
        if raw is None:
            return None, None
        return raw, build_device(raw, self.defaults)

    # ----- devices ----------------------------------------------------------
    def _list_devices(self, org_id):
        from .metrics import MetricsStore
        from .web import _device_view, _load_state

        ds = self._store()
        try:
            names = ds.names_for_org(org_id)
            raws = {n: ds.raw(n) for n in names}
        finally:
            ds.close()
        store = MetricsStore(self.metrics_db)
        try:
            state = _load_state(self.state_file)
            devices = []
            for n in names:
                view = _device_view(store, state, n)
                view.pop("_conditions", None)
                devices.append({
                    "name": n,
                    "config": public_device(raws.get(n)),
                    "status": view,
                })
        finally:
            store.close()
        return self.send(200, {"devices": devices})

    def _get_device(self, name, org_id):
        from .metrics import MetricsStore
        from .web import _device_view, _load_state

        raw = self._raw(name)
        store = MetricsStore(self.metrics_db)
        try:
            state = _load_state(self.state_file)
            view = _device_view(store, state, name)
            conditions = view.pop("_conditions", {}) or {}
        finally:
            store.close()
        return self.send(200, {
            "name": name,
            "config": public_device(raw),
            "status": view,
            "alerts": view.get("problems") or [],
            "conditions": {k: {"status": (c or {}).get("status"),
                               "level": (c or {}).get("level"),
                               "title": (c or {}).get("title"),
                               "since": (c or {}).get("since")}
                           for k, c in conditions.items()},
        })

    def _device_status(self, name):
        from .metrics import MetricsStore
        from .web import _device_view, _load_state

        store = MetricsStore(self.metrics_db)
        try:
            view = _device_view(store, _load_state(self.state_file), name)
            view.pop("_conditions", None)
        finally:
            store.close()
        return self.send(200, view)

    def _device_alerts(self, name):
        from .metrics import MetricsStore
        from .web import _device_view, _load_state

        store = MetricsStore(self.metrics_db)
        try:
            view = _device_view(store, _load_state(self.state_file), name)
        finally:
            store.close()
        return self.send(200, {"device": name,
                               "alerts": view.get("problems") or []})

    def _merge_device_body(self, body, existing=None) -> dict:
        existing = dict(existing or {})
        raw = dict(existing)
        mapping = (
            "name", "host", "api_port", "username", "password",
            "push_username", "push_password", "use_ssl", "verify_ssl",
            "timeout", "lan_subnets", "wan", "monitor_interfaces",
            "client_count_sources", "traffic_interfaces", "checks",
            "thresholds", "location",
        )
        for k in mapping:
            if k in body:
                raw[k] = body[k]
        if "name" in raw:
            raw["name"] = str(raw.get("name") or "").strip()
        if "host" in raw and raw["host"] is not None:
            raw["host"] = str(raw["host"]).strip()
        # Keep stored secrets when the caller omits them.
        for k in _DEVICE_SECRETS:
            if k not in body and existing.get(k):
                raw[k] = existing[k]
        return raw

    def _create_device(self, user, org_id):
        body = _read_json(self.h)
        raw = self._merge_device_body(body)
        if not raw.get("name"):
            return self.fail(400, "bad_request", "A device name is required.")
        helpers = self.helpers
        given = raw["name"]
        raw["name"] = helpers["free_device_name"](given, user)
        ds = self._store()
        try:
            if ds.raw(raw["name"]) is not None and ds.org_of(raw["name"]) == org_id:
                return self.fail(409, "conflict",
                                 "This company already has a device with that name.")
            if not user.get("is_superadmin"):
                problem = helpers["host_problem"](
                    raw.get("host", ""), set(), "", user)
                if problem:
                    return self.fail(400, "bad_request", problem)
            limit = helpers["device_cap"](user)
            used = helpers["org_device_count"](org_id)
            if limit and used >= limit:
                return self.fail(403, "device_limit",
                                 f"This company's package allows {limit} "
                                 f"device(s); {used} already in use.")
            provision_mode = not raw.get("host")
            if provision_mode:
                raw = helpers["provision_placeholder"](raw)
            ds.upsert(raw, self.defaults, org_id=org_id)
        finally:
            ds.close()
        stored = public_device(self._raw(raw["name"]))
        out = {"ok": True, "device": stored}
        if raw["name"] != given:
            out["renamed_from"] = given
            out["detail"] = (
                f"Another company already has a device called {given!r}, "
                f"so this one is saved as {raw['name']!r}.")
        if provision_mode:
            out["provision"] = True
            out["detail"] = (
                "No host was given, so a tunnel address was reserved. "
                "Paste the provisioning script from the dashboard to bring "
                "the router online.")
        return self.send(201, out)

    def _update_device(self, user, org_id, name):
        body = _read_json(self.h)
        existing = self._raw(name)
        raw = self._merge_device_body(body, existing)
        raw["name"] = str(raw.get("name") or name).strip() or name
        helpers = self.helpers
        if not user.get("is_superadmin"):
            problem = helpers["host_problem"](
                raw.get("host", ""), {name},
                (existing or {}).get("host", ""), user)
            if problem:
                return self.fail(400, "bad_request", problem)
        new_name = raw["name"]
        if new_name != name:
            free = helpers["free_device_name"](new_name, user)
            raw["name"] = free
        ds = self._store()
        try:
            ds.upsert(raw, self.defaults, original_name=name, org_id=org_id)
        finally:
            ds.close()
        if raw["name"] != name:
            helpers["carry_identity"](name, raw["name"])
        return self.send(200, {"ok": True,
                               "device": public_device(self._raw(raw["name"]))})

    def _delete_device(self, user, name):
        raw = self._raw(name)
        helpers = self.helpers
        result = helpers["try_offboard"](
            raw, name, user.get("login") or "api",
            keep_tunnel=helpers["shared_release"](name))
        ds = self._store()
        try:
            ds.delete(name)
        finally:
            ds.close()
        helpers["purge_device_data"](name)
        # Offboard notes can mention a login name; never a password.
        safe = {"steps": (result or {}).get("steps") or [],
                "error": (result or {}).get("error")}
        return self.send(200, {"ok": True, "deleted": name, "offboard": safe})

    # ----- live router ------------------------------------------------------
    def _connect(self, name):
        from .device import DeviceError
        from .push import PushError, rw_device
        from .push.api import PushApi

        raw, cfg = self._cfg(name)
        if cfg is None:
            return None, None, None, self.fail(404, "not_found", "No such device.")
        dev = rw_device(cfg)
        api = PushApi(dev)
        try:
            api.connect()
        except (DeviceError, PushError, OSError) as exc:
            try:
                dev.close()
            except Exception:  # noqa: BLE001
                pass
            return None, None, None, self.fail(
                502, "router_unreachable", str(exc))
        return raw, cfg, api, None

    def _device_interfaces(self, name):
        from .push import FEATURES, Pusher, PushError
        from .device import DeviceError

        raw, cfg, api, err = self._connect(name)
        if err:
            return err
        try:
            pusher = Pusher(cfg, api, dry_run=True)
            current = FEATURES["interfaces"]["read"](pusher, cfg)
            return self.send(200, {"device": name,
                                   "interfaces": redact_rows(
                                       current.get("ifaces") or []),
                                   "addresses": redact_rows(
                                       current.get("addrs") or [])})
        except (DeviceError, PushError) as exc:
            return self.fail(502, "router_error", str(exc))
        finally:
            api.close()

    def _device_snapshot(self, name):
        from .device import DATASETS, DeviceError

        raw, cfg, api, err = self._connect(name)
        if err:
            return err
        try:
            snap = api.device.fetch(list(DATASETS))
            data = {k: redact_rows(v) for k, v in (snap.data or {}).items()}
            return self.send(200, {"device": name, "snapshot": data,
                                   "errors": dict(snap.errors or {})})
        except DeviceError as exc:
            return self.fail(502, "router_error", str(exc))
        finally:
            api.close()

    def _features(self, method, rest, name, user):
        from .push import FEATURES

        if not rest:
            if method != "GET":
                return self.fail(405, "method_not_allowed")
            items = [{"slug": slug, "title": spec.get("title") or slug,
                      "write": bool(spec.get("write")),
                      "readable": callable(spec.get("read"))}
                     for slug, spec in FEATURES.items()]
            return self.send(200, {"device": name, "features": items})
        slug = rest[0]
        if len(rest) != 1:
            return self.fail(404, "not_found", "No such API endpoint.")
        spec = FEATURES.get(slug)
        if spec is None:
            return self.fail(404, "not_found", f"Unknown feature {slug!r}.")
        if method == "GET":
            return self._feature_read(name, slug, spec)
        if method == "POST":
            return self._feature_push(name, slug, spec, user)
        return self.fail(405, "method_not_allowed")

    def _feature_read(self, name, slug, spec):
        from .device import DeviceError
        from .push import Pusher, PushError

        if not callable(spec.get("read")):
            return self.fail(400, "bad_request",
                             f"Feature {slug!r} has no live read.")
        raw, cfg, api, err = self._connect(name)
        if err:
            return err
        try:
            pusher = Pusher(cfg, api, dry_run=True)
            current = spec["read"](pusher, cfg)
            summary = []
            if callable(spec.get("summary")):
                try:
                    summary = spec["summary"](current, cfg) or []
                except Exception:  # noqa: BLE001
                    summary = []
            return self.send(200, {"device": name, "feature": slug,
                                   "current": redact_rows(current)
                                   if isinstance(current, (list, dict))
                                   else current,
                                   "summary": summary})
        except (DeviceError, PushError) as exc:
            return self.fail(502, "router_error", str(exc))
        finally:
            api.close()

    def _feature_push(self, name, slug, spec, user):
        from .device import DeviceError
        from .push import Pusher, PushError
        from .push.api import PlanRefused

        if not spec.get("write") or not callable(spec.get("plan")):
            return self.fail(400, "bad_request",
                             f"Feature {slug!r} cannot be applied.")
        body = _read_json(self.h)
        apply = _wants_apply(body)
        flat, multi = _json_to_form(body)
        raw, cfg, api, err = self._connect(name)
        if err:
            return err
        uname = user.get("login") or "api"
        audit = self.helpers.get("auditlog")
        audit = audit() if callable(audit) else None
        pusher = Pusher(cfg, api, dry_run=not apply, audit=audit, user=uname)
        try:
            try:
                plan = spec["plan"](pusher, cfg, flat, multi)
            except PlanRefused as exc:
                return self.fail(400, "refused", str(exc))
            except (DeviceError, PushError) as exc:
                return self.fail(502, "router_error", str(exc))
            ops = [{"action": op.action, "path": list(op.path),
                    "desc": op.desc or op.line()} for op in plan.ops]
            if not apply:
                preview = pusher.apply(plan, feature=slug)
                return self.send(200, {
                    "ok": True, "applied": False, "device": name,
                    "feature": slug, "changes": len(plan.ops),
                    "summary": plan.summary, "diff": preview.get("diff"),
                    "ops": ops,
                })
            if plan.empty:
                return self.send(200, {
                    "ok": True, "applied": True, "device": name,
                    "feature": slug, "changes": 0,
                    "summary": plan.summary or "already in the desired state",
                    "ops": [],
                })
            helpers = self.helpers
            try:
                armed = helpers["safe_apply"](
                    pusher, plan, slug=slug, device=name, user=uname,
                    org_id=user.get("org_id"))
            except PushError as exc:
                return self.fail(502, "router_error", str(exc))
            return self.send(200, {
                "ok": True, "applied": True, "device": name,
                "feature": slug, "changes": len(plan.ops),
                "summary": plan.summary, "ops": ops,
                "backup": (armed or {}).get("backup") or "",
            })
        finally:
            api.close()
            if audit:
                try:
                    audit.close()
                except Exception:  # noqa: BLE001
                    pass

    def _command(self, name):
        from .device import DeviceError
        from .push import PushError
        from .push.api import _is_disconnect
        from .push.plan import Operation

        body = _read_json(self.h)
        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        params = {str(k): ("" if v is None else
                           ("yes" if v is True else
                            ("no" if v is False else str(v))))
                  for k, v in params.items()}
        command = str(body.get("command") or "").strip()
        action = str(body.get("action") or "").strip().lower()
        try:
            if body.get("cli"):
                path, cli_cmd = parse_cli(str(body.get("cli")))
                command = command or cli_cmd
            else:
                path = parse_ros_path(body.get("path"))
        except ValueError as exc:
            return self.fail(400, "bad_request", str(exc))
        if not action:
            if command in ("", "print", "get", "find"):
                action = "print"
            elif command in ("add", "set", "remove"):
                action = command
            else:
                action = "run"
        raw, cfg, api, err = self._connect(name)
        if err:
            return err
        try:
            if action == "print":
                rows = api.fetch(path)
                return self.send(200, {"ok": True, "device": name,
                                       "path": "/" + "/".join(path),
                                       "action": "print",
                                       "rows": redact_rows(rows)})
            if action not in ("add", "set", "remove", "run"):
                return self.fail(400, "bad_request",
                                 "action must be print, add, set, remove or run.")
            op_params = dict(params)
            if action == "run":
                op_params["_cmd"] = command or str(body.get("cmd") or "")
                if not op_params["_cmd"]:
                    return self.fail(400, "bad_request",
                                     "A command name is required to run.")
            if action in ("set", "remove") and ".id" not in op_params:
                return self.fail(400, "bad_request",
                                 'set and remove need params[".id"].')
            detach = bool(body.get("detach"))
            op = Operation(action, path, op_params, detach=detach)
            try:
                result = api.execute(op)
            except PushError as exc:
                if detach and _is_disconnect(exc):
                    return self.send(200, {"ok": True, "device": name,
                                           "path": "/" + "/".join(path),
                                           "action": action,
                                           "detached": True})
                return self.fail(502, "router_error", str(exc))
            out = {"ok": True, "device": name,
                   "path": "/" + "/".join(path), "action": action}
            if action == "add":
                out["id"] = result
            elif action == "run":
                out["rows"] = redact_rows(result if isinstance(result, list)
                                          else ([result] if result else []))
            return self.send(200, out)
        except (DeviceError, PushError) as exc:
            return self.fail(502, "router_error", str(exc))
        finally:
            api.close()

    def _script(self, name):
        """Run RouterOS script source: add a temporary script, run it, remove it."""
        from .device import DeviceError
        from .push import PushError
        from .push.features import _SCRIPT, _SCRIPT_POLICY
        from .push.plan import Operation

        body = _read_json(self.h)
        source = str(body.get("source") or body.get("script") or "")
        if not source.strip():
            return self.fail(400, "bad_request",
                             "Send script source in \"source\".")
        if len(source) > _MAX_SCRIPT:
            return self.fail(400, "bad_request", "That script is too long.")
        label = re.sub(r"[^a-zA-Z0-9_-]+", "-",
                       str(body.get("name") or "api-script")).strip("-")[:40]
        label = label or "api-script"
        raw, cfg, api, err = self._connect(name)
        if err:
            return err
        sid = None
        try:
            sid = api.execute(Operation(
                "add", _SCRIPT,
                {"name": f"mikromon-api-{label}",
                 "source": source,
                 "policy": _SCRIPT_POLICY,
                 "dont-require-permissions": "yes",
                 "comment": "mikromon:api-script"},
                desc="add temporary API script"))
            ran = api.execute(Operation(
                "run", _SCRIPT, {"_cmd": "run", ".id": sid},
                desc="run temporary API script", detach=True))
            return self.send(200, {
                "ok": True, "device": name, "ran": True,
                "name": f"mikromon-api-{label}",
                "result": redact_rows(ran if isinstance(ran, list)
                                      else ([ran] if ran else [])),
            })
        except (DeviceError, PushError) as exc:
            return self.fail(502, "router_error", str(exc))
        finally:
            if sid:
                try:
                    api.execute(Operation(
                        "remove", _SCRIPT, {".id": sid},
                        desc="remove temporary API script"))
                except Exception:  # noqa: BLE001
                    log.warning("could not remove temporary API script on %s",
                                name)
            api.close()


def handle(handler, method, *, auth, billing, devices_db, defaults,
           metrics_db, state_file, helpers):
    path = urlparse(handler.path).path
    api = Api(handler, auth=auth, billing=billing, devices_db=devices_db,
              defaults=defaults, metrics_db=metrics_db, state_file=state_file,
              helpers=helpers)
    return api.dispatch(method, path)
