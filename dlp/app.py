"""Flask API + web console. Configuration: environment variables, see dlp/config.py.

`create_app()` with no arguments reads everything from the environment (the container / cloud path).
The keyword arguments override individual settings and exist for tests and local runs.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import os
import sys
import time
from functools import wraps
from pathlib import Path
from urllib.parse import urlparse

import yaml
from flask import Flask, Response, g, jsonify, request, send_from_directory, stream_with_context
from werkzeug.middleware.proxy_fix import ProxyFix

from .accounts import AccountService, AuthError, SessionPolicy
from .auth import Authenticator, OidcVerifier
from .saml_auth import SamlVerifier
from .config import Settings
from .db import Database
from .device_tls import check_request
from .models import Channel
from .notify import Notifier
from .agents import AgentService, summarize as agent_summary
from .response_actions import TicketService
from .pci import PciCompliance, run_maintenance
from . import pdpa, rmit
from .policy import PolicyError
from .idfile import apply_to_accounts, load_identity_files
from .rbac import Directory, Principal
from .reports import ReportError, ReportParams, Reports
from .service import DlpService, Forbidden, LifecycleError
from .compliance_evidence import build_compliance_reports
from .overview_insights import OverviewContext, OverviewInsights
from .store import AUDIT_ORIGIN, STATUSES, Store, load_key, utcnow

ROOT = Path(__file__).resolve().parents[1]
_WEB_LEGACY = Path(__file__).resolve().parent / "web"
_WEB_REACT = _WEB_LEGACY / "dist"
WEB = _WEB_REACT if (_WEB_REACT / "index.html").is_file() else _WEB_LEGACY
REACT_CONSOLE = WEB == _WEB_REACT
SYSTEM = Principal("system:fixture-loader", ["ingest_service"])
log = logging.getLogger("dlp.http")


class _JsonFormatter(logging.Formatter):
    def format(self, r: logging.LogRecord) -> str:
        d = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r.created)), "level": r.levelname,
             "logger": r.name, "msg": r.getMessage()}
        d.update(getattr(r, "fields", {}))
        return json.dumps(d)


def _setup_logging(fmt: str) -> None:
    root = logging.getLogger("dlp")
    if root.handlers:
        return
    h = logging.StreamHandler(sys.stdout)
    h.setFormatter(_JsonFormatter() if fmt == "json" else logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root.addHandler(h)
    root.setLevel(logging.INFO)
    root.propagate = False


def create_app(database_url: str | None = None, users_file: str | Path | None = None,
               data_dir: str | Path | None = None, dev_mode: bool | None = None,
               settings: Settings | None = None, oidc_fetch=None, notifier=None) -> Flask:
    cfg = settings or Settings.from_env()
    if data_dir is not None:
        cfg.data_dir = Path(data_dir)
    if database_url is not None:
        cfg.database_url = database_url
    if users_file is not None:
        cfg.users_file = Path(users_file)
    if dev_mode is not None:
        cfg.dev_mode = dev_mode
    if os.environ.get("DLP_PYTEST_STATIC_TOKENS") == "1":
        cfg.allow_static_human_tokens = True
    if cfg.dev_mode:
        os.environ.setdefault("DLP_DEV_MODE", "1")
        from .demo_collectors import ensure_dev_audit_collector

        ensure_dev_audit_collector()
        if os.environ.get("DLP_PYTEST_STATIC_TOKENS") == "1":
            cfg.allow_static_human_tokens = True
        else:
            cfg.allow_static_human_tokens = os.environ.get("DLP_ALLOW_STATIC_HUMAN_TOKENS", "0") == "1"
        if not os.environ.get("DLP_WEBHOOK_URL") and not os.environ.get("DLP_SIEM_SYSLOG"):
            os.environ.setdefault("DLP_WEBHOOK_URL", "http://127.0.0.1:9/dlp-dev-breach-notify-stub")
    else:
        cfg.allow_static_human_tokens = False
    cfg.validate()
    device_tls = os.environ.get("DLP_DEVICE_MTLS", "off")
    if device_tls not in ("off", "pilot", "required"):
        raise ValueError("DLP_DEVICE_MTLS must be off, pilot or required")
    pilot_groups = set(filter(None, (s.strip() for s in os.environ.get("DLP_DEVICE_MTLS_GROUPS", "").split(","))))
    if device_tls == "pilot" and not pilot_groups:
        raise ValueError("DLP_DEVICE_MTLS_GROUPS required for pilot mode")
    _setup_logging(cfg.log_format)

    app = Flask(__name__, static_folder=None)
    if cfg.proxy_hops:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=cfg.proxy_hops, x_proto=cfg.proxy_hops, x_host=cfg.proxy_hops)
    url = cfg.database_url
    if not url:
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{cfg.data_dir / 'dlp.sqlite3'}"
    db = Database(url)
    keys = cfg.evidence_keys or [load_key(cfg.data_dir)]
    store = Store(db, keys)
    json_dir = cfg.directory_file or (ROOT / "fixtures" / "identity" / "directory.json")
    ident = load_identity_files(json_dir, cfg.scim_file, cfg.directory_role_map)
    from .edm_store import EdmStore
    svc = DlpService(store, ROOT / "policies", ROOT / "fixtures", identity=ident)
    edm = EdmStore(cfg.data_dir, store, ROOT / "policies")
    svc.edm_store = edm
    svc.bootstrap_policy(ROOT / "policies" / "default.yaml")
    directory = Directory.from_file(cfg.users_file) if cfg.users_file and Path(cfg.users_file).exists() else None
    oidc = OidcVerifier(cfg.oidc, fetch=oidc_fetch) if cfg.oidc else None
    saml = SamlVerifier(cfg.saml) if cfg.saml else None
    accounts = AccountService(store, SessionPolicy(cfg.session_idle_minutes, cfg.session_max_hours)) \
        if cfg.local_accounts else None
    authn = Authenticator(directory, oidc, accounts, cfg.allow_static_human_tokens)
    dev = cfg.dev_mode
    data_dir = cfg.data_dir
    agents = AgentService(store, cfg.data_dir, cfg.production, svc.policy_service)
    tickets = TicketService()
    authn.device = agents.authenticate_device
    agents.pilot_lookup = svc.pilot_policy_for          # pilot policies per device group
    # SIEM / webhook / e-mail alerts (dlp/notify.py); off unless configured by environment variables
    notify = notifier if notifier is not None else Notifier.from_env(db=db)
    if notify.enabled:
        svc.notifier = notify
        store.on_audit = notify.audit
    from .audit_forward import AuditForwarder
    from .siem.forwarder import SiemForwarder

    siem_fwd = SiemForwarder.from_env(db, data_dir)
    audit_fwd = AuditForwarder(siem_fwd)
    svc.siem_forwarder = siem_fwd
    _audit_notify_cb = store.on_audit

    def _chain_audit(entry: dict) -> None:
        if _audit_notify_cb is not None:
            try:
                _audit_notify_cb(entry)
            except Exception:  # noqa: BLE001
                pass
        siem_fwd.emit_audit(entry)

    store.on_audit = _chain_audit
    pci = PciCompliance(store, svc, cfg, accounts, directory, audit_forward=audit_fwd)
    demo_hb = None
    if dev:
        from .demo_heartbeat import DemoHeartbeatService
        from .dev_seed import rebind_demo_siem_collector

        try:
            rebind_demo_siem_collector(db, data_dir, siem_fwd)
        except Exception:  # noqa: BLE001
            pass
        demo_hb = DemoHeartbeatService(agents, enabled=True)
        demo_hb.start()
    from .log_monitor import LogMonitorService
    from .models import Channel
    from .rbac import Principal
    from .store import utcnow

    def _log_monitor_ingest(path, line_no, masked, kind):
        ev = {"type": "log_sensitive_data", "id": f"log-{line_no}-{int(time.time())}", "ts": utcnow(),
              "user": "system@acme.example", "host": "dlp-server", "os": "linux",
              "destination": f"log:{path}", "content": masked, "log_path": str(path), "log_line": line_no,
              "match_kind": kind}
        svc.ingest(Channel.ENDPOINT, ev, Principal("log-monitor", ["ingest_service"], [], auth_method="device"))

    log_mon = LogMonitorService(store, lambda: svc.policy_service.current()[0], data_dir, ingest_cb=_log_monitor_ingest)
    log_mon.start()
    app.config.update(SVC=svc, STORE=store, DIRECTORY=directory, DEV=dev, DB=db, SETTINGS=cfg, AUTHN=authn,
                      ACCOUNTS=accounts, PCI=pci, AGENTS=agents, NOTIFIER=notify, AUDIT_FORWARD=audit_fwd,
                      SIEM_FORWARD=siem_fwd, TICKETS=tickets, EDM=edm, DEMO_HEARTBEAT=demo_hb, LOG_MONITOR=log_mon)

    def compliance_reports_for(channels: list[str] | None):
        return build_compliance_reports(
            svc=svc, store=store, settings=cfg, pci=pci, notifier=notify, channels=channels)
    # PCI DSS 10.2.1.6: start of the audit-logging subsystem is itself logged
    store.audit("system", "system.start", None, production=cfg.production, require_mfa=cfg.require_mfa,
                idle_minutes=cfg.session_idle_minutes, policy_version=(store.active_policy() or {}).get("version"))

    csp_connect = "'self'"
    if oidc:
        try:
            u = urlparse(oidc.browser_config()["token_endpoint"])
            csp_connect += f" {u.scheme}://{u.netloc}"
        except Exception as e:  # noqa: BLE001 - IdP unreachable at boot: API still works, SSO button retries
            log.warning("OIDC discovery failed at startup: %s", e)

    # ------------------------------------------------------------------ security plumbing
    @app.before_request
    def _t0():
        g.t0 = time.perf_counter()
        # PCI DSS 10.2.2: origination of every audited event
        AUDIT_ORIGIN.set({"ip": request.remote_addr, "ua": (request.user_agent.string or "")[:200]})

    if cfg.go_api_url:
        import os as _os

        _os.environ["DLP_GO_API_URL"] = cfg.go_api_url

    @app.before_request
    def _go_api_proxy():
        from .go_proxy import try_proxy

        hit = try_proxy(request)
        if hit is None:
            return None
        payload, status, hdrs = hit
        if isinstance(payload, dict):
            resp = jsonify(payload)
            resp.status_code = status
            for k, v in hdrs.items():
                resp.headers[k] = v
            return resp
        return Response(payload, status=status, headers=hdrs)

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (f"default-src 'self'; script-src 'self'; style-src 'self'; "
                                                   f"img-src 'self' data:; connect-src {csp_connect}; "
                                                   f"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if cfg.hsts:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        if request.path not in ("/healthz", "/readyz"):
            p = g.get("principal")
            log.info("request", extra={"fields": {
                "method": request.method, "path": request.path, "status": resp.status_code,
                "ms": round((time.perf_counter() - g.get("t0", time.perf_counter())) * 1000, 1),
                "user": p.username if p else None, "ip": request.remote_addr}})
        return resp

    # ------------------------------------------------------------------ probes (unauthenticated, no details)
    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok")

    @app.get("/readyz")
    def readyz():
        try:
            db.execute("SELECT 1 AS ok")
            pol, _ = svc.policy_service.current()
            if pol is None:
                raise RuntimeError("no policy")
        except Exception as e:  # noqa: BLE001
            log.warning("not ready: %s", e)
            return jsonify(status="unavailable"), 503
        return jsonify(status="ready")

    @app.errorhandler(AuthError)
    def _auth_error(e):
        return jsonify(error=str(e)), e.status

    # ------------------------------------------------------------------ console sign-in with MFA (local accounts)
    def need_accounts():
        if not accounts:
            raise AuthError("local accounts are disabled; use single sign-on", 404)

    @app.post("/api/auth/login")
    def auth_login():
        need_accounts()
        b = body()
        return jsonify(accounts.login(str(b.get("username", "")), str(b.get("password", "")),
                                      b.get("new_password"), request.remote_addr))

    @app.post("/api/auth/mfa/enroll/start")
    def auth_enroll_start():
        need_accounts()
        return jsonify(accounts.enroll_start(bearer()))

    @app.post("/api/auth/mfa/enroll/finish")
    def auth_enroll_finish():
        need_accounts()
        return jsonify(accounts.enroll_finish(bearer(), str(body().get("code", "")), request.remote_addr))

    @app.post("/api/auth/mfa/verify")
    def auth_verify():
        need_accounts()
        b = body()
        return jsonify(accounts.verify(bearer(), b.get("code"), b.get("recovery_code"), request.remote_addr))

    @app.post("/api/auth/step-up")
    def auth_step_up():
        need_accounts()
        b = body()
        accounts.step_up(bearer(), b.get("code"), b.get("recovery_code"), request.remote_addr)
        return jsonify(status="ok", valid_seconds=cfg.step_up_seconds)

    @app.post("/api/auth/logout")
    def auth_logout():
        if accounts:
            accounts.logout(bearer() or "")
        return jsonify(status="ok")

    @app.post("/api/auth/password")
    def auth_password():
        need_accounts()
        b = body()
        accounts.change_password(bearer(), str(b.get("current", "")), str(b.get("new", "")))
        return jsonify(status="ok")

    @app.get("/api/auth/config")
    def auth_config():
        out = {"static_tokens": directory is not None and cfg.allow_static_human_tokens, "oidc": None,
               "saml": None, "local_accounts": accounts is not None, "require_mfa": cfg.require_mfa}
        if oidc:
            try:
                out["oidc"] = oidc.browser_config()
            except Exception:  # noqa: BLE001
                return jsonify(error="identity provider unavailable", static_tokens=out["static_tokens"]), 503
        if saml:
            out["saml"] = {"login_url": "/api/auth/saml/login", "entity_id": cfg.saml.entity_id}
        return jsonify(out)

    @app.get("/api/auth/saml/login")
    def saml_login():
        if not saml or not cfg.saml.idp_sso_url:
            return jsonify(error="SAML not configured"), 404
        from urllib.parse import urlencode

        q = urlencode({"RelayState": request.args.get("relay_state", "/")})
        url = cfg.saml.idp_sso_url + ("&" if "?" in cfg.saml.idp_sso_url else "?") + q
        return Response(status=302, headers={"Location": url})

    @app.post("/api/auth/saml/acs")
    def saml_acs():
        if not saml or not accounts:
            return jsonify(error="SAML not configured"), 404
        resp_b64 = request.form.get("SAMLResponse") or (body().get("SAMLResponse") if request.is_json else None)
        if not resp_b64:
            return jsonify(error="missing SAMLResponse"), 400
        try:
            principal = saml.parse_response(str(resp_b64))
        except Exception as ex:  # noqa: BLE001
            log.info("saml rejected: %s", ex)
            return jsonify(error="invalid SAML assertion"), 401
        try:
            token = accounts.login_sso(principal, request.remote_addr)
        except AuthError as ex:
            return jsonify(error=str(ex)), ex.status
        return jsonify(status="ok", token=token)

    def deny(code: int, msg: str, perm: str | None = None):
        who = g.get("principal").username if g.get("principal") else "anonymous"
        store.audit(who, "access.denied", request.path, method=request.method, status=code, perm=perm,
                    ip=request.remote_addr)
        return jsonify(error=msg), code

    def bearer() -> str | None:
        hdr = request.headers.get("Authorization", "")
        return hdr[7:] if hdr.startswith("Bearer ") else None

    def needs_step_up(p: Principal) -> bool:
        if p.auth_method == "static":          # only reachable when static human tokens are allowed (dev)
            return False
        return p.mfa_at is None or time.time() - p.mfa_at > cfg.step_up_seconds

    def auth(perm: str | None = None, step_up: bool = False):
        """step_up=True: the action also needs an MFA proof younger than DLP_STEP_UP_SECONDS."""
        def deco(fn):
            @wraps(fn)
            def wrapper(*a, **kw):
                p = authn.authenticate(bearer())
                g.principal = p
                if p is None:
                    return deny(401, "authentication required")
                device = getattr(p, "agent", None)
                device_route = request.path.startswith("/api/agent/") or request.path == "/api/ingest/endpoint"
                if device_tls == "required" and device_route and device is None:
                    return deny(403, "enrolled device certificate required")
                if device and (device_tls == "required" or
                               (device_tls == "pilot" and device.get("device_group") in pilot_groups)):
                    if not check_request(request, device, db):
                        return deny(403, "device identity or request freshness check failed")
                if perm and not p.can(perm):
                    return deny(403, f"missing permission {perm}", perm)
                if step_up and needs_step_up(p):
                    store.audit(p.username, "access.step_up_required", request.path, method=request.method)
                    return jsonify(error="step_up_required", method="sso" if p.auth_method == "sso" else "totp",
                                   max_age_seconds=cfg.step_up_seconds), 401
                return fn(*a, **kw)
            return wrapper
        return deco

    def visible(inc: dict | None) -> bool:
        return inc is not None and g.principal.can_see_channel(inc["channel"])

    @app.errorhandler(Forbidden)
    def _forbidden(e):
        return deny(403, str(e))

    reports = Reports(store)
    app.config["REPORTS"] = reports

    @app.errorhandler(LifecycleError)
    @app.errorhandler(ReportError)
    @app.errorhandler(PolicyError)
    @app.errorhandler(ValueError)
    def _bad(e):
        return jsonify(error=str(e)), 400

    def body() -> dict:
        return request.get_json(silent=True) or {}

    web = _WEB_LEGACY if cfg.legacy_console else (
        _WEB_REACT if (_WEB_REACT / "index.html").is_file() else _WEB_LEGACY)
    react = web == _WEB_REACT
    app.config["WEB_ROOT"] = web
    app.config["REACT_CONSOLE"] = react

    # ------------------------------------------------------------------ dashboard
    @app.get("/")
    def index():
        return send_from_directory(web, "index.html")

    @app.get("/favicon.ico")
    def favicon():
        return "", 204

    @app.get("/static/<path:name>")
    def static_files(name):
        root = web
        if react and name.startswith("assets/") and not (web / name).is_file():
            root = _WEB_LEGACY
        return send_from_directory(root, name)

    if react:
        @app.get("/assets/<path:asset_path>")
        def react_assets(asset_path: str):
            target = (web / "assets" / asset_path).resolve()
            if not str(target).startswith(str(web.resolve())) or not target.is_file():
                from flask import abort
                abort(404)
            return send_from_directory(web / "assets", asset_path)

        @app.get("/<path:spa_path>")
        def spa_shell(spa_path: str):
            if spa_path.startswith("api/") or spa_path == "favicon.ico":
                from flask import abort
                abort(404)
            if spa_path.startswith("assets/"):
                from flask import abort
                abort(404)
            static = (web / spa_path).resolve()
            if str(static).startswith(str(web.resolve())) and static.is_file():
                return send_from_directory(web, spa_path)
            return send_from_directory(web, "index.html")

    # ------------------------------------------------------------------ identity
    @app.post("/api/auth/recovery-codes")
    @auth(step_up=True)
    def auth_recovery_codes():
        need_accounts()
        return jsonify(recovery_codes=accounts.regenerate_recovery(bearer()))

    # ------------------------------------------------------------------ user administration (admin, step-up)
    @app.get("/api/admin/users")
    @auth("user.manage")
    def users_list():
        need_accounts()
        return jsonify(users=accounts.list_users())

    @app.post("/api/admin/users")
    @auth("user.manage", step_up=True)
    def users_create():
        need_accounts()
        b = body()
        pw = accounts.create_user(b.get("username", ""), b.get("roles") or [], b.get("channels") or [],
                                  g.principal.username)
        return jsonify(username=b.get("username", "").strip().lower(), temporary_password=pw,
                       note="share out-of-band; the user must change it and enroll MFA at first sign-in"), 201

    @app.post("/api/admin/users/<username>/<action>")
    @auth("user.manage", step_up=True)
    def users_action(username, action):
        need_accounts()
        if username.lower() == g.principal.username.lower() and action in ("disable", "reset-mfa"):
            raise ValueError("you cannot disable or reset MFA on your own account")
        who = g.principal.username
        if action == "reset-mfa":
            accounts.admin_reset_mfa(username, who)
        elif action == "unlock":
            accounts.admin_unlock(username, who)
        elif action in ("disable", "enable"):
            accounts.admin_set_disabled(username, action == "disable", who)
        elif action == "reset-password":
            return jsonify(temporary_password=accounts.admin_reset_password(username, who))
        else:
            raise ValueError("unknown action")
        return jsonify(status="ok")

    # PCI DSS 7.2.4: periodic access review (status for the Users tab + record a completed review)
    @app.get("/api/admin/access-review")
    @auth("user.manage")
    def access_review_status():
        need_accounts()
        return jsonify(accounts.access_review_status())

    @app.post("/api/admin/access-review")
    @auth("user.manage", step_up=True)
    def access_review_record():
        need_accounts()
        return jsonify(accounts.record_access_review(g.principal.username, str(body().get("note", ""))))

    @app.get("/api/directory")
    @auth("user.manage")
    def directory_file():
        """Users/groups loaded from a JSON/SCIM file. Not live directory sync."""
        return jsonify(svc.identity.to_api())

    @app.post("/api/directory/apply")
    @auth("user.manage", step_up=True)
    def directory_apply():
        """Copy mapped DLP roles onto matching existing console accounts. File source only."""
        need_accounts()
        return jsonify(apply_to_accounts(svc.identity, accounts, g.principal.username,
                                         str(body().get("reason", ""))))

    @app.post("/api/admin/maintenance")
    @auth("user.manage", step_up=True)
    def maintenance():
        out = run_maintenance(store, accounts, svc)
        store.audit(g.principal.username, "maintenance.run", None, **{k: len(v) if isinstance(v, list) else v
                                                                       for k, v in out.items()})
        return jsonify(out)

    @app.get("/api/me")
    @auth()
    def me():
        p = g.principal
        return jsonify(username=p.username, roles=p.roles, channels=p.channels or [c.value for c in Channel],
                       permissions=sorted(p.perms), simulated_enforcement=False, scope_enforcement=True, dev_mode=dev,
                       auth_method=p.auth_method, mfa=p.auth_method in ("local-mfa", "sso"),
                       step_up_seconds=cfg.step_up_seconds)

    # ------------------------------------------------------------------ incidents
    @app.get("/api/incidents")
    @auth("incident.read")
    def incidents():
        a = request.args
        chans = [c for c in a.get("channel", "").split(",") if c] or None
        allowed = g.principal.channels or None
        et = [x for x in (a.get("event_type") or "").split(",") if x] or None
        res = store.list_incidents(chans, a.get("severity") or None, a.get("status") or None,
                                   a.get("assignee") or None, a.get("q") or None, allowed,
                                   int(a["cursor"]) if a.get("cursor") else None, int(a.get("limit", 50)),
                                   a.get("outcome") or None, et)
        return jsonify(res)

    @app.get("/api/incidents/<iid>")
    @auth("incident.read")
    def incident(iid):
        inc = store.get(iid)
        if not visible(inc):
            return deny(404, "not found")       # 404, not 403: don't reveal existence across channel scopes
        return jsonify(inc)

    @app.post("/api/incidents/<iid>/assign")
    @auth("incident.update")
    def assign(iid):
        if not visible(store.get(iid)):
            return deny(404, "not found")
        who = body().get("assignee", "")
        store.update(iid, assignee=who)
        store.audit(g.principal.username, "incident.assign", iid, assignee=who)
        return jsonify(store.get(iid))

    @app.post("/api/incidents/<iid>/status")
    @auth("incident.update")
    def status(iid):
        if not visible(store.get(iid)):
            return deny(404, "not found")
        b = body()
        if b.get("status") not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        if b["status"] in ("resolved", "false_positive", "accepted_risk") and not b.get("resolution"):
            raise ValueError("a resolution note is required to close an incident")
        store.update(iid, status=b["status"], resolution=b.get("resolution"))
        store.audit(g.principal.username, "incident.status", iid, status=b["status"], resolution=b.get("resolution"))
        return jsonify(store.get(iid))

    @app.post("/api/incidents/<iid>/checklist")
    @auth("incident.update")
    def checklist(iid):
        if not visible(store.get(iid)):
            return deny(404, "not found")
        b = body()
        store.set_checklist(iid, int(b.get("index", -1)), bool(b.get("done")), b.get("note"), g.principal.username)
        return jsonify(store.get(iid))

    @app.post("/api/incidents/<iid>/ticket")
    @auth("response.ticket", step_up=True)
    def incident_ticket(iid):
        if not visible(store.get(iid)):
            return deny(404, "not found")
        if not tickets.enabled:
            return jsonify(error="ticket adapter not configured (set DLP_TICKET_* / DLP_JIRA_* / DLP_SERVICENOW_*)"), 503
        b = body()
        reason = str(b.get("reason") or "").strip()
        if len(reason) < 10:
            raise ValueError("reason / ticket reference required (at least 10 characters)")
        inc = store.get(iid)
        result = tickets.create(inc, g.principal.username)
        store.audit(g.principal.username, "response.ticket", iid, adapter=tickets.mode, result=result)
        out = store.get(iid)
        out["ticket_response"] = result
        return jsonify(out)

    @app.post("/api/incidents/<iid>/comments")
    @auth("incident.update")
    def comment(iid):
        if not visible(store.get(iid)):
            return deny(404, "not found")
        text = (body().get("body") or "").strip()
        if not text:
            raise ValueError("comment body required")
        store.comment(iid, g.principal.username, text[:4000])
        store.audit(g.principal.username, "incident.comment", iid)
        return jsonify(store.get(iid))

    @app.post("/api/incidents/<iid>/reveal")
    @auth("evidence.reveal", step_up=True)
    def reveal(iid):
        if not visible(store.get(iid)):
            return deny(404, "not found")
        reason = (body().get("reason") or "").strip()
        if len(reason) < 10:
            raise ValueError("a justification of at least 10 characters is required to reveal evidence")
        ev = store.reveal(iid)
        store.audit(g.principal.username, "evidence.reveal", iid, reason=reason)
        return jsonify(evidence=ev)

    @app.post("/api/incidents/<iid>/screenshot")
    @auth("evidence.reveal", step_up=True)
    def incident_screenshot(iid):
        if not visible(store.get(iid)):
            return deny(404, "not found")
        reason = (body().get("reason") or "").strip()
        if len(reason) < 10:
            raise ValueError("a justification of at least 10 characters is required to reveal a violation screenshot")
        shot = store.reveal_screenshot(iid)
        store.audit(g.principal.username, "evidence.screenshot_reveal", iid, reason=reason, found=shot is not None)
        if shot is None:
            return deny(404, "no violation screenshot (disabled for this incident, or expired)")
        return jsonify(screenshot=shot, info=store.screenshot_info(iid))

    @app.post("/api/incidents/<iid>/content")
    @auth("evidence.content", step_up=True)
    def incident_content(iid):
        if not visible(store.get(iid)):
            return deny(404, "not found")
        reason = (body().get("reason") or "").strip()
        if len(reason) < 10:
            raise ValueError("a justification of at least 10 characters is required to view captured content")
        parts = store.read_content(iid)
        store.audit(g.principal.username, "evidence.content_view", iid, reason=reason, found=parts is not None)
        if parts is None:
            return deny(404, "no captured content (capture disabled for this incident, or expired)")
        return jsonify(parts=parts, info=store.content_info(iid))

    @app.get("/api/detectors/builtin")
    @auth("policy.read")
    def builtin_detectors():
        from .detectors import BUILTIN, DATA_CLASS

        conf = {
            "credit_card": "high", "track_data": "high", "card_verification": "high", "pin_data": "high",
            "my_mykad": "high", "us_ssn": "high", "pk_cnic": "high", "credentials": "medium",
            "crypto_wallet": "medium", "customer_records": "medium",
        }
        items = [
            {"name": name, "type": DATA_CLASS.get(name, "general"), "confidence": conf.get(name, "medium"), "enabled": True}
            for name in sorted(BUILTIN)
        ]
        return jsonify(items=items)

    @app.get("/api/search/policy")
    @auth("incident.read")
    def search_policy():
        pol, _ = svc.policy_service.current()
        return jsonify(enabled=bool((pol.search or {}).get("enabled") if pol else False))

    @app.get("/api/search")
    @auth("evidence.reveal")
    def investigator_search():
        pol, _ = svc.policy_service.current()
        if not (pol.search or {}).get("enabled"):
            return deny(403, "search disabled in active policy (set search.enabled in policy)")
        q = (request.args.get("q") or "").strip()
        if len(q) < 2:
            raise ValueError("query q must be at least 2 characters")
        hits = store.search_shadow_copies(q, channels=g.principal.channels or None)
        store.audit(g.principal.username, "evidence.search", None, query=q, hits=len(hits))
        return jsonify(query=q, hits=hits)

    @app.get("/api/stats")
    @auth("incident.read")
    def stats():
        return jsonify(store.stats(g.principal.channels or None))

    @app.get("/api/overview")
    @auth("incident.read")
    def overview():
        """Home page: incident trend and backlog, plus agents, PCI DSS, integrations and security events for roles
        that may see them (each part only with its own permission)."""
        p = g.principal
        out = store.overview(p.channels or None)
        if p.can("agent.manage"):
            out["agents"] = agent_summary(agents.list())
        if p.can("compliance.read"):
            r = compliance_reports_for(p.channels)["pci"]
            out["pci"] = {
                "summary": r["summary"],
                "pass_rate_pct": r["pass_rate_pct"],
                "controls": len(r["controls"]),
            }
        if p.can("connector.manage"):
            out["integrations"] = notify.status() if notify.enabled else None
        if p.can("audit.read"):
            since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)).isoformat(timespec="seconds")
            ev = [e for e in store.audit_entries(500) if str(e["ts"]) >= since
                  and e["action"] in ("access.denied", "agent.tamper", "auth.login_failed", "evidence.reveal",
                                      "evidence.content_view", "policy.activate", "policy.pilot_start")]
            out["security_24h"] = {"total": len(ev), "by_action": {a: sum(1 for e in ev if e["action"] == a)
                                                                   for a in sorted({e["action"] for e in ev})}}
        return jsonify(out)

    @app.get("/api/overview/risk")
    @auth("incident.read")
    def overview_risk():
        a = request.args
        days = min(90, max(7, int(a.get("days", 90))))
        ins = OverviewInsights(
            OverviewContext(store=store, accounts=accounts, svc=svc, agents=agents, pci=pci, settings=cfg,
                          notifier=notify, compliance_reports=compliance_reports_for))
        return jsonify(ins.risk_payload(g.principal, days))

    @app.get("/api/overview/compliance-rate")
    @auth("compliance.read")
    def overview_compliance_rate():
        a = request.args
        days = min(90, max(7, int(a.get("days", 90))))
        ins = OverviewInsights(
            OverviewContext(store=store, accounts=accounts, svc=svc, agents=agents, pci=pci, settings=cfg,
                          notifier=notify, compliance_reports=compliance_reports_for))
        return jsonify(ins.compliance_payload(g.principal, days))

    @app.get("/api/overview/kpis")
    @auth("incident.read")
    def overview_kpis():
        days = request.args.get("days", "30")
        try:
            days_i = int(days)
        except ValueError:
            return jsonify(error="invalid days"), 400
        ins = OverviewInsights(
            OverviewContext(store=store, accounts=accounts, svc=svc, agents=agents, pci=pci, settings=cfg,
                          notifier=notify, compliance_reports=compliance_reports_for))
        return jsonify(ins.kpis_payload(g.principal, days_i))

    @app.get("/api/ueba/user/<path:username>")
    @auth("incident.read")
    def ueba_user_profile(username: str):
        from . import ueba

        ident = svc.identity.as_policy_directory() if svc.identity else {}
        return jsonify(ueba.user_profile(store.db, username, ident, g.principal.channels or None))

    @app.get("/api/identities")
    @auth("incident.read")
    def identities_directory():
        from . import ueba

        ident = svc.identity.as_policy_directory() if svc.identity else {}
        items = ueba.monitored_identities(store.db, ident, g.principal.channels or None)
        return jsonify(items=items, source="incidents")

    def coverage_chips() -> dict:
        """First-class Health chips: fail-open misses, unsigned builds, policy-stale, USB post-write."""
        from .connectors.endpoint import CONTENT_EVENTS
        fail_types = {"inspection_missed", "host_timeout", "fail_open"}
        reported = bool(fail_types & CONTENT_EVENTS)
        miss_n = 0
        if reported:
            rows = store.db.execute(
                f"SELECT COUNT(*) AS n FROM incidents WHERE event_type IN ({','.join('?' * len(fail_types))})",
                list(fail_types))
            miss_n = int(rows[0]["n"]) if rows else 0
        fleet = agents.list()
        act = [a for a in fleet if a.get("status") == "active"]
        return {
            "fail_open_misses": {
                "reported": reported, "count": miss_n,
                "note": ("Browser (15 s) and clipguard (10 s) fail-open misses are not yet posted to the "
                         "server. This chip lights up when that inbox event lands.") if not reported else
                f"{miss_n} inspection miss(es) reported by the endpoint.",
            },
            "unsigned_binaries": {
                "warning": True, "per_agent": False,
                "note": "Agent and clipguard builds are unsigned. Heartbeats do not carry Authenticode "
                        "status, so this is a fleet-level warning (FEATURE-MATRIX blocked item 1: code-signing "
                        "certificate). WDAC DefaultWindows would block the executables.",
            },
            "policy_stale_agents": sum(1 for a in act if a.get("policy_stale")),
            "heartbeat_stale_agents": agent_summary(fleet)["stale"],
            "usb": {
                "enforcement": "removed_after_write",
                "note": "USB copies reach the stick first; the agent removes them afterwards. Pre-write "
                        "block needs a Microsoft-signed minifilter (blocked).",
            },
        }

    @app.post("/api/incidents/bulk")
    @auth("incident.update")
    def incidents_bulk():
        """Assign or change the status of up to 200 incidents at once; each one is checked and audited as if it
        were changed on its own, plus one summary audit entry."""
        b = body()
        ids = [str(x) for x in (b.get("ids") or [])][:200]
        action = b.get("action")
        if not ids or action not in ("assign", "status"):
            raise ValueError("give ids (1-200) and action assign|status")
        if action == "status":
            if b.get("status") not in STATUSES:
                raise ValueError(f"status must be one of {STATUSES}")
            if b["status"] in ("resolved", "false_positive", "accepted_risk") and not b.get("resolution"):
                raise ValueError("a resolution note is required to close incidents")
        done, skipped = [], []
        for iid in ids:
            if not visible(store.get(iid)):
                skipped.append(iid)
                continue
            if action == "assign":
                store.update(iid, assignee=b.get("assignee", ""))
                store.audit(p_name(), "incident.assign", iid, assignee=b.get("assignee", ""), bulk=True)
            else:
                store.update(iid, status=b["status"], resolution=b.get("resolution"))
                store.audit(p_name(), "incident.status", iid, status=b["status"], resolution=b.get("resolution"),
                            bulk=True)
            done.append(iid)
        store.audit(p_name(), "incident.bulk", None, bulk_action=action, changed=len(done), skipped=len(skipped))
        return jsonify(changed=done, skipped=skipped)

    def p_name() -> str:
        return g.principal.username

    # ------------------------------------------------------------------ health / coverage
    @app.get("/api/health")
    @auth("incident.read")
    def health():
        h = svc.health()
        h["database"] = {"dialect": db.dialect, "driver": db.driver}
        h["integrations"] = notify.status() if notify.enabled else None
        h["audit_forward"] = audit_fwd.status()
        h["siem_forward"] = siem_fwd.status()
        h["coverage"] = coverage_chips()
        ag_sum = agent_summary(agents.list())
        deg_pct = float(os.environ.get("DLP_HEALTH_STALE_DEGRADED_PCT", "10"))
        unavail_pct = float(os.environ.get("DLP_HEALTH_STALE_UNAVAILABLE_PCT", "50"))
        for c in h.get("connectors") or []:
            if c.get("connector") == "endpoint-agent":
                act = int(ag_sum.get("active") or 0)
                stale = int(ag_sum.get("stale") or 0)
                fresh = max(act - stale, 0)
                ratio = (100.0 * stale / act) if act else 0.0
                c["degraded"] = act > 0 and ratio >= deg_pct
                c["available"] = act > 0 and ratio < unavail_pct
                if ratio >= unavail_pct:
                    c["detail"] = f"unavailable: {stale}/{act} agents stale ({ratio:.0f}%)"
                elif ratio >= deg_pct:
                    c["detail"] = f"degraded: {fresh}/{act} fresh ({stale} stale, {ratio:.0f}%)"
                else:
                    c["detail"] = f"{fresh}/{act} agents heartbeat-fresh ({stale} stale)"
        return jsonify(h)

    @app.get("/api/admin/siem/presets")
    @auth("integrations.manage")
    def siem_presets():
        from .siem.presets import load_presets
        return jsonify(load_presets())

    @app.get("/api/admin/siem/destinations")
    @auth("integrations.manage")
    def siem_destinations_list():
        from .siem import config_store

        live = {d["id"]: d for d in (siem_fwd.status().get("destinations") or [])}
        items = config_store.list_destinations(db)
        for row in items:
            st = live.get(row["id"]) or {}
            row["healthy"] = st.get("healthy")
            row["queue_depth"] = st.get("queue_depth")
            if st.get("last_error") and not st.get("healthy"):
                row.setdefault("stats", {})
                row["stats"]["last_error"] = st.get("last_error") or row["stats"].get("last_error")
        return jsonify({"items": items})

    @app.post("/api/admin/siem/destinations")
    @auth("integrations.manage", step_up=True)
    def siem_destinations_create():
        from .siem import config_store
        b = body()
        row = config_store.create_destination(db, b["name"], b["config"], preset=b.get("preset"), enabled=b.get("enabled", True))
        store.audit(p_name(), "siem.destination.create", row["id"], name=row["name"], transport=row["config"].get("transport"))
        siem_fwd.reload()
        return jsonify(row), 201

    @app.put("/api/admin/siem/destinations/<dest_id>")
    @auth("integrations.manage", step_up=True)
    def siem_destinations_update(dest_id: str):
        from .siem import config_store
        b = body()
        row = config_store.update_destination(db, dest_id, name=b.get("name"), config=b.get("config"), enabled=b.get("enabled"))
        if not row:
            return jsonify(error="not found"), 404
        store.audit(p_name(), "siem.destination.update", dest_id, name=row["name"])
        siem_fwd.reload()
        return jsonify(row)

    @app.delete("/api/admin/siem/destinations/<dest_id>")
    @auth("integrations.manage", step_up=True)
    def siem_destinations_delete(dest_id: str):
        from .siem import config_store
        if dest_id.startswith("env-"):
            return jsonify(error="environment bootstrap destinations cannot be deleted"), 400
        if not config_store.delete_destination(db, dest_id):
            return jsonify(error="not found"), 404
        store.audit(p_name(), "siem.destination.delete", dest_id)
        siem_fwd.reload()
        return jsonify(status="deleted")

    @app.post("/api/admin/siem/destinations/<dest_id>/test")
    @auth("integrations.manage", step_up=True)
    def siem_destination_test(dest_id: str):
        siem_fwd.send_test(dest_id, actor=p_name())
        store.audit(p_name(), "siem.destination.test", dest_id)
        siem_fwd.flush(5)
        return jsonify(status="queued", destination=dest_id, siem=siem_fwd.status())

    @app.post("/api/admin/integrations/test")
    @auth("connector.manage")
    def integrations_test():
        """Send a clearly marked test incident through every configured integration (SIEM, webhook, e-mail)."""
        if not notify.enabled:
            raise ValueError("no integration is configured (set DLP_SIEM_SYSLOG, DLP_WEBHOOK_URL or DLP_SMTP_HOST)")
        now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        notify.incident({"id": "TEST-0000", "created_at": now, "event_ts": now, "channel": "endpoint",
                         "event_type": "integration_test", "severity": "critical", "user": g.principal.username,
                         "destination": "integration test", "rules": [{"id": "TEST", "name": "Integration test message"}],
                         "desired_action": "alert", "effective_action": "alert", "mode": "monitor", "simulated": True,
                         "outcome": "not_verified", "status": "open", "summary": {"findings": []}})
        store.audit(g.principal.username, "integrations.test", None, **{k: v for k, v in notify.status().items()
                                                                       if k in ("siem", "webhook", "email_recipients")})
        return jsonify(status="queued", integrations=notify.status())

    @app.get("/api/coverage")
    @auth()
    def coverage():
        return jsonify({c.channel.value: {"connector": c.id, **c.capabilities} for c in svc.connectors.values()})

    # ------------------------------------------------------------------ ingest
    @app.post("/api/internal/content-detect")
    @auth("ingest")
    def internal_content_detect():
        from .content_scan import scan_for_service

        b = body() or {}
        text = str(b.get("text") or "")
        ids = scan_for_service(svc, text)
        return jsonify(identifiers=ids)

    @app.post("/api/ingest/<channel>")
    @auth("ingest")
    def ingest(channel):
        ch = Channel(channel)
        if ch == Channel.EMAIL:
            items = body().get("items", [])
            raw = [{"envelope": i["envelope"], "message": base64.b64decode(i["message_b64"])} for i in items]
        else:
            raw = request.get_data(as_text=True)
        dev = getattr(g.principal, "agent", None)
        if dev:
            # an enrolled device may only report endpoint events about itself; the server stamps identity
            if ch != Channel.ENDPOINT:
                return deny(403, "device credentials may only ingest endpoint events")
            recs = []
            for line in raw.splitlines():
                if line.strip():
                    try:
                        r = json.loads(line)
                    except json.JSONDecodeError as ex:
                        return jsonify(error=f"invalid ndjson line: {ex}"), 400
                    r["host"], r["device_group"], r["agent_id"] = dev["host"], dev["device_group"], dev["agent_id"]
                    recs.append(json.dumps(r))
            raw = "\n".join(recs)
        return jsonify(svc.ingest(ch, raw, g.principal))

    # ------------------------------------------------------------------ policy lifecycle
    @app.get("/api/policy/versions")
    @auth("policy.read")
    def versions():
        return jsonify(versions=store.policy_versions(), active=(store.active_policy() or {}).get("version"))

    @app.get("/api/policy/active")
    @auth("incident.read")
    def active_summary():
        pol, stale = svc.policy_service.current()
        if pol is None:
            return jsonify(error="no policy available", stale=True), 503
        raw = yaml.safe_load((store.active_policy() or {}).get("yaml") or "{}")
        refs = list(raw.get("custom_rule_refs") or [])
        return jsonify(version=pol.version, name=pol.name, stale=stale, custom_rule_refs=refs,
                       channels={c.value: vars(s) for c, s in pol.channels.items()},
                       rules=[{"id": r.id, "name": r.name, "severity": r.severity.value, "action": r.action.value,
                               "channels": [c.value for c in r.channels], "enabled": r.enabled,
                               "custom": r.id.startswith("CUST-")}
                              for r in pol.rules],
                       exceptions=[{"id": e.id, "rule": e.rule, "owner": e.owner, "justification": e.justification,
                                    "ticket": e.ticket, "starts": e.starts.isoformat(),
                                    "expires": e.expires.isoformat()} for e in pol.exceptions])

    @app.get("/api/policy/versions/<int:v>")
    @auth("policy.read")
    def version(v):
        row = store.policy_version(v)
        if not row:
            return jsonify(error="not found"), 404
        return jsonify({**row, "latest_test": store.latest_test(v)})

    @app.post("/api/policy/drafts")
    @auth("policy.draft")
    def draft():
        b = body()
        return jsonify(version=svc.submit_draft(b.get("yaml", ""), g.principal, b.get("comment", ""))), 201

    @app.post("/api/policy/versions/<int:v>/test")
    @auth("policy.draft")
    def test(v):
        r = svc.test_version(v, g.principal)
        r.pop("events", None)
        return jsonify(r)

    @app.post("/api/policy/test-sample")
    @auth("policy.draft", step_up=True)
    def test_sample():
        """Classifier preview: paste text or a small synthetic file. Same engine as dry-run. Audited; no incident."""
        b = body()
        data = None
        if b.get("file_b64"):
            try:
                data = base64.b64decode(b["file_b64"], validate=True)
            except Exception as e:  # noqa: BLE001
                raise ValueError("file_b64 is not valid base64") from e
        return jsonify(svc.test_sample(g.principal, str(b.get("reason") or ""), b.get("text"),
                                       b.get("filename"), data))

    @app.post("/api/policy/versions/<int:v>/approve")
    @auth("policy.approve", step_up=True)
    def approve(v):
        svc.approve(v, g.principal, body().get("comment", ""))
        return jsonify(active=v)

    @app.post("/api/policy/versions/<int:v>/pilot")
    @auth("policy.approve", step_up=True)
    def pilot_start(v):
        b = body()
        groups = b.get("groups") or []
        if isinstance(groups, str):
            groups = [x for x in groups.split(",")]
        return jsonify(svc.start_pilot(v, groups, g.principal, str(b.get("reason", ""))))

    @app.post("/api/policy/versions/<int:v>/end-pilot")
    @auth("policy.approve", step_up=True)
    def pilot_end(v):
        svc.end_pilot(v, g.principal, str(body().get("reason", "")))
        return jsonify(status="ended", version=v)

    @app.post("/api/policy/channel-mode")
    @auth("policy.draft")
    def channel_mode():
        b = body()
        if b.get("mode") not in ("monitor", "enforce"):
            raise ValueError("mode must be monitor|enforce")
        v = svc.propose_channel_mode(Channel(b.get("channel")), b["mode"], g.principal, b.get("comment", ""))
        return jsonify(version=v, next="test this version, then a policy_approver (not you) approves it"), 201

    @app.post("/api/policy/rollback")
    @auth("policy.approve", step_up=True)
    def rollback():
        b = body()
        return jsonify(active=svc.rollback(int(b.get("to_version", 0)), g.principal, b.get("reason", "")))

    @app.post("/api/policy/emergency-monitor")
    @auth("policy.approve", step_up=True)
    def emergency():
        return jsonify(active=svc.emergency_monitor(g.principal, body().get("reason", "")))

    @app.get("/api/edm/indexes")
    @auth("policy.read")
    def edm_indexes_list():
        return jsonify(items=edm.list())

    @app.post("/api/edm/indexes/exact")
    @auth("policy.draft", step_up=True)
    def edm_indexes_exact():
        from .edm_store import EdmError
        name = str(request.form.get("name") or "").strip()
        upload = request.files.get("file")
        if upload:
            values = upload.read().decode("utf-8", errors="replace").splitlines()
        else:
            values = str(request.form.get("values") or "").splitlines()
        try:
            return jsonify(edm.create_exact(name, values, g.principal.username)), 201
        except EdmError as e:
            return jsonify(error=str(e)), 400

    @app.post("/api/edm/indexes/document")
    @auth("policy.draft", step_up=True)
    def edm_indexes_document():
        from .edm_store import EdmError
        name = str(request.form.get("name") or "").strip()
        upload = request.files.get("file")
        if not upload:
            return jsonify(error="file required"), 400
        data = upload.read()
        try:
            return jsonify(edm.create_document(name, data, g.principal.username, filename=upload.filename or "")), 201
        except EdmError as e:
            return jsonify(error=str(e)), 400

    @app.get("/api/policy/custom-rules")
    @auth("policy.read")
    def custom_rules_list():
        from . import custom_rules as cr
        return jsonify(items=[cr.row_to_api(r) for r in store.list_custom_rules()])

    @app.get("/api/policy/active/custom-rules")
    @auth("policy.read")
    def policy_custom_rules_state():
        return jsonify(svc.policy_custom_rule_state())

    @app.post("/api/policy/custom-rules")
    @auth("policy.draft")
    def custom_rules_create():
        b = body()
        b.setdefault("enabled", True)
        out = svc.save_custom_rule_catalog(b, g.principal)
        if b.get("attach"):
            out["draft_version"] = svc.attach_custom_rule(out["rule"]["id"], g.principal, b.get("comment", ""))
        return jsonify(out), 201

    @app.put("/api/policy/custom-rules/<rid>")
    @auth("policy.draft")
    def custom_rules_update(rid):
        b = body()
        b["id"] = rid
        return jsonify(svc.save_custom_rule_catalog(b, g.principal))

    @app.delete("/api/policy/custom-rules/<rid>")
    @auth("policy.draft", step_up=True)
    def custom_rules_delete(rid):
        detach = request.args.get("detach_policies") == "1"
        try:
            return jsonify(svc.delete_custom_rule_catalog(rid, g.principal, detach_policies=detach))
        except LifecycleError as e:
            msg = str(e)
            if "referenced by policies" in msg:
                refs = store.custom_rule_policy_references(rid)
                return jsonify(error=msg, policies=refs), 409
            if "no custom rule" in msg:
                return jsonify(error="not found"), 404
            raise

    @app.post("/api/policy/active/custom-rules/attach")
    @auth("policy.draft")
    def custom_rules_attach():
        b = body()
        rid = str(b.get("rule_id") or b.get("id") or "")
        return jsonify(draft_version=svc.attach_custom_rule(rid, g.principal, b.get("comment", "")))

    @app.post("/api/policy/active/custom-rules/detach")
    @auth("policy.draft")
    def custom_rules_detach():
        b = body()
        rid = str(b.get("rule_id") or b.get("id") or "")
        return jsonify(draft_version=svc.detach_custom_rule(rid, g.principal, b.get("comment", "")))

    @app.post("/api/policy/custom-rules/test")
    @auth("policy.draft")
    def custom_rules_test():
        from . import custom_rules as cr
        b = body()
        text = str(b.get("text") or "")
        if not text.strip():
            raise ValueError("text required")
        return jsonify(cr.test_rule(b.get("rule") or b, text))

    # ------------------------------------------------------------------ reports
    def report_params() -> ReportParams:
        a = request.args
        chans = [c for c in a.get("channel", "").split(",") if c] or None
        return ReportParams.build(a.get("from"), a.get("to"), chans, g.principal.channels or None)

    @app.get("/api/reports/summary")
    @auth("report.read")
    def report_summary():
        return jsonify(reports.summary(report_params()))

    def _fname(p: ReportParams, kind: str) -> str:
        last = (p.end - __import__("datetime").timedelta(seconds=1)).date().isoformat()
        return f"dlp-{kind}-{p.start.date().isoformat()}_to_{last}.csv"

    @app.get("/api/reports/summary.csv")
    @auth("report.export")
    def report_summary_csv():
        p = report_params()
        body = reports.summary_csv(reports.summary(p))
        store.audit(g.principal.username, "report.export", "summary.csv", start=p.start.isoformat(),
                    end=p.end.isoformat(), channels=p.channels)
        return Response(body, mimetype="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{_fname(p, "summary")}"'})

    @app.get("/api/reports/incidents.csv")
    @auth("report.export")
    def report_incidents_csv():
        p = report_params()
        store.audit(g.principal.username, "report.export", "incidents.csv", start=p.start.isoformat(),
                    end=p.end.isoformat(), channels=p.channels)
        return Response(stream_with_context(reports.incidents_csv(p)), mimetype="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{_fname(p, "incidents")}"'})

    @app.get("/api/reports/summary.pdf")
    @auth("report.export")
    def report_summary_pdf():
        p = report_params()
        body = reports.summary_pdf(reports.summary(p))
        store.audit(g.principal.username, "report.export", "summary.pdf", start=p.start.isoformat(),
                    end=p.end.isoformat(), channels=p.channels)
        return Response(body, mimetype="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{_fname(p, "summary").replace(".csv", ".pdf")}"'})

    @app.get("/api/compliance/pci.pdf")
    @auth("compliance.read")
    def compliance_pci_pdf():
        body = reports.compliance_pdf("PCI DSS evidence", app.config["PCI"].report())
        return Response(body, mimetype="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="pci-evidence.pdf"'})

    # ------------------------------------------------------------------ audit
    # ------------------------------------------------------------------ endpoint agents (docs/AGENT.md)
    def device_ctx() -> dict | None:
        return getattr(g.principal, "agent", None)

    @app.post("/api/agent/enroll")
    def agent_enroll():
        """Unauthenticated by design: the enrollment token in the body is the credential (one-time/limited)."""
        try:
            return jsonify(agents.enroll(body(), request.remote_addr))
        except ValueError as e:
            return jsonify(error=str(e)), 403

    @app.post("/api/agent/heartbeat")
    @auth("ingest")
    def agent_heartbeat():
        if device_ctx() is None and cfg.agent_require_enrollment and \
                (request.headers.get("User-Agent") or "").startswith("dlp-agent/"):
            return deny(403, "this server requires enrolled agents (per-device credentials)")
        return jsonify(agents.heartbeat(body(), g.principal.username, device_ctx()))

    @app.get("/api/agent/policy")
    @auth("ingest")
    def agent_policy():
        return jsonify(agents.policy_bundle(device_ctx()))

    @app.get("/api/agent-enrollment-tokens")
    @auth("agent.manage")
    def enrollment_tokens():
        return jsonify(items=agents.list_enrollment_tokens())

    @app.post("/api/agent-enrollment-tokens")
    @auth("agent.manage", step_up=True)
    def enrollment_token_create():
        b = body()
        return jsonify(agents.create_enrollment_token(str(b.get("label", "")), b.get("device_group") or None,
                                                      int(b.get("uses", 1)), int(b.get("days", 7)), g.principal.username))

    @app.post("/api/agent-enrollment-tokens/<tid>/revoke")
    @auth("agent.manage", step_up=True)
    def enrollment_token_revoke(tid):
        agents.revoke_enrollment_token(tid, g.principal.username)
        return jsonify(status="revoked")

    @app.post("/api/agents/<aid>/isolate")
    @auth("response.isolate", step_up=True)
    def agent_isolate(aid):
        b = body()
        reason = str(b.get("reason") or "").strip()
        if len(reason) < 10:
            raise ValueError("reason required (at least 10 characters)")
        row = store.db.execute("SELECT agent_id, status FROM agents WHERE agent_id = ?", (aid,))
        if not row or row[0]["status"] != "active":
            return deny(404, "agent not found or not active")
        cmd = agents.queue_isolate(aid, g.principal.username, incident_id=b.get("incident_id"), reason=reason)
        return jsonify(status="queued", command=cmd)

    @app.post("/api/agents/<aid>/unisolate")
    @auth("response.isolate", step_up=True)
    def agent_unisolate(aid):
        b = body()
        reason = str(b.get("reason") or "").strip()
        if len(reason) < 10:
            raise ValueError("reason required (at least 10 characters)")
        row = store.db.execute("SELECT agent_id FROM agents WHERE agent_id = ?", (aid,))
        if not row:
            return deny(404, "agent not found")
        cmd = agents.queue_isolate(aid, g.principal.username, unisolate=True, reason=reason)
        return jsonify(status="queued", command=cmd)

    @app.post("/api/agents/<aid>/revoke")
    @auth("agent.manage", step_up=True)
    def agent_revoke(aid):
        agents.revoke_device(aid, g.principal.username, str(body().get("reason", "")))
        return jsonify(status="revoked")

    @app.post("/api/agent-overrides")
    @auth("agent.approve", step_up=True)
    def agent_override():
        b = body()
        return jsonify(agents.issue_override(str(b.get("user", "")), int(b.get("minutes", 60)), str(b.get("reason", "")),
                                             g.principal.username, b.get("host") or None))

    # ---------------------------------------------------------------- signed agent updates
    @app.get("/api/agent/update")
    @auth("ingest")
    def agent_update():
        dev = device_ctx()
        if not dev:
            return jsonify(error="updates are delivered to enrolled devices only"), 403
        return jsonify(agents.update_for(dev) or {})

    @app.get("/api/agent/update/<int:serial>/<arch>")
    @auth("ingest")
    def agent_update_binary(serial, arch):
        dev = device_ctx()
        if not dev:
            return jsonify(error="updates are delivered to enrolled devices only"), 403
        p = agents.release_binary(serial, arch, dev)
        return send_from_directory(p.parent, p.name, mimetype="application/octet-stream", max_age=0)

    @app.get("/api/agent-releases")
    @auth("agent.manage")
    def agent_releases():
        return jsonify(items=agents.list_releases())

    @app.post("/api/agent-releases/<int:serial>/promote")
    @auth("agent.approve", step_up=True)
    def agent_release_promote(serial):
        return jsonify(agents.promote_release(serial, g.principal.username))

    @app.post("/api/agent-releases/<int:serial>/rollback")
    @auth("agent.approve", step_up=True)
    def agent_release_rollback(serial):
        b = body()
        return jsonify(agents.rollback_release(serial, g.principal.username, str(b.get("ring", "broad")),
                                               str(b.get("notes", ""))))

    @app.post("/api/agents/<aid>/ring")
    @auth("agent.manage", step_up=True)
    def agent_ring(aid):
        agents.set_ring(aid, str(body().get("ring", "")), g.principal.username)
        return jsonify(status="ok")

    @app.post("/api/agent/outcome")
    @auth("ingest")
    def agent_outcome():
        """The enforcement point reports what actually happened to the transfer (store.OUTCOMES)."""
        b = body()
        inc = store.get(str(b.get("incident", "")))
        if not inc or inc["channel"] != "endpoint":
            return deny(404, "not found")
        host = (device_ctx() or {}).get("host")        # set for per-device credentials (enrollment)
        if host and str((inc["summary"] or {}).get("host", "")).upper() != host.upper():
            return deny(403, "incident belongs to another device")
        just = b.get("justification")
        just_s = str(just).strip() if just else None
        return jsonify(store.set_outcome(inc["id"], str(b.get("outcome", "")), b.get("detail"), g.principal.username,
                                         just_s or None))

    @app.get("/api/agents")
    @auth("agent.manage")
    def agent_list():
        agents.check_stale()
        items = agents.list()
        enriched = []
        from . import agent_silence

        for a in items:
            ep = agent_silence.episode_open(store.db, a["agent_id"])
            if ep:
                a = {**a, "silence_episode": ep}
            enriched.append(a)
        return jsonify(items=enriched, summary=agent_summary(items))

    @app.get("/api/agents/<aid>/silence")
    @auth("agent.manage")
    def agent_silence_get(aid: str):
        from . import agent_silence

        ep = agent_silence.episode_open(store.db, aid)
        if not ep:
            return jsonify(episode=None)
        return jsonify(episode=ep, documented=agent_silence.episode_is_documented(ep))

    @app.post("/api/agents/<aid>/silence/respond")
    @auth("agent.manage", step_up=True)
    def agent_silence_respond(aid: str):
        from . import agent_silence

        b = body()
        disposition = str(b.get("disposition", "")).strip()
        note = str(b.get("note", "")).strip()
        owner = str(b.get("owner", "")).strip() or None
        review_until = str(b.get("review_until", "")).strip() or None
        ep = agent_silence.episode_open(store.db, aid)
        if not ep:
            rows = store.db.execute(
                "SELECT host, last_seen FROM agents WHERE agent_id = ? AND status = 'active'",
                (aid,),
            )
            if not rows:
                raise ValueError("no such active agent")
            ep = agent_silence.open_episode(
                store.db, aid, rows[0]["host"], silent_since=str(rows[0]["last_seen"]),
            )
        try:
            ep = agent_silence.document_episode(
                store.db,
                ep["id"],
                disposition,
                g.principal.username,
                note,
                owner=owner,
                review_until=review_until,
                store=store,
            )
        except ValueError as ex:
            return jsonify(error=str(ex)), 400
        agents.check_stale()
        return jsonify(episode=ep)

    @app.post("/api/agents/<aid>/requests")
    @auth("agent.manage", step_up=True)
    def agent_request(aid):
        b = body()
        return jsonify(agents.request(aid, str(b.get("action", "")), str(b.get("reason", "")), g.principal.username))

    @app.post("/api/agent-requests/<rid>/decision")
    @auth("agent.approve", step_up=True)
    def agent_decision(rid):
        return jsonify(agents.decide(rid, g.principal.username, bool(body().get("approve"))))

    @app.get("/api/media-sanitization")
    @auth("compliance.read")
    def media_sanitization_list():
        from .media_sanitization import list_records

        return jsonify(items=list_records(store.db))

    @app.post("/api/media-sanitization")
    @auth("compliance.manage", step_up=True)
    def media_sanitization_create():
        from .media_sanitization import create_record

        b = body() or {}
        cert_b64 = b.get("certificate_b64")
        cert_sha = b.get("certificate_sha256")
        if cert_b64 and not cert_sha:
            import hashlib

            cert_sha = hashlib.sha256(__import__("base64").b64decode(cert_b64)).hexdigest()
        rec = create_record(
            store.db,
            asset_tag=str(b.get("asset_tag") or ""),
            method=str(b.get("method") or ""),
            sanitized_at=str(b.get("sanitized_at") or utcnow()),
            operator=str(b.get("operator") or g.principal.username),
            verifier=str(b.get("verifier") or ""),
            actor=g.principal.username,
            certificate_sha256=cert_sha,
            demo=bool(b.get("demo")),
            notes=str(b.get("notes") or ""),
            store=store,
        )
        return jsonify(rec)

    @app.put("/api/media-sanitization/<rid>")
    @auth("compliance.manage", step_up=True)
    def media_sanitization_update(rid: str):
        from .media_sanitization import update_record

        b = body() or {}
        rec = update_record(store.db, rid, actor=g.principal.username, store=store, **{
            k: b[k] for k in ("asset_tag", "method", "sanitized_at", "operator", "verifier", "certificate_sha256", "notes")
            if k in b
        })
        return jsonify(rec)

    @app.get("/api/compliance/pci")
    @auth("compliance.read")
    def compliance_pci():
        return jsonify(compliance_reports_for(g.principal.channels)["pci"])

    @app.get("/api/compliance/rmit")
    @auth("compliance.read")
    def compliance_rmit():
        return jsonify(compliance_reports_for(g.principal.channels)["rmit"])

    @app.get("/api/compliance/pdpa")
    @auth("compliance.read")
    def compliance_pdpa():
        return jsonify(compliance_reports_for(g.principal.channels)["pdpa"])

    @app.get("/api/compliance/pdpa.csv")
    @auth("compliance.read")
    def compliance_pdpa_csv():
        if not g.principal.can("report.export"):
            return deny(403, "missing permission report.export", "report.export")
        evidence = compliance_reports_for(g.principal.channels)["pdpa"]
        store.audit(g.principal.username, "report.export", "pdpa-evidence.csv")
        return Response(pdpa.to_csv(evidence), mimetype="text/csv", headers={
            "Content-Disposition": f'attachment; filename="pdpa-evidence-{evidence["generated_at"][:10]}.csv"'})

    @app.get("/api/compliance/rmit.csv")
    @auth("compliance.read")
    def compliance_rmit_csv():
        if not g.principal.can("report.export"):
            return deny(403, "missing permission report.export", "report.export")
        evidence = compliance_reports_for(g.principal.channels)["rmit"]
        store.audit(g.principal.username, "report.export", "bnm-rmit-evidence.csv")
        return Response(rmit.to_csv(evidence), mimetype="text/csv", headers={
            "Content-Disposition": f'attachment; filename="bnm-rmit-evidence-{evidence["generated_at"][:10]}.csv"'})

    @app.get("/api/compliance/pci.csv")
    @auth("compliance.read")
    def compliance_pci_csv():
        if not g.principal.can("report.export"):
            return deny(403, "missing permission report.export", "report.export")
        rep = compliance_reports_for(g.principal.channels)["pci"]
        store.audit(g.principal.username, "report.export", "pci-evidence.csv")
        return Response(pci.to_csv(rep), mimetype="text/csv", headers={
            "Content-Disposition": f'attachment; filename="pci-dss-4.0.1-evidence-{rep["generated_at"][:10]}.csv"'})

    @app.get("/api/audit")
    @auth("audit.read")
    def audit():
        a = request.args
        # PCI DSS 10.2.1.3: access to audit logs is itself logged
        store.audit(g.principal.username, "audit.read", "/api/audit", action_filter=a.get("action"),
                    cursor=a.get("cursor"))
        return jsonify(entries=store.audit_entries(int(a.get("limit", 200)),
                                                   int(a["cursor"]) if a.get("cursor") else None,
                                                   a.get("action") or None))

    @app.get("/api/audit/verify")
    @auth("audit.read")
    def verify():
        ok, bad, n = store.verify_audit_chain()
        return jsonify(ok=ok, first_bad_seq=bad, checked=n)

    @app.get("/api/audit/export.json")
    @auth("audit.read")
    def audit_export():
        """Tamper-evident audit export for SIEM / compliance packs (metadata only)."""
        from . import uam as uam_mod
        limit = min(int(request.args.get("limit", 500)), 5000)
        entries = store.audit_entries(limit, None, request.args.get("action") or None)
        store.audit(g.principal.username, "audit.export", "/api/audit/export.json", limit=limit)
        return jsonify({"generated_at": utcnow(), "count": len(entries), "entries": entries,
                        "uam_event_labels": uam_mod.UAM_EVENT_LABELS})

    @app.get("/api/meta/uam-events")
    @auth("incident.read")
    def uam_events():
        from . import uam as uam_mod
        return jsonify(labels=uam_mod.UAM_EVENT_LABELS)

    @app.post("/api/casb/scan")
    @auth("compliance.read")
    def casb_scan():
        from pathlib import Path
        from .casb_scan import scan_simulated

        pol, _ = svc.policy_service.current()
        fixtures = Path(svc.fixtures_dir)
        body_out = scan_simulated(fixtures, pol)
        store.audit(g.principal.username, "casb.scan", None, mode=body_out["mode"], count=body_out["count"])
        return jsonify(body_out)

    # ------------------------------------------------------------------ admin / simulation controls
    @app.post("/api/admin/connectors/<channel>")
    @auth("connector.manage")
    def set_conn(channel):
        b = body()
        if b.get("available") and not dev and not (b.get("cause") and b.get("remediation")):
            raise ValueError("record the cause and the remediation when restoring a control (PCI DSS 10.7.3)")
        return jsonify(svc.set_connector_available(Channel(channel), bool(b.get("available")), g.principal,
                                                   b.get("reason", ""), b.get("cause"), b.get("remediation")))

    @app.post("/api/admin/policy-store")
    @auth("connector.manage")
    def set_policy_store():
        svc.set_policy_store_available(bool(body().get("available")), g.principal)
        return jsonify(svc.health()["policy_service"])

    @app.post("/api/admin/retention/purge")
    @auth("retention.purge", step_up=True)
    def purge():
        ids = store.purge_expired()
        store.audit(g.principal.username, "retention.purge", None, purged=len(ids))
        return jsonify(purged=ids)

    # ------------------------------------------------------------------ dev helpers (loopback + dev mode only)
    def dev_only():
        return dev and request.remote_addr in ("127.0.0.1", "::1")

    @app.get("/api/dev/users")
    def dev_users():
        if not dev_only():
            return jsonify(error="not found"), 404
        tok = data_dir / "dev_tokens.json"
        data = json.loads(tok.read_text()) if tok.exists() else {}
        return jsonify({k: v for k, v in data.items() if not k.startswith("_")})

    @app.post("/api/dev/load-fixtures")
    @auth("connector.manage")
    def load_fixtures():
        if not dev_only():
            return jsonify(error="not found"), 404
        from .dev_seed import (
            backfill_shadow_copies,
            seed_compliance_fixup,
            seed_demo_agents,
            seed_demo_edm,
            seed_demo_policy,
            seed_demo_resolutions,
        )
        from .fixture_rebase import align_incident_created_at, rebase_corpus
        from .fixtures import load_corpus

        b = body() or {}
        rebase = b.get("rebase_timestamps")
        if rebase is None:
            rebase = os.environ.get("DLP_FIXTURE_REBASE", "1") != "0"

        corpus = load_corpus(svc.fixtures_dir)
        if rebase:
            corpus = rebase_corpus(corpus)
        out = {}
        for ch, raw in corpus:
            r = svc.ingest(ch, raw, SYSTEM)
            out[ch.value] = {k: r.get(k) for k in ("status", "events", "incidents", "duplicates", "allowed",
                                                   "buffered")}
        demo_edm_bundle = None
        try:
            demo_edm_bundle = seed_demo_edm(edm, g.principal.username)
            out["demo_edm"] = demo_edm_bundle
        except Exception as ex:  # noqa: BLE001
            out["demo_edm_error"] = str(ex)
        if rebase:
            out["aligned_created_at"] = align_incident_created_at(store)
            try:
                out["demo_policy"] = seed_demo_policy(svc, store, edm_bundle=demo_edm_bundle)
            except Exception as ex:  # noqa: BLE001
                out["demo_policy_error"] = str(ex)
            out["shadow_backfill"] = backfill_shadow_copies(store)
        out["demo_resolutions"] = seed_demo_resolutions(store)
        out["demo_agents"] = seed_demo_agents(agents)
        hb = app.config.get("DEMO_HEARTBEAT")
        if hb is not None:
            out["demo_heartbeat"] = hb.tick()
        agents.check_stale()
        if hb is not None:
            hb.tick()
            agents.check_stale()
        if b.get("compliance_demo", True):
            out["compliance_fixup"] = seed_compliance_fixup(store, app.config.get("ACCOUNTS"))
            from .dev_seed import (
                seed_demo_agent_silence_playbook,
                seed_demo_frank_ueba_warmup,
                seed_demo_media_sanitization,
                seed_demo_siem_forwarding,
            )

            out["agent_silence_demo"] = seed_demo_agent_silence_playbook(store, agents)
            out["media_sanitization_demo"] = seed_demo_media_sanitization(store)
            out["ueba_frank_warmup"] = seed_demo_frank_ueba_warmup(store)
            out["siem_compliance_demo"] = seed_demo_siem_forwarding(db, data_dir, siem_fwd)
            store.audit("system", "dev.compliance_demo", None, audit_forward=True)
            siem_fwd.flush(5.0)
        inc_by_ch = {k: v.get("incidents") for k, v in out.items() if isinstance(v, dict) and "incidents" in v}
        store.audit(g.principal.username, "dev.load_fixtures", None, channels=inc_by_ch,
                    demo_agents=out.get("demo_agents"), demo_edm=out.get("demo_edm"))
        return jsonify(out)

    return app
