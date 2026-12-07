"""Operational commands for containers / Kubernetes Jobs. Configuration from the environment (dlp/config.py).

  python -m dlp.cli migrate            create/upgrade schema and seed the bootstrap policy (idempotent, locked)
  python -m dlp.cli purge              delete incidents past retention (schedule daily: k8s CronJob)
  python -m dlp.cli maintenance        PCI housekeeping: disable accounts inactive 90 days (8.2.6), crypto-shred
                                       full-PAN evidence past pan_evidence_days (3.2.1) - schedule daily
  python -m dlp.cli pci-report         print the PCI DSS v4.0.1 control status as JSON (exit 1 if any FAIL)
  python -m dlp.cli verify-audit       verify the audit hash chain (exit 1 on tampering)
  python -m dlp.cli rotate-evidence    re-encrypt evidence with the first key in DLP_EVIDENCE_KEYS
  python -m dlp.cli replay CHANNEL     drain the durable ingest buffer for a channel
  python -m dlp.cli gen-key            print a new Fernet key (store it in your secret manager)
  python -m dlp.cli gen-agent-key      print a new Ed25519 key for agent uninstall codes (DLP_AGENT_SIGNING_KEY)
  python -m dlp.cli agent-release VERSION --x86 FILE --x64 FILE [--arm64 FILE] [--clipguard-x86 FILE --clipguard-x64 FILE]
                                       [--ring pilot|broad] [--notes TEXT]
                                       publish a signed agent update (pilot ring by default; promote and
                                       roll back from the console Agents tab)
  python -m dlp.cli icap-server [--host H] [--port 1344]
                                       ICAP REQMOD/RESPMOD service for a web proxy (monitor only unless DLP_ICAP_ENFORCE=1)
  python -m dlp.cli icap-lab [--serve] mock-proxy lab: synthetic PAN/PCI over REQMOD + RESPMOD (always monitor-only)
                                       docker compose -f docker/icap-lab.yml up --abort-on-container-exit
  python -m dlp.cli graph-collect      one Microsoft Graph collection pass (OneDrive/SharePoint, Sent Items)
  python -m dlp.cli hash-token TOKEN   print the SHA-256 for a static/service-account token (users.yaml)
  python -m dlp.cli load-directory [--json FILE] [--scim FILE] [--apply]
                                       print users/groups from a JSON dump and optional SCIM dump
                                       (file loader, not live IdP sync). --apply copies mapped DLP
                                       roles onto existing console accounts (reason required)
  python -m dlp.cli create-user NAME ROLE[,ROLE] [CHANNEL,...]
                                       create a console user; prints a one-time temporary password
                                       (first admin: python -m dlp.cli create-user alice@corp admin,user_admin)
  python -m dlp.cli reset-mfa NAME     remove a user's authenticator (re-enrolment at next sign-in)
  python -m dlp.cli reset-password NAME / unlock NAME / disable NAME / enable NAME
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _service():
    from .config import Settings
    from .db import Database
    from .service import DlpService
    from .store import Store, load_key
    cfg = Settings.from_env()
    url = cfg.database_url or f"sqlite:///{cfg.data_dir / 'dlp.sqlite3'}"
    store = Store(Database(url), cfg.evidence_keys or [load_key(cfg.data_dir)])
    svc = DlpService(store, ROOT / "policies", ROOT / "fixtures")
    return svc, store


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cmd = argv[0] if argv else "help"
    if cmd == "gen-key":
        from cryptography.fernet import Fernet
        print(Fernet.generate_key().decode())
        return 0
    if cmd == "gen-agent-key":
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from .agents import b64u, public_key_b64
        k = Ed25519PrivateKey.generate()
        print("DLP_AGENT_SIGNING_KEY=" + b64u(k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                               serialization.NoEncryption())))
        print("# public key the agents pin at install: " + public_key_b64(k))
        return 0
    if cmd == "agent-release":
        import argparse
        from .agents import AgentService
        from .config import Settings
        ap = argparse.ArgumentParser(prog="dlp.cli agent-release")
        ap.add_argument("version")
        ap.add_argument("--x86")
        ap.add_argument("--x64")
        ap.add_argument("--arm64", help="optional Windows on ARM agent (uses the x64 clipguard, emulated)")
        ap.add_argument("--clipguard-x86", help="optional native clipboard component (dlp-clipguard-x86.exe)")
        ap.add_argument("--clipguard-x64", help="optional native clipboard component (dlp-clipguard-x64.exe)")
        ap.add_argument("--ring", default="pilot", choices=["pilot", "broad"])
        ap.add_argument("--notes", default="")
        ap.add_argument("--actor", default="cli")
        a = ap.parse_args(argv[1:])
        bins = {k: Path(v).read_bytes() for k, v in (("x86", a.x86), ("x64", a.x64), ("arm64", a.arm64), ("clipguard-x86", a.clipguard_x86),
                                                     ("clipguard-x64", a.clipguard_x64)) if v}
        svc, store = _service()
        cfg = Settings.from_env()
        rel = AgentService(store, cfg.data_dir, cfg.production, svc.policy_service).publish_release(
            a.version, bins, a.actor, a.notes, a.ring)
        print(json.dumps(rel, indent=1))
        return 0
    if cmd == "icap-server":
        import argparse
        from .icap import serve
        ap = argparse.ArgumentParser(prog="dlp.cli icap-server")
        ap.add_argument("--host", default="127.0.0.1")
        ap.add_argument("--port", type=int, default=1344)
        a = ap.parse_args(argv[1:])
        svc, store = _service()
        if not store.active_policy():
            print("no active policy: run `python -m dlp.cli migrate` first", file=sys.stderr)
            return 2
        serve(svc, a.host, a.port)
        return 0
    if cmd == "icap-lab":
        import argparse
        from .icap_lab import run_lab
        ap = argparse.ArgumentParser(prog="dlp.cli icap-lab")
        ap.add_argument("--host", default="127.0.0.1")
        ap.add_argument("--icap-port", type=int, default=0)
        ap.add_argument("--proxy-port", type=int, default=0)
        ap.add_argument("--origin-port", type=int, default=0)
        ap.add_argument("--serve", action="store_true",
                        help="keep the mock proxy listening (still monitor-only, synthetic hosts only)")
        a = ap.parse_args(argv[1:])
        svc, store = _service()
        if not store.active_policy():
            v = svc.bootstrap_policy(ROOT / "policies" / "default.yaml")
            store.audit("system:cli", "schema.migrate", None, active_policy=v)
        return run_lab(svc, a.host, a.icap_port, a.proxy_port, a.origin_port, a.serve)
    if cmd == "graph-collect":
        import os
        from .config import Settings
        from .graph import GraphClient, collect
        from .rbac import Principal
        need = ("DLP_GRAPH_TENANT_ID", "DLP_GRAPH_CLIENT_ID", "DLP_GRAPH_CLIENT_SECRET")
        if not all(os.environ.get(k) for k in need):
            print("set " + ", ".join(need), file=sys.stderr)
            return 2
        cfg = Settings.from_env()
        svc, _ = _service()
        client = GraphClient(os.environ["DLP_GRAPH_TENANT_ID"], os.environ["DLP_GRAPH_CLIENT_ID"],
                             os.environ["DLP_GRAPH_CLIENT_SECRET"])
        split = lambda k: [x.strip() for x in os.environ.get(k, "").split(",") if x.strip()]  # noqa: E731
        print(json.dumps(collect(svc, Principal("graph-collector", ["ingest_service"], []), client,
                                 split("DLP_GRAPH_DRIVES"), split("DLP_GRAPH_MAILBOXES"),
                                 Path(os.environ.get("DLP_GRAPH_STATE", cfg.data_dir / "graph_state.json")),
                                 os.environ["DLP_GRAPH_TENANT_ID"],
                                 int(os.environ.get("DLP_GRAPH_MAX_FILE", str(10 * 1024 * 1024)))), indent=1))
        return 0
    if cmd == "hash-token":
        from .rbac import token_hash
        print(token_hash(argv[1]))
        return 0
    if cmd == "migrate":
        svc, store = _service()
        v = svc.bootstrap_policy(ROOT / "policies" / "default.yaml")
        store.audit("system:cli", "schema.migrate", None, active_policy=v)
        print(json.dumps({"migrated": True, "active_policy": v}))
        return 0
    if cmd == "purge":
        _, store = _service()
        ids = store.purge_expired()
        store.audit("system:cli", "retention.purge", None, purged=len(ids))
        print(json.dumps({"purged": len(ids)}))
        return 0
    if cmd in ("maintenance", "pci-report"):
        from .accounts import AccountService
        from .config import Settings
        from .pci import PciCompliance, run_maintenance
        svc, store = _service()
        cfg = Settings.from_env()
        acc = AccountService(store) if cfg.local_accounts else None
        if cmd == "maintenance":
            out = run_maintenance(store, acc, svc)
            store.audit("system:cli", "maintenance.run", None, disabled=len(out["disabled_inactive"]),
                        shredded=out["pan_evidence_shredded"])
            print(json.dumps(out))
            return 0
        rep = PciCompliance(store, svc, cfg, acc).report()
        print(json.dumps(rep, indent=2, default=str))
        return 1 if rep["summary"]["FAIL"] else 0
    if cmd == "verify-audit":
        _, store = _service()
        ok, bad, n = store.verify_audit_chain()
        print(json.dumps({"ok": ok, "first_bad_seq": bad, "checked": n}))
        return 0 if ok else 1
    if cmd == "rotate-evidence":
        _, store = _service()
        n = store.rotate_evidence()
        store.audit("system:cli", "evidence.rotate", None, reencrypted=n)
        print(json.dumps({"reencrypted": n}))
        return 0
    if cmd == "load-directory":
        import argparse
        from .config import Settings
        from .idfile import apply_to_accounts, load_identity_files
        ap = argparse.ArgumentParser(prog="dlp.cli load-directory")
        ap.add_argument("--json", help="JSON directory dump")
        ap.add_argument("--scim", help="optional SCIM 2.0 dump")
        ap.add_argument("--apply", action="store_true",
                        help="copy mapped DLP roles onto existing console accounts")
        ap.add_argument("--reason", default="", help="required with --apply (audited)")
        a = ap.parse_args(argv[1:])
        cfg = Settings.from_env()
        ident = load_identity_files(a.json or cfg.directory_file, a.scim or cfg.scim_file,
                                    cfg.directory_role_map)
        out = ident.to_api()
        if a.apply:
            from .accounts import AccountService
            _, store = _service()
            acc = AccountService(store)
            try:
                out = apply_to_accounts(ident, acc, "system:cli", a.reason)
            except ValueError as e:
                print(str(e), file=sys.stderr)
                return 2
        print(json.dumps(out, indent=2))
        return 0
    if cmd in ("create-user", "reset-mfa", "reset-password", "unlock", "disable", "enable"):
        from .accounts import AccountService
        _, store = _service()
        acc = AccountService(store)
        if cmd == "create-user":
            chans = argv[3].split(",") if len(argv) > 3 else []
            pw = acc.create_user(argv[1], argv[2].split(","), chans, "system:cli")
            print(json.dumps({"username": argv[1].lower(), "temporary_password": pw,
                              "next": "sign in, set a new password, enroll an authenticator app"}))
        elif cmd == "reset-mfa":
            acc.admin_reset_mfa(argv[1].lower(), "system:cli")
            print(json.dumps({"mfa_reset": argv[1].lower()}))
        elif cmd == "reset-password":
            print(json.dumps({"temporary_password": acc.admin_reset_password(argv[1].lower(), "system:cli")}))
        elif cmd == "unlock":
            acc.admin_unlock(argv[1].lower(), "system:cli")
            print(json.dumps({"unlocked": argv[1].lower()}))
        else:
            acc.admin_set_disabled(argv[1].lower(), cmd == "disable", "system:cli")
            print(json.dumps({cmd + "d": argv[1].lower()}))
        return 0
    if cmd == "media-sanitization":
        import argparse
        from .media_sanitization import create_record, list_records

        ap = argparse.ArgumentParser(prog="dlp.cli media-sanitization")
        sub = ap.add_subparsers(dest="op", required=True)
        ls = sub.add_parser("list")
        ls.add_argument("--limit", type=int, default=50)
        add = sub.add_parser("add")
        add.add_argument("--asset-tag", required=True)
        add.add_argument("--method", required=True, choices=("clear", "purge", "destroy"))
        add.add_argument("--sanitized-at", default="")
        add.add_argument("--operator", default="cli")
        add.add_argument("--verifier", default="")
        add.add_argument("--certificate-sha256", default="")
        add.add_argument("--notes", default="")
        a = ap.parse_args(argv[1:])
        _, store = _service()
        if a.op == "list":
            print(json.dumps(list_records(store.db, limit=a.limit), indent=2))
            return 0
        from .store import utcnow
        rec = create_record(
            store.db,
            asset_tag=a.asset_tag,
            method=a.method,
            sanitized_at=a.sanitized_at or utcnow(),
            operator=a.operator,
            verifier=a.verifier,
            actor="system:cli",
            certificate_sha256=a.certificate_sha256 or None,
            notes=a.notes or None,
            store=store,
        )
        print(json.dumps(rec, indent=2))
        return 0
    if cmd == "replay":
        from .models import Channel
        svc, store = _service()
        print(json.dumps(svc.replay(Channel(argv[1]))))
        return 0
    print(__doc__)
    return 0 if cmd in ("help", "-h", "--help") else 2


if __name__ == "__main__":
    sys.exit(main())
