r"""Application service: wires connectors, the shared policy engine, and the store.

Also implements the policy lifecycle:

  draft  --test-->  tested  --approve (different person)-->  active
                                              \--> previous active => retired
  rollback(to=v)  : re-activates the content of an earlier version as a new
                    version (history stays linear and auditable)
  emergency_monitor: one-step switch of every channel to monitor mode

Enabling enforcement on a channel is just a policy change whose diff turns
`channels.<ch>.mode` to `enforce`; it therefore needs a passing dry-run test
within TEST_FRESHNESS and an approver who is not the author.
"""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from .connectors import (CloudConnector, Connector, ConnectorUnavailable, EmailConnector, EndpointConnector,
                         NetworkConnector)
from .detectors import redact, truncate_pan
from .idfile import FileDirectory, load_identity_data, load_identity_files
from .models import Channel, ContentPart, DlpEvent, Visibility
from . import custom_rules as custom_rules_mod
from .policy import CHANNEL_CAPABILITIES, Engine, Policy, PolicyError, PolicyService
from .rbac import Principal
from .store import Store

SAMPLE_MAX_TEXT = 2_000_000
SAMPLE_MAX_FILE = 5 << 20
# Representative content-bearing event per channel so identifier rules can fire. Event-type-only
# rules (print, DNS, device_mount, …) will not match a pasted sample; that is shown in notes.
SAMPLE_EVENT = {
    Channel.NETWORK: ("http_upload", "pastebin.example"),
    Channel.EMAIL: ("outbound_mail", "sample@outside.example"),
    Channel.ENDPOINT: ("file_copy", "usb:unapproved"),
    Channel.CLOUD: ("saas_upload", "s3://personal-bucket/sample"),
}
_SAD_SAMPLE = "[SAD not retained - PCI DSS 3.3.1]"

TEST_FRESHNESS = dt.timedelta(hours=24)


class Forbidden(PermissionError):
    pass


class LifecycleError(ValueError):
    pass


def require(p: Principal, perm: str) -> None:
    if not p.can(perm):
        raise Forbidden(f"{p.username} lacks permission {perm}")


class DlpService:
    def __init__(self, store: Store, policy_dir: Path, fixtures_dir: Path,
                 connectors: dict[Channel, Connector] | None = None,
                 identity: FileDirectory | dict | None = None):
        self.store = store
        self.policy_dir = Path(policy_dir)
        self.fixtures_dir = Path(fixtures_dir)
        if identity is None:
            identity = load_identity_files(Path(fixtures_dir) / "identity" / "directory.json")
        elif isinstance(identity, dict):
            identity = load_identity_data(json_data=identity)
        self.identity = identity
        policy_users = identity.as_policy_directory()
        self.connectors = connectors or {
            Channel.NETWORK: NetworkConnector(self._load_json("identity/ip_user_map.json", {})),
            Channel.EMAIL: EmailConnector(policy_users),
            Channel.ENDPOINT: EndpointConnector(),
            Channel.CLOUD: CloudConnector(policy_users, Path(fixtures_dir)),
        }
        self.worker_id = f"{__import__('socket').gethostname()}:{__import__('os').getpid()}"
        self.policy_store_available = True
        self.policy_service = PolicyService(self._load_active_policy)
        self.notifier = None   # dlp.notify.Notifier, set by create_app when integrations are configured
        self.edm_store = None  # dlp.edm_store.EdmStore, set by create_app

    def _load_json(self, rel: str, default):
        p = self.fixtures_dir / rel
        return json.loads(p.read_text()) if p.exists() else default

    # ------------------------------------------------------------------ policy loading
    def _load_active_policy(self) -> Policy:
        if not self.policy_store_available:
            raise RuntimeError("policy store unreachable (simulated)")
        row = self.store.active_policy()
        if not row:
            raise RuntimeError("no active policy")
        raw = yaml.safe_load(row["yaml"])
        if self.edm_store is not None:
            self.edm_store.materialize_for_policy(self.policy_dir)
        cat = self.store.list_custom_rules()
        custom_rules_mod.merge_into_raw(raw, custom_rules_mod.rules_for_refs(raw, cat))
        pol = Policy.from_dict(raw, self.policy_dir)
        pol.version = row["version"]
        return pol

    # ------------------------------------------------------------------ pilot policies (per device group)
    def pilot_policies(self) -> dict[str, Policy]:
        """device group -> pilot Policy. Parsed policies are cached by version (a draft's YAML never changes)."""
        if not self.policy_store_available:
            return {}
        cache = self.__dict__.setdefault("_pilot_cache", {})
        out: dict[str, Policy] = {}
        for row in self.store.pilot_policies():
            pol = cache.get(row["version"])
            if pol is None:
                pol = Policy.from_yaml(row["yaml"], self.policy_dir)
                pol.version = row["version"]
                cache[row["version"]] = pol
            for grp in row["pilot_groups"]:
                out[grp] = pol
        return out

    def pilot_policy_for(self, group: str | None) -> Policy | None:
        return self.pilot_policies().get(group) if group else None

    def start_pilot(self, v: int, groups: list[str], actor: Principal, reason: str) -> dict:
        """Apply draft v to the named endpoint device groups only. Same two-person rule as activation, and a dry-run
        test from the last TEST_FRESHNESS is required (its result is recorded; a failing test is allowed for a pilot
        because a narrow test policy cannot pass the full-corpus checks, but the approver sees and accepts it)."""
        require(actor, "policy.approve")
        groups = sorted({str(x).strip() for x in groups or [] if str(x).strip()})
        if not groups or any(len(x) > 64 for x in groups):
            raise LifecycleError("name one or more device groups (at most 64 characters each)")
        if len((reason or "").strip()) < 10:
            raise LifecycleError("a reason of at least 10 characters is required")
        row = self.store.policy_version(v)
        if not row or row["status"] != "draft":
            raise LifecycleError(f"v{v} is not a draft")
        if row["author"] == actor.username:
            raise LifecycleError("two-person rule: author cannot approve their own version")
        test = self.store.latest_test(v)
        if not test:
            raise LifecycleError(f"v{v} has no dry-run test; run one first")
        if dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(str(test["ran_at"])) > TEST_FRESHNESS:
            raise LifecycleError(f"v{v} test is older than {TEST_FRESHNESS}; re-test")
        busy = {grp: p["version"] for p in self.store.pilot_policies() if p["version"] != v for grp in p["pilot_groups"]}
        clash = sorted(set(groups) & set(busy))
        if clash:
            raise LifecycleError("already piloting another version: " + ", ".join(f"{c} (v{busy[c]})" for c in clash))
        Policy.from_yaml(row["yaml"], self.policy_dir)        # must still parse
        self.store.set_pilot(v, groups, actor.username)
        self.store.audit(actor.username, "policy.pilot_start", f"v{v}", groups=groups, reason=reason,
                         test_passed=bool(test["results"].get("passed")), author=row["author"])
        return {"version": v, "groups": groups, "test_passed": bool(test["results"].get("passed"))}

    def end_pilot(self, v: int, actor: Principal, reason: str) -> None:
        require(actor, "policy.approve")
        row = self.store.policy_version(v)
        if not row or not row.get("pilot_groups"):
            raise LifecycleError(f"v{v} is not being piloted")
        if len((reason or "").strip()) < 5:
            raise LifecycleError("reason required")
        self.store.set_pilot(v, None, actor.username)
        self.store.audit(actor.username, "policy.pilot_end", f"v{v}", reason=reason)

    def bootstrap_policy(self, path: Path, actor: str = "system") -> int:
        """Seed v1 from a file if the store is empty (monitor-only enforced by validation below)."""
        if self.store.active_policy():
            return self.store.active_policy()["version"]
        text = Path(path).read_text()
        pol = Policy.from_yaml(text, self.policy_dir)
        if any(s.mode != "monitor" for s in pol.channels.values()):
            raise LifecycleError("bootstrap policy must be monitor-only; enable enforcement via the approval flow")
        v = self.store.add_policy_version(text, actor, "bootstrap from " + Path(path).name, status="draft")
        self.store.activate_policy(v, actor)
        self.store.audit(actor, "policy.bootstrap", f"v{v}", file=str(path))
        return v

    # ------------------------------------------------------------------ ingest pipeline
    def ingest(self, channel: Channel, raw: Any, actor: Principal) -> dict:
        require(actor, "ingest")
        conn = self.connectors[channel]
        if channel == Channel.ENDPOINT and isinstance(conn, EndpointConnector):
            pol, _ = self.policy_service.current()
            conn._policy_raw = pol.raw if pol else {}
        self._sync_state(channel)
        try:
            events = conn.ingest(raw)
        except ConnectorUnavailable as e:
            n = len(raw) if isinstance(raw, list) else (len([l for l in raw.splitlines() if l.strip()])
                                                         if isinstance(raw, str) else 1)
            self.store.buffer_put(channel.value, conn.id, raw, n)     # durable + encrypted, shared by replicas
            self.store.open_gap(conn.id, channel.value, str(e))
            self.store.buffer_into_gap(conn.id, n)
            self.store.audit(actor.username, "connector.unavailable", conn.id, buffered=n, error=str(e))
            return {"status": "buffered", "connector": conn.id, "buffered": n, "error": str(e)}
        return self._process(channel, conn, events)

    def _process(self, channel: Channel, conn: Connector, events) -> dict:
        res = {"status": "ok", "events": len(events), "incidents": [], "duplicates": 0, "allowed": 0,
               "decisions": []}
        pilots = self.pilot_policies() if channel == Channel.ENDPOINT else {}
        pol, _ = self.policy_service.current()
        for ev in events:
            if pol is not None:
                from .event_scope import enrich_event
                enrich_event(ev, pol.org.is_internal)
            if ev.event_type == "inspection_missed":
                self._record_inspection_miss(ev)
            grp = (ev.attributes or {}).get("device_group")
            if grp and grp in pilots:        # device group stamped from the agent's credential, not from the event
                d = Engine(pilots[grp]).evaluate(ev)
                d.notes.append(f"pilot policy v{pilots[grp].version} for device group {grp}")
            else:
                d = self.policy_service.evaluate(ev)
            entry = {"native_id": ev.native_id, "event_type": ev.event_type, "action": d.action.value,
                     "effective_action": d.effective_action.value, "mode": d.mode,
                     "rules": [m["id"] for m in d.matched_rules], "notes": d.notes}
            if d.suppressed:
                self.store.record_exception_hits(ev, d.suppressed)
            if d.is_incident:
                enf = conn.enforce(d)
                iid, created = self.store.record(d, enf.detail)
                entry["incident"] = iid
                if created:
                    res["incidents"].append(iid)
                    if self.notifier is not None:          # SIEM / webhook / e-mail (dlp/notify.py), queued
                        try:
                            self.notifier.incident(self.store.get(iid))
                        except Exception:  # noqa: BLE001 - alerting must never fail an ingest
                            pass
                    siem = getattr(self, "siem_forwarder", None)
                    if siem is not None:
                        try:
                            siem.emit_incident(self.store.get(iid))
                        except Exception:  # noqa: BLE001
                            pass
                else:
                    res["duplicates"] += 1
            else:
                res["allowed"] += 1
            res["decisions"].append(entry)
        return res

    def _record_inspection_miss(self, ev) -> None:
        """Browser (~15 s) and clipguard (~10 s) fail-open: Health shows the miss like a silent agent."""
        host = ev.host or "unknown"
        attrs = ev.attributes or {}
        reason = attrs.get("miss_reason") or "host_timeout"
        kind = attrs.get("missed_kind") or ev.event_type
        key = f"agent-inspect:{host}"
        detail = f"{reason}: {kind} allowed without inspection on {host}"
        if ev.destination:
            detail += f" ({ev.destination})"
        open_now = [g for g in self.store.gaps() if g.get("connector") == key and not g.get("resolved_at")]
        if open_now:
            self.store.buffer_into_gap(key, 1)
        else:
            self.store.open_gap(key, "endpoint", detail)

    def _sync_state(self, channel: Channel) -> None:
        """Connector availability lives in the database so every replica agrees."""
        conn = self.connectors[channel]
        st = self.store.connector_state(conn.id)
        if st is not None:
            conn.set_available(st["available"], st["reason"] or "")

    def replay(self, channel: Channel) -> dict:
        """Drain the durable buffer for a channel. At-least-once; incident dedup makes replays idempotent."""
        conn = self.connectors[channel]
        batches = incidents = 0
        while True:
            claimed = self.store.buffer_claim(channel.value, self.worker_id)
            if not claimed:
                break
            for b in claimed:
                r = self._process(channel, conn, conn.ingest(b["raw"]))
                batches += 1
                incidents += len(r["incidents"])
            self.store.buffer_done([b["id"] for b in claimed])
        return {"batches": batches, "incidents": incidents}

    def set_connector_available(self, channel: Channel, ok: bool, actor: Principal, reason: str = "",
                                cause: str | None = None, remediation: str | None = None) -> dict:
        require(actor, "connector.manage")
        conn = self.connectors[channel]
        self.store.set_connector_state(conn.id, channel.value, ok, reason or ("" if ok else "simulated outage"),
                                       actor.username)
        conn.set_available(ok, reason or "simulated outage")
        self.store.audit(actor.username, "connector.set_available", conn.id, available=ok, reason=reason)
        out = {"connector": conn.id, "available": ok, "replayed": None}
        if not ok:
            # the outage itself is a coverage gap, even if no event arrives while it lasts
            self.store.open_gap(conn.id, channel.value, reason or "simulated outage")
            # PCI DSS 10.7.2: failure of a critical security control is detected, alerted and logged
            self.store.audit("system", "control.failure", conn.id, channel=channel.value,
                             detail=reason or "simulated outage")
        if ok:
            out["replayed"] = self.replay(channel)
            self.store.close_gap(conn.id, cause, remediation)
            # PCI DSS 10.7.3: restoration documents the cause and the remediation applied
            self.store.audit(actor.username, "control.restored", conn.id, channel=channel.value, cause=cause,
                             remediation=remediation, batches=out["replayed"].get("batches"))
            self.store.audit(actor.username, "connector.replay", conn.id, **out["replayed"])
        return out

    def set_policy_store_available(self, ok: bool, actor: Principal) -> None:
        require(actor, "connector.manage")
        self.policy_store_available = ok
        self.store.audit(actor.username, "policy_store.set_available", None, available=ok)

    def health(self) -> dict:
        _, stale = self.policy_service.current()
        for ch in self.connectors:
            self._sync_state(ch)
        depth = self.store.buffer_depth()
        last_ev = self.store.latest_event_by_channel()
        conns = []
        for c in self.connectors.values():
            h = vars(c.health())
            if not h.get("last_event_at"):
                h["last_event_at"] = last_ev.get(c.channel.value)
            conns.append(h | {"channel": c.channel.value, "buffered_batches": depth.get(c.channel.value, 0)})
        return {
            "connectors": conns,
            "policy_service": {"available": not stale, "last_error": self.policy_service.last_error},
            "gaps": self.store.gaps(),
            "simulated_enforcement": True,
        }

    # ------------------------------------------------------------------ ad-hoc sample (classifier preview; same engine as dry-run)
    def test_sample(self, actor: Principal, reason: str, text: str | None = None,
                    filename: str | None = None, data: bytes | None = None) -> dict:
        """Evaluate pasted text or a small file with the active policy. Does not ingest or create an incident."""
        require(actor, "policy.draft")
        why = (reason or "").strip()
        if len(why) < 10:
            raise ValueError("give the business reason (at least 10 characters)")
        has_text = text is not None and str(text) != ""
        has_file = data is not None
        if has_text and has_file:
            raise ValueError("provide either text or a file, not both")
        if not has_text and not has_file:
            raise ValueError("provide either text or a file")
        pol, stale = self.policy_service.current()
        if pol is None:
            raise LifecycleError("no policy available")
        parts, source = self._sample_parts(None if has_file else str(text), filename, data)
        identifiers = self._sample_identifiers(pol, parts)
        engine = Engine(pol)
        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        channels = {}
        for ch, (etype, dest) in SAMPLE_EVENT.items():
            ev = DlpEvent(ch, "policy-sample", etype, now, "sample-tester@acme.example", [],
                          "console-sample", dest, [dest], None, parts, Visibility.CONTENT,
                          sum(p.size for p in parts), native_id=f"sample-{ch.value}", synthetic=True)
            d = engine.evaluate(ev)
            caps = sorted(CHANNEL_CAPABILITIES[ch], key=lambda a: a.rank)
            desired, effective = d.action.value, d.effective_action.value
            down_note = next((n for n in d.notes if "not supported on" in n or "monitor mode:" in n), None)
            channels[ch.value] = {
                "event_type": etype, "destination": dest, "desired_action": desired,
                "effective_action": effective, "mode": d.mode,
                "downgrade": ({"from": desired, "to": effective, "note": down_note}
                              if desired != effective else None),
                "supported_actions": [a.value for a in caps],
                "rules": d.matched_rules, "notes": d.notes,
                "severity": None if d.severity is None else d.severity.value,
            }
        digest = hashlib.sha256("".join((p.text or "") for p in parts).encode("utf-8", "replace")).hexdigest()[:16]
        self.store.audit(actor.username, "policy.test_sample", f"v{pol.version}", reason=why,
                         bytes=source["bytes"], filename=source.get("filename"), sha256=digest,
                         identifiers=[i["id"] for i in identifiers], stale=bool(stale))
        return {"policy_version": pol.version, "policy_name": pol.name, "policy_stale": bool(stale),
                "source": source, "identifiers": identifiers, "channels": channels}

    def _sample_parts(self, text: str | None, filename: str | None, data: bytes | None):
        from .connectors.email import extract_parts
        if data is not None:
            if len(data) > SAMPLE_MAX_FILE:
                raise ValueError(f"file larger than {SAMPLE_MAX_FILE} bytes")
            name = (filename or "upload.bin").replace("\\", "/").rsplit("/", 1)[-1][:120] or "upload.bin"
            parts = extract_parts(name, data, [])
            return parts, {"kind": "file", "filename": name, "bytes": len(data),
                           "parts": [{"name": p.name, "size": p.size, "inspectable": p.inspectable,
                                      "reason": p.reason} for p in parts[:50]]}
        raw = text.encode("utf-8")
        if len(raw) > SAMPLE_MAX_TEXT:
            raise ValueError(f"sample text larger than {SAMPLE_MAX_TEXT} bytes")
        part = ContentPart("pasted.txt", text, len(raw))
        return [part], {"kind": "text", "filename": "pasted.txt", "bytes": len(raw),
                        "parts": [{"name": part.name, "size": part.size, "inspectable": True, "reason": None}]}

    @staticmethod
    def _sample_identifiers(pol: Policy, parts: list[ContentPart]) -> list[dict]:
        out = []
        for ident in pol.identifiers.values():
            hits: list[str] = []
            where: list[str] = []
            for p in parts:
                got = ident.find(p)
                if got:
                    hits += got
                    where.append(p.name)
            if not hits:
                continue
            if ident.data_class == "sad":
                samples = [_SAD_SAMPLE]
            elif ident.data_class == "pan":
                samples = [truncate_pan(s) for s in hits[:8]]
            elif ident.spec.get("detector") == "credentials":
                samples = ["***"] * min(8, len(hits))
            else:
                samples = [redact(s) for s in hits[:8]]
            out.append({"id": ident.id, "count": len(hits), "data_class": ident.data_class,
                        "parts": where, "samples_redacted": samples})
        return out

    # ------------------------------------------------------------------ fixture corpus (dry-run tests)
    def corpus(self) -> list[tuple[Channel, Any]]:
        from .fixtures import load_corpus
        return load_corpus(self.fixtures_dir)

    def dry_run(self, pol: Policy) -> dict:
        from .fixtures import load_expectations
        fresh = {Channel.NETWORK: NetworkConnector(self._load_json("identity/ip_user_map.json", {})),
                 Channel.EMAIL: EmailConnector(self._load_json("identity/directory.json", {})),
                 Channel.ENDPOINT: EndpointConnector(),
                 Channel.CLOUD: CloudConnector(self._load_json("identity/directory.json", {}))}
        engine = Engine(pol)
        out = {"by_channel": defaultdict(lambda: defaultdict(int)), "by_rule": defaultdict(int),
               "events": {}}
        for ch, raw in self.corpus():
            for ev in fresh[ch].ingest(raw):
                d = engine.evaluate(ev)
                out["by_channel"][ch.value][d.effective_action.value] += 1
                for m in d.matched_rules:
                    out["by_rule"][m["id"]] += 1
                out["events"][ev.native_id] = {"rules": sorted(m["id"] for m in d.matched_rules),
                                               "action": d.action.value, "effective": d.effective_action.value}
        exp = load_expectations(self.fixtures_dir)
        failures = []
        for nid, e in exp.items():
            got = out["events"].get(nid)
            if got is None:
                failures.append({"id": nid, "error": "event missing from corpus"})
                continue
            if sorted(e.get("rules", [])) != got["rules"]:
                failures.append({"id": nid, "expected": sorted(e.get("rules", [])), "got": got["rules"]})
        return {"by_channel": {k: dict(v) for k, v in out["by_channel"].items()}, "by_rule": dict(out["by_rule"]),
                "events": out["events"], "expectations": len(exp), "failures": failures, "passed": not failures}

    # ------------------------------------------------------------------ lifecycle
    def submit_draft(self, yaml_text: str, actor: Principal, comment: str) -> int:
        require(actor, "policy.draft")
        try:
            Policy.from_yaml(yaml_text, self.policy_dir)
        except PolicyError as e:
            self.store.audit(actor.username, "policy.draft_rejected", None, error=str(e))
            raise
        active = self.store.active_policy()
        v = self.store.add_policy_version(yaml_text, actor.username, comment,
                                          parent=active["version"] if active else None)
        self.store.audit(actor.username, "policy.draft", f"v{v}", comment=comment)
        return v

    def test_version(self, v: int, actor: Principal) -> dict:
        require(actor, "policy.draft")
        row = self.store.policy_version(v)
        if not row:
            raise LifecycleError(f"no version {v}")
        cand = Policy.from_yaml(row["yaml"], self.policy_dir)
        result = self.dry_run(cand)
        active = self.store.active_policy()
        if active:
            base = self.dry_run(Policy.from_yaml(active["yaml"], self.policy_dir))
            result["changed_vs_active"] = [
                {"id": k, "active": base["events"].get(k), "candidate": val}
                for k, val in result["events"].items() if base["events"].get(k) != val]
            result["compared_to"] = active["version"]
        self.store.add_test_run(v, actor.username, result)
        self.store.audit(actor.username, "policy.test", f"v{v}", passed=result["passed"],
                         failures=len(result["failures"]), changed=len(result.get("changed_vs_active", [])))
        return result

    def approve(self, v: int, actor: Principal, comment: str = "") -> None:
        require(actor, "policy.approve")
        row = self.store.policy_version(v)
        if not row or row["status"] != "draft":
            raise LifecycleError(f"v{v} is not a draft")
        if row["author"] == actor.username:
            raise LifecycleError("two-person rule: author cannot approve their own version")
        test = self.store.latest_test(v)
        if not test or not test["results"]["passed"]:
            raise LifecycleError(f"v{v} has no passing dry-run test")
        ran = dt.datetime.fromisoformat(test["ran_at"])
        if dt.datetime.now(dt.timezone.utc) - ran > TEST_FRESHNESS:
            raise LifecycleError(f"v{v} test is older than {TEST_FRESHNESS}; re-test")
        new = Policy.from_yaml(row["yaml"], self.policy_dir)
        active = self.store.active_policy()
        enforcing = []
        if active:
            old = Policy.from_yaml(active["yaml"], self.policy_dir)
            enforcing = [c.value for c in Channel
                         if new.channels[c].mode == "enforce" and old.channels[c].mode != "enforce"]
        self.store.activate_policy(v, actor.username)
        self.store.audit(actor.username, "policy.activate", f"v{v}", comment=comment,
                         enforcement_enabled=enforcing, previous=active["version"] if active else None)

    def propose_channel_mode(self, channel: Channel, mode: str, actor: Principal, comment: str) -> int:
        require(actor, "policy.draft")
        active = self.store.active_policy()
        raw = yaml.safe_load(active["yaml"])
        raw.setdefault("channels", {}).setdefault(channel.value, {})["mode"] = mode
        return self.submit_draft(yaml.safe_dump(raw, sort_keys=False), actor,
                                 comment or f"set {channel.value} mode={mode}")

    def rollback(self, to_version: int, actor: Principal, reason: str) -> int:
        require(actor, "policy.approve")
        row = self.store.policy_version(to_version)
        if not row or row["status"] not in ("retired", "active"):
            raise LifecycleError("can only roll back to a version that was previously active")
        if not reason:
            raise LifecycleError("rollback requires a reason")
        active = self.store.active_policy()
        v = self.store.add_policy_version(row["yaml"], actor.username, f"rollback to v{to_version}: {reason}",
                                          parent=active["version"] if active else None)
        self.store.activate_policy(v, actor.username)
        self.store.audit(actor.username, "policy.rollback", f"v{v}", to=to_version, reason=reason,
                         previous=active["version"] if active else None)
        return v

    def emergency_monitor(self, actor: Principal, reason: str) -> int:
        """Break-glass: every channel to monitor immediately. Single approver, always audited."""
        require(actor, "policy.approve")
        if not reason:
            raise LifecycleError("reason required")
        active = self.store.active_policy()
        raw = yaml.safe_load(active["yaml"])
        for ch in Channel:
            raw.setdefault("channels", {}).setdefault(ch.value, {})["mode"] = "monitor"
        text = yaml.safe_dump(raw, sort_keys=False)
        Policy.from_yaml(text, self.policy_dir)
        v = self.store.add_policy_version(text, actor.username, f"EMERGENCY monitor-only: {reason}",
                                          parent=active["version"])
        self.store.activate_policy(v, actor.username)
        self.store.audit(actor.username, "policy.emergency_monitor", f"v{v}", reason=reason,
                         previous=active["version"])
        return v

    def add_exception(self, exc: dict, actor: Principal, comment: str) -> int:
        """Exceptions are policy content: adding one creates a draft that goes through test + approval."""
        require(actor, "policy.draft")
        active = self.store.active_policy()
        raw = yaml.safe_load(active["yaml"])
        raw.setdefault("exceptions", []).append(copy.deepcopy(exc))
        return self.submit_draft(yaml.safe_dump(raw, sort_keys=False), actor, comment or f"exception {exc.get('id')}")

    def _policy_raw_from_row(self, row: dict) -> dict:
        raw = yaml.safe_load(row["yaml"])
        cat = self.store.list_custom_rules()
        custom_rules_mod.merge_into_raw(raw, custom_rules_mod.rules_for_refs(raw, cat))
        return raw

    def policy_custom_rule_state(self) -> dict:
        active = self.store.active_policy()
        if not active:
            return {"attached": [], "catalog": [], "refs": []}
        raw = yaml.safe_load(active["yaml"])
        refs = list(raw.get("custom_rule_refs") or [])
        catalog = [custom_rules_mod.row_to_api(r) for r in self.store.list_custom_rules()]
        attached = [x for x in catalog if x["id"] in refs]
        return {"attached": attached, "catalog": catalog, "refs": refs, "policy_version": active["version"]}

    def save_custom_rule_catalog(self, body: dict, actor: Principal) -> dict:
        require(actor, "policy.draft")
        norm = custom_rules_mod.normalize_rule(body)
        existed = self.store.get_custom_rule(norm["id"])
        self.store.upsert_custom_rule(norm, actor.username)
        self.store.audit(actor.username, "custom_rule.save", norm["id"], enabled=norm["enabled"],
                         rule_type=norm["rule_type"])
        return {"rule": norm, "created": existed is None}

    def attach_custom_rule(self, rule_id: str, actor: Principal, comment: str = "") -> int:
        require(actor, "policy.draft")
        rid = rule_id.strip().upper()
        row = self.store.get_custom_rule(rid)
        if not row:
            raise LifecycleError(f"no custom rule {rid}")
        active = self.store.active_policy()
        if not active:
            raise LifecycleError("no active policy")
        raw = yaml.safe_load(active["yaml"])
        refs = list(raw.get("custom_rule_refs") or [])
        if rid not in refs:
            refs.append(rid)
        raw["custom_rule_refs"] = refs
        custom_rules_mod.merge_into_raw(raw, [custom_rules_mod.row_to_api(row)])
        Policy.from_dict(raw, self.policy_dir)
        v = self.submit_draft(yaml.safe_dump(raw, sort_keys=False), actor, comment or f"attach custom rule {rid}")
        self.store.audit(actor.username, "custom_rule.attach", rid, draft_version=v, from_policy=active["version"])
        return v

    def strip_custom_rule_from_draft(self, version: int, rule_id: str, actor: Principal) -> None:
        require(actor, "policy.draft")
        rid = rule_id.strip().upper()
        row = self.store.policy_version(version)
        if not row or row["status"] != "draft":
            raise LifecycleError(f"v{version} is not a draft")
        raw = yaml.safe_load(row["yaml"])
        raw["custom_rule_refs"] = [x for x in (raw.get("custom_rule_refs") or []) if str(x).upper() != rid]
        custom_rules_mod.strip_rule(raw, rid)
        Policy.from_dict(raw, self.policy_dir)
        self.store.update_draft_yaml(version, yaml.safe_dump(raw, sort_keys=False))
        self.store.audit(actor.username, "custom_rule.detach_draft", rid, draft_version=version)

    def delete_custom_rule_catalog(self, rid: str, actor: Principal, detach_policies: bool = False) -> dict:
        require(actor, "policy.draft")
        rid = rid.strip().upper()
        if not self.store.get_custom_rule(rid):
            raise LifecycleError(f"no custom rule {rid}")
        refs = self.store.custom_rule_policy_references(rid)
        drafts = []
        if refs:
            if not detach_policies:
                raise LifecycleError(
                    f"custom rule {rid} is referenced by policies: "
                    + ", ".join(f"v{r['version']} ({r['status']})" for r in refs))
            for ref in refs:
                if ref["status"] == "active":
                    drafts.append(self.detach_custom_rule(rid, actor, f"auto-detach before delete {rid}"))
                else:
                    self.strip_custom_rule_from_draft(ref["version"], rid, actor)
        if not self.store.delete_custom_rule(rid):
            raise LifecycleError(f"no custom rule {rid}")
        self.store.audit(actor.username, "custom_rule.delete", rid, detached=len(drafts), draft_versions=drafts)
        return {"deleted": rid, "draft_versions": drafts}

    def detach_custom_rule(self, rule_id: str, actor: Principal, comment: str = "") -> int:
        require(actor, "policy.draft")
        rid = rule_id.strip().upper()
        active = self.store.active_policy()
        if not active:
            raise LifecycleError("no active policy")
        raw = yaml.safe_load(active["yaml"])
        raw["custom_rule_refs"] = [x for x in (raw.get("custom_rule_refs") or []) if str(x).upper() != rid]
        custom_rules_mod.strip_rule(raw, rid)
        v = self.submit_draft(yaml.safe_dump(raw, sort_keys=False), actor, comment or f"detach custom rule {rid}")
        self.store.audit(actor.username, "custom_rule.detach", rid, draft_version=v, from_policy=active["version"])
        return v
