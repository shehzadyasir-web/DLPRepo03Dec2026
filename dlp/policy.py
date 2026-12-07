"""Policy model, validation and evaluation (the shared engine).

One policy document governs all three channels. Rules are scoped by
channel, user/group, destination, device and data classification, and
carry a *desired* action. Whether that action is actually applied depends
on the per-channel mode (monitor | enforce) and on what the channel's
enforcement point supports.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import detectors as D
from .models import Action, Channel, ContentPart, Decision, DlpEvent, Finding, Severity, Visibility

MAX_EXCEPTION_DAYS = 90


class PolicyError(ValueError):
    pass


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _parse_ts(v: Any) -> dt.datetime:
    if isinstance(v, dt.datetime):
        return v if v.tzinfo else v.replace(tzinfo=dt.timezone.utc)
    if isinstance(v, dt.date):
        return dt.datetime(v.year, v.month, v.day, tzinfo=dt.timezone.utc)
    s = str(v).replace("Z", "+00:00")
    t = dt.datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


# --------------------------------------------------------------------------- scope

@dataclass
class Scope:
    users: list[str] = field(default_factory=list)
    exclude_users: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    exclude_groups: list[str] = field(default_factory=list)
    destinations: list[str] = field(default_factory=list)          # glob patterns
    exclude_destinations: list[str] = field(default_factory=list)
    external_only: bool = False
    classifications: list[str] = field(default_factory=list)
    devices: list[str] = field(default_factory=list)                # device ids / globs
    unapproved_devices_only: bool = False
    outside_cde: bool = False        # PCI: the data's location is not one of pci.cde_locations
    device_groups: list[str] = field(default_factory=list)          # agent enrollment group (e.g. finance-pcs)
    exclude_device_groups: list[str] = field(default_factory=list)
    # Phase 1 contextual conditions (competitor parity)
    data_directions: list[str] = field(default_factory=list)        # inbound, outbound, internal
    device_types: list[str] = field(default_factory=list)         # laptop, desktop, usb, server, mobile
    protocols: list[str] = field(default_factory=list)              # smb, https, smtp, mtp, ...
    encryption_states: list[str] = field(default_factory=list)      # encrypted, unencrypted, unknown
    time_windows: list[dict] = field(default_factory=list)          # [{days, start, end, tz?}, ...]
    shadow_ai_only: bool = False                                      # match only shadow (unsanctioned) AI hosts

    @classmethod
    def from_dict(cls, d: dict | None) -> "Scope":
        d = dict(d or {})
        # legacy alias
        if "data_direction" in d and "data_directions" not in d:
            v = d.pop("data_direction")
            d["data_directions"] = [v] if isinstance(v, str) else list(v)
        unknown = set(d) - set(cls.__dataclass_fields__)
        if unknown:
            raise PolicyError(f"unknown scope keys: {sorted(unknown)}")
        return cls(**d)

    def matches(self, ev: DlpEvent, ctx: "OrgContext", labels: set[str]) -> bool:
        # User and group names are compared case-insensitively, as the agent does (Windows UPNs and
        # directory groups do not have a stable case). A case-sensitive check let Alice@acme.example
        # miss an allow-list written as alice@acme.example.
        user = (ev.user or "").casefold()
        if self.users and user not in _ci(self.users):
            return False
        if self.exclude_users and user in _ci(self.exclude_users):
            return False
        g = _ci(ev.groups)
        if self.groups and not g & _ci(self.groups):
            return False
        if g & _ci(self.exclude_groups):
            return False
        dests = ev.destinations or ([ev.destination] if ev.destination else [])
        if self.external_only and ev.channel == Channel.ENDPOINT and ev.device:
            # Removable media: "leaving the organization" = written to a device not approved for this user.
            if ctx.device_approved(ev.device or {}, ev.user):
                return False
        elif self.external_only:
            # network/email/cloud, and endpoint browser/share/sync events: destination outside the org
            dests = [x for x in dests if not ctx.is_internal(x)]
            if not dests:
                return False
        if self.destinations and not any(_glob_any(x, self.destinations) for x in dests):
            return False
        if self.exclude_destinations and dests and all(_glob_any(x, self.exclude_destinations) for x in dests):
            return False
        if self.classifications and not labels & {c.lower() for c in self.classifications}:
            return False
        if self.shadow_ai_only and "shadow_ai" not in labels:
            return False
        if self.outside_cde and ctx.in_cde(ev):
            return False
        if self.devices or self.unapproved_devices_only:
            dev_id = (ev.device or {}).get("id")
            if not dev_id:
                return False
            if self.devices and not _glob_any(dev_id, self.devices):
                return False
            if self.unapproved_devices_only and ctx.device_approved(ev.device or {}, ev.user):
                return False
        dg = (ev.attributes or {}).get("device_group")
        if self.device_groups and dg not in self.device_groups:
            return False
        if dg and dg in self.exclude_device_groups:
            return False
        attrs = ev.attributes or {}
        if self.data_directions:
            ddir = (attrs.get("data_direction") or attrs.get("direction") or "").lower()
            if ddir and ddir not in {x.lower() for x in self.data_directions}:
                return False
        if self.device_types:
            dt = (attrs.get("device_type") or (ev.device or {}).get("type") or "").lower()
            if dt and dt not in {x.lower() for x in self.device_types}:
                return False
        if self.protocols:
            prot = (attrs.get("protocol") or "").lower()
            if prot and prot not in {x.lower() for x in self.protocols}:
                return False
        if self.encryption_states:
            enc = (attrs.get("encryption_state") or (ev.device or {}).get("encryption") or "unknown").lower()
            if enc not in {x.lower() for x in self.encryption_states}:
                return False
        if self.time_windows and not _time_window_ok(ev.timestamp, self.time_windows):
            return False
        return True


def _time_window_ok(ts: str, windows: list[dict]) -> bool:
    if not ts:
        return False
    try:
        t = _parse_ts(ts)
    except Exception:
        return False
    wd = t.strftime("%a").lower()[:3]
    hm = t.strftime("%H:%M")
    for w in windows:
        days = [str(d).lower()[:3] for d in (w.get("days") or [])]
        if days and wd not in days:
            continue
        start, end = str(w.get("start") or "00:00"), str(w.get("end") or "23:59")
        if start <= hm <= end:
            return True
    return False


def _ci(values) -> set[str]:
    return {(v or "").casefold() for v in values}


def _glob_any(value: str, patterns: list[str]) -> bool:
    v = (value or "").lower()
    host = v.split("@")[-1]
    return any(fnmatch.fnmatch(v, p.lower()) or fnmatch.fnmatch(host, p.lower()) for p in patterns)


# --------------------------------------------------------------------------- org context

@dataclass
class OrgContext:
    internal_domains: list[str] = field(default_factory=list)
    approved_destinations: list[str] = field(default_factory=list)
    approved_devices: list[dict] = field(default_factory=list)
    # Sanctioned cloud locations (glob): "saas:<tenant>" and "<scheme>://<bucket>[/path]" (s3, azblob, gs, oss).
    sanctioned_cloud: list[str] = field(default_factory=list)
    cde_locations: list[str] = field(default_factory=list)      # PCI CDE: where stored PAN is expected (globs)

    def in_cde(self, ev) -> bool:
        """True when every location the data lands in is inside the defined CDE (pci.cde_locations).
        Endpoints: device:<vid:pid:serial> of the target media; cloud: bucket / saas tenant;
        network/email destinations are never CDE storage."""
        if not self.cde_locations:
            return False
        pats = [p.lower() for p in self.cde_locations]
        if ev.channel.value == "endpoint":
            locs = [f"device:{(ev.device or {}).get('id', '')}"]
        elif ev.channel.value == "cloud":
            locs = [x for x in [ev.attributes.get("bucket") or ev.attributes.get("tenant")] if x]
            if ev.attributes.get("public") or not locs:
                return False
        else:
            return False
        return all(any(fnmatch.fnmatch(l.lower(), p) for p in pats) for l in locs)

    def is_internal(self, dest: str) -> bool:
        d = (dest or "").lower()
        if d in ("anyone", "public") or d.startswith(("device:", "rdp-client:")):
            return False                      # public links / public buckets / unmanaged devices are never internal
        if d.startswith("clipboard:"):
            return True                       # desktop clipboard: still on the managed PC (agent/localpolicy.go)
        if d.startswith(("saas:", "sync:")) or "://" in d:
            return any(fnmatch.fnmatch(d, p.lower()) for p in self.sanctioned_cloud)
        host = d.split("@")[-1]
        return any(host == x or host.endswith("." + x) for x in (s.lower() for s in self.internal_domains))

    def device_approved(self, device: dict, user: str | None) -> bool:
        for a in self.approved_devices:
            if a.get("vid") and a["vid"].lower() != str(device.get("vid", "")).lower():
                continue
            if a.get("pid") and a["pid"].lower() != str(device.get("pid", "")).lower():
                continue
            if a.get("serial") and a["serial"] != device.get("serial"):
                continue
            allowed = a.get("users") or []
            if allowed and (user or "").casefold() not in _ci(allowed):
                continue
            return True
        return False


# --------------------------------------------------------------------------- identifiers / rules / exceptions

@dataclass
class Identifier:
    id: str
    kind: str              # builtin | keywords | exact_match | labels | fingerprint | doc_fingerprint
    fn: Any = None
    labels: list[str] = field(default_factory=list)
    hashes: set[str] = field(default_factory=set)
    allow_values: set[str] = field(default_factory=set)
    data_class: str | None = None
    spec: dict = field(default_factory=dict)   # what the endpoint bundle needs to re-create it offline

    def find(self, part: ContentPart) -> list[str]:
        if self.kind == "labels":
            return [l for l in part.labels if l.lower() in {x.lower() for x in self.labels}]
        if self.kind == "fingerprint":
            return [part.sha256 or part.name] if part.sha256 and part.sha256 in self.hashes else []
        if self.kind == "doc_fingerprint" and part.text and self.fn:
            return self.fn(part.text)
        if not part.text:
            return []
        hits = self.fn(part.text)
        if D._REGEX_TIMEOUT_HIT in hits:
            return [D._REGEX_TIMEOUT_HIT]
        if self.allow_values:
            hits = [h for h in hits if D.ExactMatchIndex.normalize(h) not in self.allow_values]
        return hits


@dataclass
class Rule:
    id: str
    name: str
    severity: Severity
    action: Action
    channels: list[Channel]
    identifiers: list[str] = field(default_factory=list)
    min_matches: int = 1
    file_extensions: list[str] = field(default_factory=list)
    event_types: list[str] = field(default_factory=list)
    not_event_types: list[str] = field(default_factory=list)   # e.g. leave AI prompts to a coaching rule
    visibility: Visibility | None = None
    bytes_out_gt: int | None = None
    scope: Scope = field(default_factory=Scope)
    enabled: bool = True
    description: str = ""
    compliance: list[str] = field(default_factory=list)   # e.g. ["PCI-DSS-4.0.1:12.10.7"]
    response: list[str] = field(default_factory=list)     # mandatory response checklist items


@dataclass
class PolicyException:
    id: str
    rule: str
    owner: str
    justification: str
    expires: dt.datetime
    starts: dt.datetime
    scope: Scope
    ticket: str | None = None

    def active(self, at: dt.datetime) -> bool:
        return self.starts <= at < self.expires


@dataclass
class ChannelSettings:
    mode: str = "monitor"               # monitor | enforce
    failure_mode: str = "fail_open"     # fail_open | fail_closed  (only relevant when enforce)
    shadow_copy_on_violation: bool = False   # Phase 2: encrypted violation copy (PDPA off by default)
    screenshot_on_violation: bool = False    # Phase 2: violation screenshot (PDPA off by default)


@dataclass
class Policy:
    version: int
    name: str
    org: OrgContext
    channels: dict[Channel, ChannelSettings]
    identifiers: dict[str, Identifier]
    rules: list[Rule]
    exceptions: list[PolicyException]
    raw: dict
    pci: dict = field(default_factory=dict)
    evidence: dict = field(default_factory=dict)
    search: dict = field(default_factory=dict)

    # -------------------------------------------------------------- loading
    @classmethod
    def from_yaml(cls, text: str, base_dir: Path | None = None, now: dt.datetime | None = None) -> "Policy":
        try:
            raw = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise PolicyError(f"invalid YAML: {e}") from e
        return cls.from_dict(raw, base_dir, now)

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        p = Path(path)
        return cls.from_yaml(p.read_text(), p.parent)

    @classmethod
    def from_dict(cls, raw: dict, base_dir: Path | None = None, now: dt.datetime | None = None) -> "Policy":
        if not isinstance(raw, dict):
            raise PolicyError("policy must be a mapping")
        base_dir = base_dir or Path(".")
        now = now or _now()
        org = OrgContext(**(raw.get("org") or {}))

        channels = {}
        _ch_fields = ChannelSettings.__dataclass_fields__
        for ch in Channel:
            c = (raw.get("channels") or {}).get(ch.value) or {}
            s = ChannelSettings(**{k: v for k, v in c.items() if k in _ch_fields})
            if s.mode not in ("monitor", "enforce"):
                raise PolicyError(f"channel {ch.value}: mode must be monitor|enforce")
            if s.failure_mode not in ("fail_open", "fail_closed"):
                raise PolicyError(f"channel {ch.value}: failure_mode must be fail_open|fail_closed")
            channels[ch] = s

        idents: dict[str, Identifier] = {}
        for iid, spec in (raw.get("identifiers") or {}).items():
            allow = {D.ExactMatchIndex.normalize(v) for v in spec.get("allow_values", [])}
            if "detector" in spec:
                if spec["detector"] not in D.BUILTIN:
                    raise PolicyError(f"identifier {iid}: unknown detector {spec['detector']}")
                idents[iid] = Identifier(iid, "builtin", D.BUILTIN[spec["detector"]], allow_values=allow,
                                         data_class=D.DATA_CLASS.get(spec["detector"]),
                                         spec={"detector": spec["detector"]})
            elif "keywords" in spec:
                idents[iid] = Identifier(iid, "keywords", D.make_keyword_detector(spec["keywords"]), allow_values=allow,
                                         spec={"keywords": list(spec["keywords"])})
            elif "exact_match" in spec:
                data = json.loads((base_dir / spec["exact_match"]).read_text())
                idx = D.ExactMatchIndex(data["name"], data["salt"], set(data["hashes"]))
                idents[iid] = Identifier(iid, "exact_match", idx.detect, allow_values=allow,
                                         spec={"salt": idx.salt, "hashes": sorted(idx.hashes)})
            elif "labels" in spec:
                idents[iid] = Identifier(iid, "labels", labels=list(spec["labels"]), spec={"labels": list(spec["labels"])})
            elif "fingerprints" in spec:
                data = json.loads((base_dir / spec["fingerprints"]).read_text())
                idents[iid] = Identifier(iid, "fingerprint", hashes=set(data["sha256"]), spec={"sha256": sorted(data["sha256"])})
            elif "doc_fingerprint" in spec:
                data = json.loads((base_dir / spec["doc_fingerprint"]).read_text())
                from .doc_fingerprint import match_document
                chunks = set(data.get("chunks") or [])
                def detect(text: str, _d=data, _c=chunks) -> list[str]:
                    if match_document(text, _d):
                        return [_d.get("sha256", "doc")[:16]]
                    from .doc_fingerprint import partial_match
                    if _c and partial_match(text, _c, min_hits=2) >= 2:
                        return [_d.get("sha256", "doc")[:12] + "-partial"]
                    return []
                chunk_list = sorted(chunks)
                if len(chunk_list) > 2000:
                    chunk_list = chunk_list[:2000]
                idents[iid] = Identifier(
                    iid,
                    "doc_fingerprint",
                    detect,
                    spec={"sha256": data.get("sha256"), "chunk_hashes": chunk_list, "chunk_count": len(chunks)},
                )
            elif "pattern" in spec:
                base = D.make_pattern_detector(str(spec["pattern"]))
                detect = base
                if str(spec.get("validator") or "").lower() == "luhn":
                    def detect(text: str, _b=base) -> list[str]:
                        return [h for h in _b(text) if D.luhn_ok("".join(c for c in h if c.isdigit()))]
                idents[iid] = Identifier(iid, "pattern", detect, spec={"pattern": str(spec["pattern"]),
                                                                      "validator": spec.get("validator")})
            else:
                raise PolicyError(f"identifier {iid}: needs detector|keywords|exact_match|labels|fingerprints|pattern")

        rules, seen = [], set()
        for r in raw.get("rules") or []:
            try:
                rid = r["id"]
                if rid in seen:
                    raise PolicyError(f"duplicate rule id {rid}")
                seen.add(rid)
                when = r.get("when") or {}
                for i in when.get("identifiers", []):
                    if i not in idents:
                        raise PolicyError(f"rule {rid}: unknown identifier {i}")
                rule = Rule(
                    id=rid, name=r["name"], severity=Severity(r["severity"]), action=Action(r["action"]),
                    channels=[Channel(c) for c in r.get("channels", [c.value for c in Channel])],
                    identifiers=when.get("identifiers", []), min_matches=int(when.get("min_matches", 1)),
                    file_extensions=[str(x).lower().lstrip(".") for x in when.get("file_extensions", [])],
                    event_types=when.get("event_types", []), not_event_types=when.get("not_event_types", []),
                    visibility=Visibility(when["visibility"]) if when.get("visibility") else None,
                    bytes_out_gt=when.get("bytes_out_gt"), scope=Scope.from_dict(r.get("scope")),
                    enabled=r.get("enabled", True), description=r.get("description", ""),
                    compliance=[str(x) for x in r.get("compliance", [])],
                    response=[str(x) for x in r.get("response", [])])
            except KeyError as e:
                raise PolicyError(f"rule {r.get('id', '?')}: missing field {e}") from e
            except ValueError as e:
                if isinstance(e, PolicyError):
                    raise
                raise PolicyError(f"rule {r.get('id', '?')}: {e}") from e
            if not (rule.identifiers or rule.event_types or rule.visibility or rule.bytes_out_gt
                    or rule.file_extensions):
                raise PolicyError(f"rule {rid}: 'when' must have at least one condition")
            rules.append(rule)

        excs = []
        for e in raw.get("exceptions") or []:
            for f in ("id", "rule", "owner", "justification", "expires"):
                if not e.get(f):
                    raise PolicyError(f"exception {e.get('id', '?')}: '{f}' is required")
            if e["rule"] not in seen:
                raise PolicyError(f"exception {e['id']}: unknown rule {e['rule']}")
            starts = _parse_ts(e.get("starts", now))
            expires = _parse_ts(e["expires"])
            if expires <= starts:
                raise PolicyError(f"exception {e['id']}: expires must be after starts")
            if (expires - starts).days > MAX_EXCEPTION_DAYS:
                raise PolicyError(f"exception {e['id']}: longer than {MAX_EXCEPTION_DAYS} days")
            if len(e["justification"].strip()) < 10:
                raise PolicyError(f"exception {e['id']}: justification too short")
            excs.append(PolicyException(e["id"], e["rule"], e["owner"], e["justification"], expires, starts,
                                        Scope.from_dict(e.get("scope")), e.get("ticket")))

        pci = dict(raw.get("pci") or {})
        pci.setdefault("pan_evidence", "truncated")
        pci.setdefault("pan_evidence_days", 30)
        pci.setdefault("min_incident_retention_days", 365)
        if pci["pan_evidence"] not in ("truncated", "encrypted"):
            raise PolicyError("pci.pan_evidence must be truncated|encrypted")
        if int(pci["min_incident_retention_days"]) < 365:
            raise PolicyError("pci.min_incident_retention_days must be >= 365 (PCI DSS Req 10.5.1)")
        evid = dict(raw.get("evidence") or {})
        fc = dict(evid.get("full_content") or {})
        fc.setdefault("enabled", False)
        fc.setdefault("channels", [])
        fc.setdefault("min_severity", "high")
        fc.setdefault("days", 30)
        fc.setdefault("max_bytes", 1_000_000)
        if fc["min_severity"] not in ("low", "medium", "high", "critical"):
            raise PolicyError("evidence.full_content.min_severity must be low|medium|high|critical")
        if not 1 <= int(fc["days"]) <= 365:
            raise PolicyError("evidence.full_content.days must be 1-365 (full content is the most sensitive data the "
                              "DLP holds; keep it short)")
        if not 1_000 <= int(fc["max_bytes"]) <= 10_000_000:
            raise PolicyError("evidence.full_content.max_bytes must be 1000-10000000")
        evid["full_content"] = fc
        srch = dict(raw.get("search") or {})
        srch.setdefault("enabled", False)
        return cls(int(raw.get("version", 1)), raw.get("name", "unnamed"), org, channels, idents, rules, excs, raw,
                   pci, evid, srch)


# --------------------------------------------------------------------------- engine

# What each (simulated) enforcement point can do. Production values depend on the integration.
CHANNEL_CAPABILITIES: dict[Channel, set[Action]] = {
    Channel.NETWORK: {Action.ALLOW, Action.ALERT, Action.ENCRYPT, Action.BLOCK},
    Channel.EMAIL: {Action.ALLOW, Action.ALERT, Action.ENCRYPT, Action.QUARANTINE, Action.BLOCK},
    # endpoint agent + browser extension: coaching actions are applied on the PC (agent/localpolicy.go)
    Channel.ENDPOINT: {Action.ALLOW, Action.ALERT, Action.WARN, Action.JUSTIFY, Action.ENCRYPT, Action.BLOCK_OVERRIDE,
                       Action.QUARANTINE, Action.BLOCK},
    # API-mode remediation after the fact: block = revoke link / re-apply public-access block / remove
    # external access; quarantine = move to a restricted quarantine location.
    Channel.CLOUD: {Action.ALLOW, Action.ALERT, Action.ENCRYPT, Action.QUARANTINE, Action.BLOCK},
}


class Engine:
    def __init__(self, policy: Policy):
        self.policy = policy

    def _labels(self, ev: DlpEvent) -> set[str]:
        return {l.lower() for p in ev.parts for l in p.labels}

    def _enrich_ai_labels(self, ev: DlpEvent, labels: set[str]) -> set[str]:
        if ev.channel != Channel.ENDPOINT:
            return labels
        browser = (self.policy.raw.get("endpoint") or {}).get("browser") or {}
        ai_hosts = [str(d).lower().lstrip(".") for d in browser.get("ai_domains") or []]
        sanctioned = [str(d).lower().lstrip(".") for d in browser.get("sanctioned_ai_domains") or []]
        if not ai_hosts:
            return labels
        url = str(ev.attributes.get("url") or ev.destination or "").lower()
        host = url.split("/")[2] if "://" in url else url.split("/")[0].split(":")[0]
        host = host.lower().lstrip("www.")
        if not host:
            return labels

        def host_matches(dom: str) -> bool:
            d = dom.lower().lstrip("www.")
            return host == d or host.endswith("." + d) or d in host

        on_ai = ev.event_type in ("ai_prompt", "browser_paste", "browser_form", "browser_upload") or any(
            host_matches(d) for d in ai_hosts)
        if not on_ai:
            return labels
        if sanctioned and any(host_matches(d) for d in sanctioned):
            return labels
        labels = set(labels)
        labels.add("shadow_ai")
        for part in ev.parts:
            if "shadow_ai" not in part.labels:
                part.labels.append("shadow_ai")
        return labels

    def evaluate(self, ev: DlpEvent, at: dt.datetime | None = None) -> Decision:
        # Exceptions are judged at the time of the transfer, so replayed / buffered
        # telemetry is evaluated against the exceptions that were valid when it happened.
        if at is None:
            try:
                at = _parse_ts(ev.timestamp)
            except ValueError:
                at = _now()
        pol = self.policy
        labels = self._enrich_ai_labels(ev, self._labels(ev))
        if ev.channel != Channel.ENDPOINT:
            dests = ev.destinations or ([ev.destination] if ev.destination else [])
            ev.attributes["external_destinations"] = [x for x in dests if x and not pol.org.is_internal(x)]
        cache: dict[str, list[Finding]] = {}

        def findings_for(iid: str) -> list[Finding]:
            if iid not in cache:
                ident = pol.identifiers[iid]
                out = []
                for part in ev.parts:
                    hits = ident.find(part)
                    if hits:
                        out.append(Finding(iid, part.name, len(hits), hits[:20], data_class=ident.data_class))
                cache[iid] = out
            return cache[iid]

        matched, all_findings, exc_applied, notes, suppressed = [], [], [], [], []
        compliance: list[str] = []
        checklist: list[str] = []
        for rule in pol.rules:
            if not rule.enabled or ev.channel not in rule.channels:
                continue
            if ev.event_type in rule.not_event_types:
                continue
            if rule.event_types and ev.event_type not in rule.event_types:
                continue
            if rule.visibility and ev.visibility != rule.visibility:
                continue
            if rule.bytes_out_gt is not None and ev.bytes_out <= rule.bytes_out_gt:
                continue
            if rule.file_extensions:
                names = [(p.name or "").lower() for p in ev.parts]
                if not any(any(n.endswith("." + ext) or n.endswith(ext) for ext in rule.file_extensions) for n in names):
                    continue
            if not rule.scope.matches(ev, pol.org, labels):
                continue
            rule_findings: list[Finding] = []
            if rule.identifiers:
                for iid in rule.identifiers:
                    rule_findings += findings_for(iid)
                if sum(f.count for f in rule_findings) < rule.min_matches:
                    continue
            exc = next((x for x in pol.exceptions
                        if x.rule == rule.id and x.active(at) and x.scope.matches(ev, pol.org, labels)), None)
            if exc:
                exc_applied.append(exc.id)
                suppressed.append({"exception": exc.id, "rule": rule.id})
                notes.append(f"rule {rule.id} suppressed by exception {exc.id} (owner {exc.owner}, "
                             f"expires {exc.expires.isoformat()})")
                continue
            for c in rule.compliance:
                if c not in compliance:
                    compliance.append(c)
            for item in rule.response:
                if item not in checklist:
                    checklist.append(item)
            matched.append({"id": rule.id, "name": rule.name, "severity": rule.severity.value,
                            "action": rule.action.value})
            for f in rule_findings:
                if f not in all_findings:
                    all_findings.append(f)

        settings = pol.channels[ev.channel]
        if not matched:
            return Decision(ev, [], [], Action.ALLOW, Action.ALLOW, settings.mode, None,
                            exc_applied, notes, pol.version, suppressed=suppressed, pci=pol.pci, evidence=pol.evidence,
                            channel_settings=settings)

        desired = max((Action(m["action"]) for m in matched), key=lambda a: a.rank)
        severity = max((Severity(m["severity"]) for m in matched), key=lambda s: s.rank)
        effective = desired
        if settings.mode == "monitor":
            effective = Action.ALERT if desired != Action.ALLOW else Action.ALLOW
            if desired.rank > Action.ALERT.rank:
                notes.append(f"monitor mode: would {desired.value} if {ev.channel.value} enforcement were enabled")
        caps = CHANNEL_CAPABILITIES[ev.channel]
        if effective not in caps:
            downgraded = max((a for a in caps if a.rank <= effective.rank), key=lambda a: a.rank)
            notes.append(f"{effective.value} not supported on {ev.channel.value}; applied {downgraded.value}")
            effective = downgraded
        if ev.visibility == Visibility.UNINSPECTABLE:
            notes.append("content could not be inspected: " +
                         ("; ".join(f"{p.name}: {p.reason}" for p in ev.parts if not p.inspectable)
                          or ev.attributes.get("uninspectable_reason", "no payload visible")))
        return Decision(ev, matched, all_findings, desired, effective, settings.mode, severity,
                        exc_applied, notes, pol.version, suppressed=suppressed, compliance=compliance,
                        checklist=checklist, pci=pol.pci, evidence=pol.evidence, channel_settings=settings)


# --------------------------------------------------------------------------- policy service w/ failure handling

class PolicyUnavailable(RuntimeError):
    pass


class PolicyService:
    """Wraps the policy source and defines behaviour when it is unavailable.

    1. Normal: evaluate with the current policy.
    2. Source unavailable but a last-known-good policy is cached: keep
       evaluating with it, and annotate every decision.
    3. No policy at all: apply the channel's failure_mode from the bootstrap
       settings (fail_open => allow+log coverage gap; fail_closed => block),
       but only if that channel is in enforce mode; in monitor mode we always
       allow and record the gap.
    """

    def __init__(self, loader, bootstrap: dict[Channel, ChannelSettings] | None = None):
        self._loader = loader
        self._lkg: Policy | None = None
        self._bootstrap = bootstrap or {c: ChannelSettings() for c in Channel}
        self.last_error: str | None = None

    def current(self) -> tuple[Policy | None, bool]:
        try:
            pol = self._loader()
            self._lkg = pol
            self.last_error = None
            return pol, False
        except Exception as e:          # noqa: BLE001 - any loader failure counts as unavailable
            self.last_error = str(e)
            return self._lkg, True

    def evaluate(self, ev: DlpEvent, at: dt.datetime | None = None) -> Decision:
        pol, stale = self.current()
        if pol is not None:
            d = Engine(pol).evaluate(ev, at)
            if stale:
                d.notes.append(f"policy service unavailable ({self.last_error}); used last-known-good v{pol.version}")
            return d
        s = self._bootstrap[ev.channel]
        if s.mode == "enforce" and s.failure_mode == "fail_closed":
            act, msg = Action.BLOCK, "policy unavailable and no cached policy: fail_closed -> block"
        else:
            act, msg = Action.ALLOW, "policy unavailable and no cached policy: fail_open -> allow, coverage gap logged"
        return Decision(ev, [{"id": "SYS-POLICY-UNAVAILABLE", "name": "Policy service unavailable",
                              "severity": "high", "action": act.value}],
                        [], act, act, s.mode, Severity.HIGH, [], [msg], None)
