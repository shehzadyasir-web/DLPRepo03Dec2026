"""Load users and groups from a JSON dump and an optional SCIM 2.0 dump.

Maps onto existing RBAC subjects (`dlp.rbac.ROLES` / `Principal`). This is a **file
loader**, not live directory sync: no Entra ID, Okta, LDAP, or SCIM HTTP client.

The output shape email and cloud connectors already consume is
`{username: {"groups": [...]}}`. Mapped DLP roles are a preview (and an optional
apply onto matching console accounts); the loader does not create a second
identity store or mint passwords.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .rbac import HUMAN_ROLES, ROLES

SCIM_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
SCIM_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"


class DirectoryFileError(ValueError):
    pass


def _norm_user(s: str | None) -> str:
    return (s or "").strip().casefold()


def _norm_group(s: str | None) -> str:
    return (s or "").strip()


def _as_list(v: Any) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]


def _schemas(obj: dict) -> set[str]:
    return {str(x) for x in _as_list(obj.get("schemas"))}


def _is_user_resource(obj: dict) -> bool:
    sch = _schemas(obj)
    if SCIM_USER in sch:
        return True
    if SCIM_GROUP in sch or SCIM_LIST in sch:
        return False
    return any(k in obj for k in ("userName", "username", "emails")) and "displayName" not in obj


def _is_group_resource(obj: dict) -> bool:
    sch = _schemas(obj)
    if SCIM_GROUP in sch:
        return True
    if SCIM_USER in sch:
        return False
    return "displayName" in obj or (obj.get("type") or "").lower() == "group"


def _primary_email(obj: dict) -> str:
    emails = obj.get("emails")
    if isinstance(emails, str):
        return emails.strip()
    best = ""
    for e in _as_list(emails):
        if isinstance(e, str):
            if not best:
                best = e.strip()
            continue
        if not isinstance(e, dict):
            continue
        val = str(e.get("value") or "").strip()
        if e.get("primary") and val:
            return val
        if val and not best:
            best = val
    return best


def _username_of(obj: dict) -> str:
    for k in ("userName", "username", "user", "email", "upn"):
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            return _norm_user(v)
    email = _primary_email(obj)
    if email:
        return _norm_user(email)
    ext = obj.get("externalId") or obj.get("id")
    return _norm_user(str(ext) if ext else "")


def _group_name_of(obj: dict) -> str:
    for k in ("displayName", "name", "id"):
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            return _norm_group(v)
    return ""


def _ref_value(item: Any) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        for k in ("value", "display", "userName", "username", "$ref"):
            v = item.get(k)
            if isinstance(v, str) and v.strip() and not str(v).startswith("urn:"):
                # $ref is often a URL; prefer value/display. Fall through if it looks like a URL.
                if k == "$ref" and ("://" in v or v.startswith("/")):
                    continue
                return v.strip()
    return ""


def _parse_json_text(raw: str, *, origin: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise DirectoryFileError(f"{origin}: not valid JSON: {e}") from e


def _validate_role_map(role_map: dict[str, list[str]] | None) -> dict[str, list[str]]:
    role_map = role_map or {}
    if not isinstance(role_map, dict) or not all(isinstance(v, list) for v in role_map.values()):
        raise DirectoryFileError('role map must look like {"directory-group": ["analyst"]}')
    out: dict[str, list[str]] = {}
    unknown: set[str] = set()
    service: set[str] = set()
    for k, roles in role_map.items():
        name = str(k).strip()
        if not name:
            continue
        cleaned = []
        for r in roles:
            r = str(r).strip()
            if r not in ROLES:
                unknown.add(r)
            elif r not in HUMAN_ROLES:
                service.add(r)
            elif r not in cleaned:
                cleaned.append(r)
        out[name.casefold()] = cleaned
    if unknown:
        raise DirectoryFileError(f"role map names unknown DLP roles: {sorted(unknown)}")
    if service:
        raise DirectoryFileError(f"role map cannot grant service roles {sorted(service)}")
    return out


def _direct_roles(raw: Any, *, origin: str) -> list[str]:
    roles = [str(r).strip() for r in _as_list(raw) if str(r).strip()]
    bad = [r for r in roles if r not in ROLES]
    if bad:
        raise DirectoryFileError(f"{origin}: unknown DLP roles {bad}")
    svc = [r for r in roles if r not in HUMAN_ROLES]
    if svc:
        raise DirectoryFileError(f"{origin}: cannot grant service roles {svc} from a directory file")
    # preserve order, unique
    seen: set[str] = set()
    out = []
    for r in roles:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


@dataclass
class Subject:
    username: str
    groups: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)
    active: bool = True
    source: str = ""              # json | scim | json+scim
    external_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"username": self.username, "groups": list(self.groups), "roles": list(self.roles),
                "active": self.active, "source": self.source, "external_id": self.external_id}


@dataclass
class FileDirectory:
    """Users/groups loaded from files, mapped onto existing RBAC subjects."""

    subjects: list[Subject] = field(default_factory=list)
    groups: dict[str, list[str]] = field(default_factory=dict)   # group display -> member usernames
    files: list[dict[str, Any]] = field(default_factory=list)
    role_map: dict[str, list[str]] = field(default_factory=dict)

    def as_policy_directory(self) -> dict[str, dict]:
        """Shape connectors already consume: username -> {groups: [...]} (active users only)."""
        out: dict[str, dict] = {}
        for s in self.subjects:
            if not s.active:
                continue
            out[s.username] = {"groups": list(s.groups)}
        return out

    def lookup_groups(self, user: str | None) -> list[str]:
        return groups_for(self.as_policy_directory(), user)

    def summary(self) -> dict[str, Any]:
        active = sum(1 for s in self.subjects if s.active)
        return {
            "source": "file",
            "live_sync": False,
            "kind": self._kind(),
            "users": len(self.subjects),
            "active_users": active,
            "groups": len(self.groups),
            "files": list(self.files),
            "role_map_groups": sorted({k for k, v in self.role_map.items() if v}),
        }

    def _kind(self) -> str:
        kinds = {f.get("kind") for f in self.files if f.get("kind")}
        if "json" in kinds and "scim" in kinds:
            return "json+scim"
        if "scim" in kinds:
            return "scim"
        if "json" in kinds:
            return "json"
        return "empty"

    def to_api(self) -> dict[str, Any]:
        s = self.summary()
        s["subjects"] = [x.as_dict() for x in self.subjects]
        s["group_members"] = {g: list(m) for g, m in sorted(self.groups.items())}
        return s


def groups_for(directory: dict[str, dict], user: str | None) -> list[str]:
    """Case-insensitive lookup of policy groups for an event user."""
    if not user or not directory:
        return []
    rec = directory.get(user) or directory.get(_norm_user(user))
    return list((rec or {}).get("groups") or [])


def load_identity_files(json_path: str | Path | None = None, scim_path: str | Path | None = None,
                        role_map: dict[str, list[str]] | None = None) -> FileDirectory:
    """Load a JSON dump and/or a SCIM-shaped dump. Missing paths are skipped (empty directory)."""
    rm = _validate_role_map(role_map)
    loaded = FileDirectory(role_map=rm)
    if json_path:
        p = Path(json_path)
        if p.is_file():
            _ingest(loaded, _parse_json_text(p.read_text(), origin=str(p)), kind="json", origin=str(p))
    if scim_path:
        p = Path(scim_path)
        if p.is_file():
            _ingest(loaded, _parse_json_text(p.read_text(), origin=str(p)), kind="scim", origin=str(p))
    _apply_role_map(loaded)
    loaded.subjects.sort(key=lambda s: s.username)
    loaded.groups = {g: sorted(set(m)) for g, m in sorted(loaded.groups.items())}
    return loaded


def load_identity_data(json_data: Any | None = None, scim_data: Any | None = None,
                       role_map: dict[str, list[str]] | None = None,
                       json_origin: str = "json", scim_origin: str = "scim") -> FileDirectory:
    """Same as load_identity_files, from already-parsed objects (tests)."""
    rm = _validate_role_map(role_map)
    loaded = FileDirectory(role_map=rm)
    if json_data is not None:
        _ingest(loaded, json_data, kind="json", origin=json_origin)
    if scim_data is not None:
        _ingest(loaded, scim_data, kind="scim", origin=scim_origin)
    _apply_role_map(loaded)
    loaded.subjects.sort(key=lambda s: s.username)
    loaded.groups = {g: sorted(set(m)) for g, m in sorted(loaded.groups.items())}
    return loaded


def _ingest(loaded: FileDirectory, data: Any, *, kind: str, origin: str) -> None:
    users, groups, n_user, n_group = _extract(data, kind=kind, origin=origin)
    loaded.files.append({"kind": kind, "path": origin, "users": n_user, "groups": n_group, "source": "file"})
    user_ids: dict[str, str] = {}
    for u in users:
        name = u["username"]
        if not name:
            continue
        sub = _subject(loaded, name)
        if u.get("external_id"):
            eid = str(u["external_id"]).strip()
            user_ids[_norm_user(eid)] = name
            user_ids[eid] = name
            if not sub.external_id:
                sub.external_id = eid
        if not sub.source:
            sub.source = kind
        elif sub.source != kind:
            sub.source = "json+scim"
        if u.get("active") is False:
            sub.active = False
        for g in u.get("groups") or []:
            _add_membership(loaded, name, g)
        for r in u.get("roles") or []:
            if r not in sub.roles:
                sub.roles.append(r)
    for g in groups:
        gname = g["name"]
        if not gname:
            continue
        loaded.groups.setdefault(gname, [])
        for m in g.get("members") or []:
            member = user_ids.get(m) or user_ids.get(_norm_user(m)) or _norm_user(m)
            if member:
                _add_membership(loaded, member, gname)
                sub = _subject(loaded, member)
                if not sub.source:
                    sub.source = kind


def _subject(loaded: FileDirectory, username: str) -> Subject:
    for s in loaded.subjects:
        if s.username == username:
            return s
    s = Subject(username=username)
    loaded.subjects.append(s)
    return s


def _add_membership(loaded: FileDirectory, username: str, group: str) -> None:
    username, group = _norm_user(username), _norm_group(group)
    if not username or not group:
        return
    sub = _subject(loaded, username)
    if group not in sub.groups:
        sub.groups.append(group)
        sub.groups.sort(key=str.casefold)
    members = loaded.groups.setdefault(group, [])
    if username not in members:
        members.append(username)


def _apply_role_map(loaded: FileDirectory) -> None:
    if not loaded.role_map:
        return
    for s in loaded.subjects:
        mapped: list[str] = []
        for g in s.groups:
            for r in loaded.role_map.get(g.casefold(), []):
                if r not in mapped:
                    mapped.append(r)
        # keep any direct DLP roles from the JSON dump, then mapped groups
        for r in mapped:
            if r not in s.roles:
                s.roles.append(r)
        s.roles = [r for r in s.roles if r in HUMAN_ROLES]


def _extract(data: Any, *, kind: str, origin: str) -> tuple[list[dict], list[dict], int, int]:
    if data is None:
        return [], [], 0, 0
    if kind == "json":
        return _extract_json(data, origin)
    return _extract_scim(data, origin)


def _extract_json(data: Any, origin: str) -> tuple[list[dict], list[dict], int, int]:
    if isinstance(data, list):
        # list of user objects
        users = [_json_user(u, origin) for u in data if isinstance(u, dict)]
        return users, [], len(users), 0
    if not isinstance(data, dict):
        raise DirectoryFileError(f"{origin}: JSON directory must be an object or a list of users")
    # SCIM dumped into the JSON slot is accepted
    if _looks_like_scim(data):
        return _extract_scim(data, origin)
    if _is_user_resource(data) and "users" not in data:
        u = _json_user(data, origin)
        return [u], [], 1, 0
    if "users" in data or "groups" in data:
        users, groups = [], []
        raw_users = data.get("users") or {}
        if isinstance(raw_users, dict):
            for name, rec in raw_users.items():
                users.append(_json_user(_with_name(rec, name), origin))
        else:
            for rec in _as_list(raw_users):
                if isinstance(rec, dict):
                    users.append(_json_user(rec, origin))
        for rec in _as_list(data.get("groups")):
            if isinstance(rec, dict):
                groups.append(_json_group(rec))
        return users, groups, len(users), len(groups)
    # { "alice@acme.example": {"groups": ["finance"]}, ... }
    users = []
    for name, rec in data.items():
        if str(name).startswith("schemas"):
            continue
        users.append(_json_user(_with_name(rec, name), origin))
    return users, [], len(users), 0


def _with_name(rec: Any, name: str) -> dict:
    if rec is None:
        rec = {}
    if isinstance(rec, list):
        rec = {"groups": rec}
    if not isinstance(rec, dict):
        raise DirectoryFileError(f"entry {name!r} must be an object")
    out = dict(rec)
    out.setdefault("username", name)
    return out


def _json_user(rec: dict, origin: str) -> dict:
    name = _username_of(rec)
    groups = [_norm_group(_ref_value(g) or (g if isinstance(g, str) else "")) for g in _as_list(rec.get("groups"))]
    groups = [g for g in groups if g]
    active = rec.get("active")
    if active is None:
        active = not rec.get("disabled", False)
    roles = _direct_roles(rec.get("roles"), origin=f"{origin}:{name or 'user'}")
    return {"username": name, "groups": groups, "active": bool(active),
            "roles": roles, "external_id": rec.get("id") or rec.get("externalId")}


def _json_group(rec: dict) -> dict:
    name = _group_name_of(rec)
    members = [_ref_value(m) for m in _as_list(rec.get("members"))]
    members = [m for m in members if m]
    return {"name": name, "id": rec.get("id"), "members": members}


def _looks_like_scim(data: dict) -> bool:
    sch = _schemas(data)
    if SCIM_LIST in sch or SCIM_USER in sch or SCIM_GROUP in sch:
        return True
    return "Resources" in data or "resources" in data


def _extract_scim(data: Any, origin: str) -> tuple[list[dict], list[dict], int, int]:
    resources = list(_scim_resources(data, origin))
    users, groups = [], []
    # first pass: users (so group members can resolve ids)
    id_to_user: dict[str, str] = {}
    for obj in resources:
        if not isinstance(obj, dict):
            continue
        if _is_user_resource(obj):
            u = _scim_user(obj, origin)
            if u["username"]:
                users.append(u)
                if obj.get("id"):
                    id_to_user[str(obj["id"])] = u["username"]
                    id_to_user[_norm_user(str(obj["id"]))] = u["username"]
        elif _is_group_resource(obj):
            groups.append(_scim_group(obj))
    # resolve group members that were SCIM ids
    for g in groups:
        g["members"] = [id_to_user.get(m, id_to_user.get(_norm_user(m), _norm_user(m))) for m in g["members"]]
    # user.groups may list group ids; resolve to display names
    id_to_group = {}
    for obj in resources:
        if isinstance(obj, dict) and _is_group_resource(obj) and obj.get("id"):
            id_to_group[str(obj["id"])] = _group_name_of(obj)
            id_to_group[_norm_user(str(obj["id"]))] = _group_name_of(obj)
    for u in users:
        resolved = []
        for g in u["groups"]:
            resolved.append(id_to_group.get(g, id_to_group.get(_norm_user(g), g)))
        u["groups"] = [g for g in resolved if g]
    return users, groups, len(users), len(groups)


def _scim_resources(data: Any, origin: str) -> Iterable[dict]:
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                yield from _scim_resources(item, origin)
        return
    if not isinstance(data, dict):
        raise DirectoryFileError(f"{origin}: SCIM dump must be an object or a list of resources")
    if "Resources" in data or "resources" in data:
        for item in _as_list(data.get("Resources") if "Resources" in data else data.get("resources")):
            if isinstance(item, dict):
                yield item
        return
    if "users" in data or "groups" in data:
        for item in _as_list(data.get("users")):
            if isinstance(item, dict):
                yield item
        for item in _as_list(data.get("groups")):
            if isinstance(item, dict):
                yield item
        return
    yield data


def _scim_user(obj: dict, origin: str) -> dict:
    name = _username_of(obj)
    groups = []
    for g in _as_list(obj.get("groups")):
        val = _ref_value(g)
        if val:
            groups.append(val)
    active = obj.get("active")
    if active is None:
        active = True
    raw_roles = obj.get("roles")
    extracted = []
    if isinstance(raw_roles, list):
        for r in raw_roles:
            if isinstance(r, dict) and r.get("value"):
                extracted.append(r["value"])
            elif isinstance(r, str):
                extracted.append(r)
    elif isinstance(raw_roles, str):
        extracted = [raw_roles]
    roles = _direct_roles(extracted, origin=f"{origin}:{name or 'user'}")
    return {"username": name, "groups": groups, "active": bool(active),
            "roles": roles, "external_id": obj.get("id") or obj.get("externalId")}


def _scim_group(obj: dict) -> dict:
    members = [_ref_value(m) for m in _as_list(obj.get("members"))]
    return {"name": _group_name_of(obj), "id": obj.get("id"), "members": [m for m in members if m]}


def apply_to_accounts(loaded: FileDirectory, accounts, actor: str, reason: str) -> dict[str, Any]:
    """Copy mapped DLP roles onto **existing** console accounts with the same username.

    Does not create accounts, mint passwords, or talk to an IdP. Inactive file
    subjects and subjects with no mapped roles are skipped.
    """
    why = (reason or "").strip()
    if len(why) < 10:
        raise ValueError("give the business reason (at least 10 characters)")
    existing = {u["username"]: u for u in accounts.list_users()}
    updated, unchanged, skipped, unmatched = [], [], [], []
    for s in loaded.subjects:
        if not s.active:
            skipped.append({"username": s.username, "why": "inactive in file"})
            continue
        if s.username not in existing:
            unmatched.append(s.username)
            continue
        if not s.roles:
            skipped.append({"username": s.username, "why": "no mapped DLP roles"})
            continue
        out = accounts.set_roles(s.username, s.roles, actor, why, source="file")
        bucket = updated if out["changed"] else unchanged
        bucket.append({"username": s.username, "roles": out["roles"], "before": out.get("before", out["roles"])})
    summary = {"source": "file", "live_sync": False, "kind": loaded._kind(),
               "updated": updated, "unchanged": unchanged, "skipped": skipped, "unmatched": unmatched}
    accounts.store.audit(actor, "directory.apply", "file", reason=why, live_sync=False,
                         updated=[u["username"] for u in updated],
                         unchanged=[u["username"] for u in unchanged],
                         skipped=len(skipped), unmatched=len(unmatched), files=loaded.files)
    return summary
