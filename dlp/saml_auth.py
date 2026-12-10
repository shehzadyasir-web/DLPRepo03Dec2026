"""SAML 2.0 SP helpers (alongside OIDC): signature validation + role allow-list."""
from __future__ import annotations

import base64
import datetime as dt
import logging
import threading
import time
from dataclasses import dataclass

from lxml import etree
from signxml import XMLVerifier
from signxml.exceptions import InvalidSignature

from .rbac import HUMAN_ROLES, Principal

log = logging.getLogger("dlp.saml")
NS = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion", "samlp": "urn:oasis:names:tc:SAML:2.0:protocol"}
_CLOCK_SKEW_S = 120
_replay_lock = threading.Lock()
_replay_seen: dict[str, float] = {}


def clear_saml_replay_cache() -> None:
    """Test helper: reset assertion-ID replay cache."""
    with _replay_lock:
        _replay_seen.clear()


@dataclass
class SamlConfig:
    entity_id: str
    acs_url: str
    idp_entity_id: str
    idp_sso_url: str
    idp_cert_pem: str
    role_map: dict[str, list[str]]
    username_attr: str = "email"


def _parse_saml_time(text: str | None) -> dt.datetime | None:
    if not text:
        return None
    raw = str(text).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _is_ancestor(ancestor: etree._Element, node: etree._Element) -> bool:
    p: etree._Element | None = node
    while p is not None:
        if p is ancestor:
            return True
        p = p.getparent()  # type: ignore[assignment]
    return False


def _replay_register(assertion_id: str, not_on_or_after: dt.datetime | None) -> None:
    now = time.time()
    with _replay_lock:
        for aid, exp in list(_replay_seen.items()):
            if exp < now:
                del _replay_seen[aid]
        if assertion_id in _replay_seen:
            raise ValueError("assertion replay")
        if not_on_or_after:
            ttl = not_on_or_after.timestamp() - now
        else:
            ttl = 3600.0
        _replay_seen[assertion_id] = now + max(ttl, 60.0)


def _same_tree_signed(doc: etree._Element, signed_root: etree._Element) -> etree._Element:
    """Map verifier-signed element onto the document tree (verifier may use a separate parse)."""
    sid = (signed_root.get("ID") or "").strip()
    if sid:
        for el in doc.iter():
            if (el.get("ID") or "").strip() == sid and el.tag == signed_root.tag:
                return el
    return signed_root


def _trusted_assertion(doc: etree._Element, signed_root: etree._Element) -> etree._Element:
    signed_root = _same_tree_signed(doc, signed_root)
    all_assertions = doc.findall(".//saml:Assertion", NS)
    signed_assertions = [a for a in all_assertions if _is_ancestor(signed_root, a)]
    if len(all_assertions) != len(signed_assertions):
        raise ValueError("unsigned assertion outside signed subtree")
    if len(signed_assertions) != 1:
        raise ValueError(f"expected exactly one signed assertion, found {len(signed_assertions)}")
    return signed_assertions[0]


def _check_conditions(assertion: etree._Element, entity_id: str) -> dt.datetime | None:
    cond = assertion.find("saml:Conditions", NS)
    if cond is None:
        return None
    now = dt.datetime.now(dt.timezone.utc)
    skew = dt.timedelta(seconds=_CLOCK_SKEW_S)
    nb = _parse_saml_time(cond.get("NotBefore"))
    noa = _parse_saml_time(cond.get("NotOnOrAfter"))
    if nb and now + skew < nb:
        raise ValueError("assertion not yet valid")
    if noa and now - skew > noa:
        raise ValueError("assertion expired")
    audiences = [((a.text or "").strip()) for a in cond.findall("saml:AudienceRestriction/saml:Audience", NS)]
    if audiences and entity_id not in audiences:
        raise ValueError("audience mismatch")
    return noa


def _check_subject_confirmation(assertion: etree._Element, acs_url: str, in_response_to: str | None) -> None:
    for conf in assertion.findall("saml:Subject/saml:SubjectConfirmation", NS):
        data = conf.find("saml:SubjectConfirmationData", NS)
        if data is None:
            continue
        recipient = (data.get("Recipient") or "").strip()
        if recipient and recipient != acs_url:
            raise ValueError("recipient mismatch")
        irt = (data.get("InResponseTo") or "").strip()
        if in_response_to is not None and irt and irt != in_response_to:
            raise ValueError("InResponseTo mismatch")
        if in_response_to and not irt:
            raise ValueError("missing InResponseTo")


class SamlVerifier:
    def __init__(self, cfg: SamlConfig):
        self.cfg = cfg

    def _verify_root(self, raw: bytes) -> tuple[etree._Element, etree._Element]:
        doc = etree.fromstring(raw)
        try:
            vr = XMLVerifier().verify(raw, x509_cert=self.cfg.idp_cert_pem.encode())
        except InvalidSignature as e:
            raise ValueError(f"SAML signature invalid: {e}") from e
        signed = getattr(vr, "signed_xml", None)
        if signed is None:
            raise ValueError("signature verified but signed element missing")
        if not isinstance(signed, etree._Element):
            signed = etree.fromstring(raw)
        return doc, signed

    def parse_response(self, saml_response_b64: str, *, in_response_to: str | None = None) -> Principal:
        raw = base64.b64decode(saml_response_b64)
        doc, signed_root = self._verify_root(raw)

        response_el = doc if doc.tag.endswith("Response") else doc.find(".//samlp:Response", NS)
        if response_el is not None:
            dest = (response_el.get("Destination") or "").strip()
            if dest and dest != self.cfg.acs_url:
                raise ValueError("destination mismatch")
            if in_response_to:
                irt = (response_el.get("InResponseTo") or "").strip()
                if irt and irt != in_response_to:
                    raise ValueError("InResponseTo mismatch on Response")

        assertion = _trusted_assertion(doc, signed_root)
        issuer = assertion.find("saml:Issuer", NS)
        if issuer is None or (issuer.text or "").strip() != self.cfg.idp_entity_id:
            raise ValueError("issuer mismatch")

        aid = (assertion.get("ID") or "").strip()
        if not aid:
            raise ValueError("assertion missing ID")
        noa = _check_conditions(assertion, self.cfg.entity_id)
        _check_subject_confirmation(assertion, self.cfg.acs_url, in_response_to)
        _replay_register(aid, noa)

        name_id = assertion.find("saml:Subject/saml:NameID", NS)
        user = (name_id.text if name_id is not None else "").strip()
        attrs: dict[str, list[str]] = {}
        for av in assertion.findall("saml:AttributeStatement/saml:Attribute", NS):
            name = av.get("Name") or ""
            vals = [v.text for v in av.findall("saml:AttributeValue", NS) if v.text]
            if name:
                attrs[name] = vals
        if not user and self.cfg.username_attr in attrs:
            user = attrs[self.cfg.username_attr][0]
        idp_roles = attrs.get("roles") or attrs.get("Role") or []
        roles = sorted({r for ir in idp_roles for r in self.cfg.role_map.get(str(ir), []) if r in HUMAN_ROLES})
        if not roles:
            raise ValueError("no mapped roles")
        if not user:
            raise ValueError("no username in assertion")
        return Principal(user.lower(), roles, [], auth_method="sso", mfa_at=None)