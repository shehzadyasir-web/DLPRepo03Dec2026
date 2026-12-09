"""SAML 2.0 SP helpers (alongside OIDC): signature validation + role allow-list."""
from __future__ import annotations

import base64
import logging
from dataclasses import dataclass
from typing import Any
from xml.etree import ElementTree as ET

from signxml import XMLVerifier
from signxml.exceptions import InvalidSignature

from .rbac import HUMAN_ROLES, Principal

log = logging.getLogger("dlp.saml")
NS = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion", "samlp": "urn:oasis:names:tc:SAML:2.0:protocol"}


@dataclass
class SamlConfig:
    entity_id: str
    acs_url: str
    idp_entity_id: str
    idp_sso_url: str
    idp_cert_pem: str
    role_map: dict[str, list[str]]
    username_attr: str = "email"


class SamlVerifier:
    def __init__(self, cfg: SamlConfig):
        self.cfg = cfg

    def _verify_root(self, raw: bytes) -> ET.Element:
        try:
            vr = XMLVerifier().verify(raw, x509_cert=self.cfg.idp_cert_pem.encode())
        except InvalidSignature as e:
            raise ValueError(f"SAML signature invalid: {e}") from e
        root = getattr(vr, "signed_xml", vr)
        if not isinstance(root, ET.Element):
            root = ET.fromstring(raw)
        return root

    def parse_response(self, saml_response_b64: str) -> Principal:
        raw = base64.b64decode(saml_response_b64)
        root = self._verify_root(raw)
        assertion = root.find(".//saml:Assertion", NS)
        if assertion is None:
            raise ValueError("no Assertion")
        issuer = assertion.find("saml:Issuer", NS)
        if issuer is None or (issuer.text or "").strip() != self.cfg.idp_entity_id:
            raise ValueError("issuer mismatch")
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