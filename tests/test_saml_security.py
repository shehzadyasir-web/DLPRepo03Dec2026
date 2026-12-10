"""SAML signature wrapping, replay, expiry, and audience checks."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest
from lxml import etree

from dlp.saml_auth import SamlConfig, SamlVerifier, clear_saml_replay_cache
from tests.fixtures.saml_signed import ACS, IDP, build_signed_response


def _cfg(cert: str) -> SamlConfig:
    return SamlConfig(
        entity_id="dlp-console",
        acs_url=ACS,
        idp_entity_id=IDP,
        idp_sso_url="https://idp.test/sso",
        idp_cert_pem=cert,
        role_map={"analyst": ["analyst"], "admin": ["admin"]},
    )


def test_saml_xsw_forged_outer_assertion_rejected():
    clear_saml_replay_cache()
    good_b64, cert = build_signed_response(username="real@test", role="analyst")
    good_xml = base64.b64decode(good_b64)
    ns = {
        "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
        "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    }
    outer = etree.Element(
        "{urn:oasis:names:tc:SAML:2.0:protocol}Response",
        nsmap=ns,
        ID="_evil_wrap",
        Version="2.0",
    )
    forged = etree.SubElement(
        outer,
        "{urn:oasis:names:tc:SAML:2.0:assertion}Assertion",
        ID="_forged",
        Version="2.0",
    )
    etree.SubElement(forged, "{urn:oasis:names:tc:SAML:2.0:assertion}Issuer").text = IDP
    subj = etree.SubElement(forged, "{urn:oasis:names:tc:SAML:2.0:assertion}Subject")
    etree.SubElement(subj, "{urn:oasis:names:tc:SAML:2.0:assertion}NameID").text = "attacker@evil"
    outer.append(etree.fromstring(good_xml))
    wrapped = base64.b64encode(etree.tostring(outer)).decode()
    v = SamlVerifier(_cfg(cert))
    with pytest.raises(ValueError, match="unsigned assertion"):
        v.parse_response(wrapped)


def test_saml_replay_rejected():
    clear_saml_replay_cache()
    b64, cert = build_signed_response()
    v = SamlVerifier(_cfg(cert))
    assert v.parse_response(b64).username == "analyst@test"
    with pytest.raises(ValueError, match="replay"):
        v.parse_response(b64)


def test_saml_expired_assertion_rejected():
    clear_saml_replay_cache()
    past = datetime.now(timezone.utc) - timedelta(hours=3)
    b64, cert = build_signed_response(not_before=past - timedelta(minutes=5), not_on_or_after=past)
    v = SamlVerifier(_cfg(cert))
    with pytest.raises(ValueError, match="expired"):
        v.parse_response(b64)


def test_saml_wrong_audience_rejected():
    clear_saml_replay_cache()
    b64, cert = build_signed_response(entity_id="other-sp")
    v = SamlVerifier(_cfg(cert))
    with pytest.raises(ValueError, match="audience"):
        v.parse_response(b64)