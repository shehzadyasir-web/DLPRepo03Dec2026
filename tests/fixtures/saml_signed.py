"""Signed SAML 2.0 response fixture for CI (no external IdP)."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner, methods

IDP = "https://idp.test"
ACS = "http://127.0.0.1:8080/api/auth/saml/acs"


def _key_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-idp")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-idp")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return key, pem


def build_signed_response(
    username: str = "analyst@test",
    role: str = "analyst",
    *,
    entity_id: str = "dlp-console",
    acs_url: str | None = None,
    not_before: datetime | None = None,
    not_on_or_after: datetime | None = None,
) -> tuple[str, str]:
  key, cert_pem = _key_cert()
  dest = acs_url or ACS
  now = datetime.now(timezone.utc)
  nb = not_before if not_before is not None else now - timedelta(minutes=1)
  noa = not_on_or_after if not_on_or_after is not None else now + timedelta(minutes=5)
  ns = {
      "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
      "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
  }
  root = etree.Element(
      "{urn:oasis:names:tc:SAML:2.0:protocol}Response",
      nsmap={"samlp": ns["samlp"], "saml": ns["saml"]},
      ID="_resp1",
      Version="2.0",
      IssueInstant=now.isoformat(),
      Destination=dest,
  )
  issuer = etree.SubElement(root, "{urn:oasis:names:tc:SAML:2.0:assertion}Issuer")
  issuer.text = IDP
  assertion = etree.SubElement(
      root,
      "{urn:oasis:names:tc:SAML:2.0:assertion}Assertion",
      ID="_assert1",
      IssueInstant=now.isoformat(),
      Version="2.0",
  )
  etree.SubElement(assertion, "{urn:oasis:names:tc:SAML:2.0:assertion}Issuer").text = IDP
  subj = etree.SubElement(assertion, "{urn:oasis:names:tc:SAML:2.0:assertion}Subject")
  etree.SubElement(subj, "{urn:oasis:names:tc:SAML:2.0:assertion}NameID").text = username
  conf = etree.SubElement(subj, "{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmation", Method="urn:oasis:names:tc:SAML:2.0:cm:bearer")
  etree.SubElement(
      conf,
      "{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmationData",
      Recipient=dest,
      NotOnOrAfter=noa.isoformat(),
  )
  conditions = etree.SubElement(
      assertion,
      "{urn:oasis:names:tc:SAML:2.0:assertion}Conditions",
      NotBefore=nb.isoformat(),
      NotOnOrAfter=noa.isoformat(),
  )
  aud_el = etree.SubElement(conditions, "{urn:oasis:names:tc:SAML:2.0:assertion}AudienceRestriction")
  etree.SubElement(aud_el, "{urn:oasis:names:tc:SAML:2.0:assertion}Audience").text = entity_id
  stmt = etree.SubElement(assertion, "{urn:oasis:names:tc:SAML:2.0:assertion}AttributeStatement")
  attr = etree.SubElement(stmt, "{urn:oasis:names:tc:SAML:2.0:assertion}Attribute", Name="roles")
  etree.SubElement(attr, "{urn:oasis:names:tc:SAML:2.0:assertion}AttributeValue").text = role
  signed = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256").sign(
      root, key=key, cert=cert_pem
  )
  xml = etree.tostring(signed)
  return base64.b64encode(xml).decode(), cert_pem