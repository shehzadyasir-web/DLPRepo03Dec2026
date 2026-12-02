"""Offline internal CA for enrolled DLP devices. Run on the issuer, outside the Flask service."""
import argparse
import datetime as dt
import getpass
from pathlib import Path
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def init(directory, password):
    key = ed25519.Ed25519PrivateKey.generate()
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DLP device client CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
          .not_valid_after(now + dt.timedelta(days=1825))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .sign(key, None))
    protected = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(password))
    directory.mkdir(mode=0o700, exist_ok=False)
    (directory / "issuer.key").write_bytes(protected)
    (directory / "issuer.pem").write_bytes(ca.public_bytes(ser.Encoding.PEM))


def issue(directory, password, aid, csr_pem):
    if not re.fullmatch(r"[a-zA-Z0-9-]{8,64}", aid):
        raise ValueError("invalid device id")
    csr = x509.load_pem_x509_csr(csr_pem)
    uri = x509.UniformResourceIdentifier("urn:dlp:agent:" + aid)
    if (not isinstance(csr.public_key(), ed25519.Ed25519PublicKey) or not csr.is_signature_valid or
            list(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) != [uri]):
        raise ValueError("CSR does not match the authorized device or key type")
    ca = x509.load_pem_x509_certificate((directory / "issuer.pem").read_bytes())
    key = ser.load_pem_private_key((directory / "issuer.key").read_bytes(), password)
    if key.public_key().public_bytes_raw() != ca.public_key().public_bytes_raw():
        raise ValueError("CA key and certificate differ")
    now = dt.datetime.now(dt.timezone.utc)
    if not ca.not_valid_before_utc <= now < ca.not_valid_after_utc:
        raise ValueError("issuer outside validity period")
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, aid)]))
            .issuer_name(ca.subject).public_key(csr.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(min(now + dt.timedelta(days=90), ca.not_valid_after_utc))
            .add_extension(x509.SubjectAlternativeName([uri]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
            .sign(key, None))
    return cert.public_bytes(ser.Encoding.PEM)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init").add_argument("directory", type=Path)
    sign = commands.add_parser("issue")
    sign.add_argument("directory", type=Path)
    sign.add_argument("agent_id")
    sign.add_argument("csr", type=Path)
    sign.add_argument("output", type=Path)
    args = parser.parse_args()
    password = getpass.getpass("Issuer key passphrase: ").encode()
    if args.command == "init":
        init(args.directory, password)
    else:
        cert = issue(args.directory, password, args.agent_id, args.csr.read_bytes())
        with args.output.open("xb") as out:
            out.write(cert)
