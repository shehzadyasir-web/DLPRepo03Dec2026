import datetime as dt
import http.client
import json
import secrets
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from werkzeug.serving import make_server

from scripts.device_ca import init, issue
from test_agent_fleet import enroll, new_token


@pytest.fixture(autouse=True)
def strict(monkeypatch):
    monkeypatch.setenv("DLP_DEVICE_MTLS", "required")


def test_device_tls_ingest(app, client, tmp_path):
    aid = "ag-fleet0000000001"
    token = enroll(client, new_token(client), aid).json["credential"]
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    server_cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(1).not_valid_before(now - dt.timedelta(minutes=1))
                   .not_valid_after(now + dt.timedelta(hours=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False))
    server_pem = server_cert.sign(key, hashes.SHA256()).public_bytes(ser.Encoding.PEM)
    def save(filename, data):
        path = tmp_path / filename
        path.write_bytes(data)
        return str(path)

    def pem_key(k):
        return k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())

    issuer = tmp_path / "ca"
    init(issuer, b"synthetic-test")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(save("server.pem", server_pem), save("server.key", pem_key(key)))
    tls.load_verify_locations(cafile=str(issuer / "issuer.pem"))
    tls.verify_mode = ssl.CERT_OPTIONAL
    server = make_server("127.0.0.1", 0, app, ssl_context=tls)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    event = {"type": "browser_upload", "id": "tls-test", "ts": "2026-11-26T10:00:00Z",
             "host": "WS-FIN-01", "user": "alice@acme.example", "destination": "paste.example",
             "file": "synthetic.csv", "content": "4111 1111 1111 1111", "outcome": "blocked"}
    def context(device=None):
        ctx = ssl.create_default_context(cadata=server_pem.decode())
        if device:
            k = ed25519.Ed25519PrivateKey.generate()
            csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
                   .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier("urn:dlp:agent:" + device)]),
                                  critical=False).sign(k, None).public_bytes(ser.Encoding.PEM))
            with pytest.raises(ValueError):
                issue(issuer, b"synthetic-test", "ag-unauthorized", csr)
            ctx.load_cert_chain(save(device + ".pem", issue(issuer, b"synthetic-test", device, csr)),
                                save(device + ".key", pem_key(k)))
        return ctx

    def send(ctx, nonce, stamp):
        conn = http.client.HTTPSConnection("localhost", server.server_port, context=ctx, timeout=5)
        try:
            conn.request("POST", "/api/ingest/endpoint", json.dumps(event),
                         {"Authorization": "Bearer " + token, "X-DLP-Nonce": nonce, "X-DLP-Time": str(stamp)})
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    try:
        stamp = int(time.time())
        nonce = secrets.token_hex(16)
        assert send(context(), nonce, stamp)[0] == 403
        assert send(context("ag-other0000000001"), nonce, stamp)[0] == 403
        ctx = context(aid)
        assert send(ctx, nonce, stamp - 3600)[0] == 403
        status, result = send(ctx, nonce, stamp)
        assert status == 200 and result["decisions"][0]["native_id"] == event["id"]
        incident = app.config["STORE"].get(result["incidents"][0])
        assert incident["rules"] and event["content"] not in json.dumps(incident)
        assert send(ctx, nonce, stamp)[0] == 403
        assert send(ctx, secrets.token_hex(16), stamp)[0] == 200
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_pilot_requires_device_identity_for_selected_group(db, users_file, tmp_path, monkeypatch):
    from dlp import app as appmod
    monkeypatch.setenv("DLP_PYTEST_STATIC_TOKENS", "1")
    monkeypatch.setenv("DLP_DEVICE_MTLS", "pilot")
    monkeypatch.setenv("DLP_DEVICE_MTLS_GROUPS", "finance-pcs")
    monkeypatch.setattr(appmod, "Database", lambda url: db)
    app = appmod.create_app("ignored://", users_file, tmp_path / "data", dev_mode=True)
    client = app.test_client()
    first = enroll(client, new_token(client)).json["credential"]
    other_token = new_token(client, uses=1, group="operations")
    assert enroll(client, other_token).status_code == 403
    other = enroll(client, other_token, aid="ag-operations0001").json["credential"]
    for credential, expected in [(first, 403), (other, 200)]:
        result = client.get("/api/agent/policy", headers={"Authorization": "Bearer " + credential})
        assert result.status_code == expected
