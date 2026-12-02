"""Device identity comes exclusively from the verified TLS socket."""
import re
import ssl
import time

from cryptography import x509


def check_request(request, device, db):
    sock = request.environ.get("gunicorn.socket") or request.environ.get("werkzeug.socket")
    if not isinstance(sock, ssl.SSLSocket) or sock.context.verify_mode == ssl.CERT_NONE:
        return False
    der = sock.getpeercert(binary_form=True)
    if not der:
        return False
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    aid = device["agent_id"]
    if san.get_values_for_type(x509.UniformResourceIdentifier) != ["urn:dlp:agent:" + aid]:
        return False
    nonce = request.headers.get("X-DLP-Nonce", "")
    stamp = request.headers.get("X-DLP-Time", "")
    now = int(time.time())
    if not re.fullmatch("[0-9a-f]{32}", nonce) or not re.fullmatch("[0-9]{10}", stamp):
        return False
    if abs(now - int(stamp)) > 300:
        return False
    with db.transaction():
        db.execute("DELETE FROM agent_request_nonces WHERE expires_at < ?", (now,))
        return bool(db.execute("INSERT INTO agent_request_nonces(agent_id, nonce, expires_at) VALUES (?,?,?) "
                               "ON CONFLICT(agent_id, nonce) DO NOTHING RETURNING nonce",
                               (aid, nonce, int(stamp) + 300)))
