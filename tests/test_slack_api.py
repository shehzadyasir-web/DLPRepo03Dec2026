from dlp.connectors import slack_api


def test_slack_signature_round_trip():
    secret = "test-secret"
    body = b'{"type":"event_callback"}'
    ts = str(int(__import__("time").time()))
    sig = "v0=" + __import__("hmac").new(secret.encode(), f"v0:{ts}:{body.decode()}".encode(),
                                        __import__("hashlib").sha256).hexdigest()
    assert slack_api.verify_signature(secret, body, ts, sig)
    assert not slack_api.verify_signature(secret, body, ts, "v0=bad")